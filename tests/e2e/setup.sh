#!/usr/bin/env bash
# Prepares a kind cluster for the end-to-end tests: cert-manager, OpenBao as PKI with CRL, the test
# server and the operator from the local Helm chart. Run tests/e2e/build-images.sh first.
#
# Usage: tests/e2e/setup.sh [kind cluster name]
# Environment: CERT_MANAGER_VERSION (default v1.21.3), KIND_EXPERIMENTAL_PROVIDER for podman.
set -euo pipefail
cd "$(dirname "$0")/../.."
cluster="${1:-opcua-gds-push}"
cert_manager_version="${CERT_MANAGER_VERSION:-v1.21.3}"
images="$PWD/artifacts/e2e"

retry() {
  for attempt in $(seq 1 30); do
    "$@" && return 0
    echo "retrying ($attempt): $*" >&2
    sleep 5
  done
  return 1
}

bao() {
  kubectl -n pki exec deploy/openbao -- env BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=root bao "$@"
}

echo "--- Loading images"
kind load image-archive --name "$cluster" "$images/operator.tar.gz"
kind load image-archive --name "$cluster" "$images/test-server.tar.gz"
kind load image-archive --name "$cluster" "$images/node-opcua.tar.gz"

echo "--- Installing cert-manager $cert_manager_version"
kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/${cert_manager_version}/cert-manager.yaml"
kubectl -n cert-manager wait deployment --all --for=condition=Available --timeout=300s

echo "--- Starting OpenBao and the issuers"
# The cert-manager webhook may need a moment after becoming available.
retry kubectl apply -f tests/e2e/openbao.yaml
kubectl -n pki wait deployment/openbao --for=condition=Available --timeout=300s

echo "--- Configuring the PKI"
retry bao status >/dev/null
if ! bao secrets list | grep -q '^pki/'; then
  bao secrets enable pki
  bao secrets tune -max-lease-ttl=87600h pki
  bao write -field=certificate pki/root/generate/internal \
    common_name="OpcUaGdsPush E2E Root CA" organization="opcua-gds-push" ttl=87600h key_type=rsa key_bits=2048 >/dev/null
fi
bao write pki/config/urls \
  issuing_certificates=http://openbao.pki.svc:8200/v1/pki/ca \
  crl_distribution_points=http://openbao.pki.svc:8200/v1/pki/crl >/dev/null
bao write pki/config/crl expiry=72h >/dev/null

# OPC UA application certificates: URI SAN from the CSR, key usages and both EKUs (OPC 10000-12).
# server_flag and client_flag set the serverAuth and clientAuth EKUs.
role_args=(
  allow_any_name=true enforce_hostnames=false allow_ip_sans=true require_cn=false
  use_csr_common_name=true use_csr_sans=true key_type=any max_ttl=8760h
  key_usage=DigitalSignature,ContentCommitment,KeyEncipherment,DataEncipherment
)
bao write pki/roles/opcua "${role_args[@]}" allowed_uri_sans="urn:*" server_flag=true client_flag=true >/dev/null
bao write pki/roles/no-client-auth "${role_args[@]}" allowed_uri_sans="urn:*" server_flag=true client_flag=false >/dev/null
bao write pki/roles/strict "${role_args[@]}" allowed_uri_sans="urn:other:*" server_flag=true client_flag=true >/dev/null

# A second CA with an ECDSA key for the ECC certificate types. Its CRL URL appears only in the
# certificates it issues, so the operator learns it from spec.trustList.crlDistributionPoints.
if ! bao secrets list | grep -q '^pki-ecc/'; then
  bao secrets enable -path=pki-ecc pki
  bao secrets tune -max-lease-ttl=87600h pki-ecc
  bao write -field=certificate pki-ecc/root/generate/internal \
    common_name="OpcUaGdsPush E2E ECC Root CA" organization="opcua-gds-push" ttl=87600h key_type=ec key_bits=256 >/dev/null
fi
bao write pki-ecc/config/urls \
  issuing_certificates=http://openbao.pki.svc:8200/v1/pki-ecc/ca \
  crl_distribution_points=http://openbao.pki.svc:8200/v1/pki-ecc/crl >/dev/null
bao write pki-ecc/config/crl expiry=72h >/dev/null
bao write pki-ecc/roles/opcua "${role_args[@]}" allowed_uri_sans="urn:*" server_flag=true client_flag=true >/dev/null
kubectl wait clusterissuer --all --for=condition=Ready --timeout=120s

echo "--- Starting the test server"
kubectl create namespace e2e --dry-run=client -o yaml | kubectl apply -f -
if ! kubectl -n e2e get secret test-server-admin >/dev/null 2>&1; then
  kubectl -n e2e create secret generic test-server-admin --from-literal=username=admin \
    --from-literal=password="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi
kubectl apply -f tests/e2e/test-server.yaml
bao read -field=certificate pki/cert/ca > artifacts/e2e/ca.crt
kubectl -n e2e create configmap opcua-ca --from-file=ca.crt=artifacts/e2e/ca.crt --dry-run=client -o yaml | kubectl apply -f -
bao read -field=certificate pki-ecc/cert/ca > artifacts/e2e/ca-ecc.crt
# bao prints no final newline; keep the PEM blocks apart.
{ cat artifacts/e2e/ca.crt; echo; cat artifacts/e2e/ca-ecc.crt; echo; } > artifacts/e2e/ca-both.crt
kubectl -n e2e create configmap opcua-ca-both --from-file=ca.crt=artifacts/e2e/ca-both.crt --dry-run=client -o yaml | kubectl apply -f -
kubectl -n e2e wait deployment/opcua-test-server deployment/opcua-node-server --for=condition=Available --timeout=300s

echo "--- Installing the operator"
helm upgrade --install opcua-gds-push deploy/helm/opcua-gds-push \
  --namespace opcua-gds-push --create-namespace \
  --set image.repository=docker.io/dgmann/opcua-gds-push-operator --set image.tag=e2e --set image.pullPolicy=Never \
  --set clientCertificate.issuerRef.name=openbao-opcua \
  --set logLevel=Debug --set replicas=2 \
  --wait --timeout 5m
kubectl -n opcua-gds-push wait certificate --all --for=condition=Ready --timeout=120s
echo "--- Ready"
