# Bootstrapping a device

A new or reset OPC UA device usually has a self-signed certificate and does not trust anyone yet. This runbook brings it under management by the operator. The steps on the device depend on the vendor; check its documentation for where to configure users and trusted certificates.

## 1. Prepare the device

1. Enable push management (`ServerConfiguration`). Some vendors call it "GDS push" or "certificate management".
2. Create a user for the operator and map it to the **SecurityAdmin** role.
3. Make the device accept the operator's client certificate:
   - preferred: add the CA that issued the operator's client certificate **and its CRL** to the device's trusted certificates. Without the CRL, most devices reject the certificate (`BadSecurityChecksFailed`);
   - otherwise: accept the operator's certificate once when it first connects, if the device offers that. Get it with `kubectl get secret opcua-gds-push-client -n opcua-gds-push -o jsonpath='{.data.tls\.crt}' | base64 -d`.
4. Note the ApplicationUri the device uses. The certificate request must carry it, so `spec.applicationUri` must match exactly.

## 2. Pin the self-signed certificate

Before its first managed certificate, the device presents a certificate the operator cannot check against the CA. Pin its SHA-256 fingerprint:

```sh
# The certificate as DER, for example exported from the device or from an OPC UA client like UaExpert.
openssl x509 -inform der -in device.der -noout -fingerprint -sha256
```

Make sure the certificate comes from the device and not from someone in between: read it on the device itself or over a trusted network. Put the fingerprint into `spec.bootstrapFingerprints`; colons are optional. Devices with several certificate types may present a different certificate per security policy; pin all of them.

## 3. Declare the server

Store the credentials in a Secret (encrypted in Git, for example with SOPS) and apply the `OpcUaServer` resource, see [deploy/examples/opcuaserver.yaml](../deploy/examples/opcuaserver.yaml) and the [operator guide](operator.md).

```sh
kubectl get opcuaserver press4 -n plant -w
```

Within a minute the resource should become `Ready`. The device then:

- trusts the CA (with its current CRL) from `trustList.caBundleRef`;
- presents a certificate issued by the CA, with a private key that never left the device.

## 4. Remove the pin

Once `Ready` is `True`, remove `bootstrapFingerprints`. From now on the operator checks the device against the CA only, and a reset device is no longer accepted until it is pinned again.

## Replacing or resetting a device

A reset device has a new self-signed certificate. Pin its fingerprint again, and set `spec.renewRequest` to a new value if the resource is otherwise unchanged, so that the operator pushes immediately instead of at the next renewal point.
