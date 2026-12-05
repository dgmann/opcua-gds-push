#!/usr/bin/env bash
# Builds the operator and test server images as archives in artifacts/e2e. The .NET images need no
# container daemon; the node-opcua test server is built with docker or, if that is missing, podman.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/artifacts/e2e"
mkdir -p "$out"

dotnet publish src/OpcUaGdsPush.Operator --configuration Release -t:PublishContainer \
  -p:ContainerImageTags=e2e -p:ContainerArchiveOutputPath="$out/operator.tar.gz"
dotnet publish tests/OpcUaGdsPush.TestServer.App --configuration Release -t:PublishContainer \
  -p:ContainerImageTags=e2e -p:ContainerArchiveOutputPath="$out/test-server.tar.gz"

# The full name keeps podman from prefixing localhost/, which kind would not resolve.
engine="$(command -v docker || command -v podman || true)"
if [ -z "$engine" ]; then
  echo "docker or podman is needed to build the node-opcua test server." >&2
  exit 1
fi
"$engine" build --tag docker.io/library/opcua-gds-push-node-opcua:e2e --file tests/interop/node-opcua/Containerfile tests/interop/node-opcua
"$engine" save docker.io/library/opcua-gds-push-node-opcua:e2e | gzip > "$out/node-opcua.tar.gz"
