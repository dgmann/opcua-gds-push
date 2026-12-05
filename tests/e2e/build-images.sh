#!/usr/bin/env bash
# Builds the operator and test server images as archives in artifacts/e2e (no container daemon needed).
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/artifacts/e2e"
mkdir -p "$out"

dotnet publish src/OpcUaGdsPush.Operator --configuration Release -t:PublishContainer \
  -p:ContainerImageTags=e2e -p:ContainerArchiveOutputPath="$out/operator.tar.gz"
dotnet publish tests/OpcUaGdsPush.TestServer.App --configuration Release -t:PublishContainer \
  -p:ContainerImageTags=e2e -p:ContainerArchiveOutputPath="$out/test-server.tar.gz"
