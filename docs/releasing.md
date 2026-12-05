# Releasing

Every artefact has its own version, taken from git tags by MinVer:

| Tag | Publishes |
|---|---|
| `core-vX.Y.Z` | NuGet packages `OpcUaGdsPush.Core` and `OpcUaGdsPush.Testing` |
| `certmanager-vX.Y.Z` | NuGet package `OpcUaGdsPush.CertManager` |
| `operator-vX.Y.Z` | Container image `ghcr.io/dgmann/opcua-gds-push-operator:X.Y.Z` and Helm chart `oci://ghcr.io/dgmann/charts/opcua-gds-push` version `X.Y.Z` |

Pushing a tag runs `.github/workflows/release.yaml`: build and test, then publish, then a GitHub release with generated notes. Tags with a pre-release suffix (`-alpha.1`, `-rc.1`) are published as pre-releases.

```sh
git tag core-v0.1.0
git push origin core-v0.1.0
```

Release dependencies first: the cert-manager package references the core package, and the operator image contains both.

## One-time setup

- **NuGet trusted publishing:** on nuget.org, add a trusted publishing policy for this repository and the workflow file `release.yaml`, then set the repository variable `NUGET_USER` to the nuget.org account name. No API key is stored in the repository.
- **GitHub Container Registry:** the workflow pushes with the built-in `GITHUB_TOKEN`. After the first push, make the image and chart packages public in the package settings.
- **Environment:** the publish jobs run in the environment `release`; add required reviewers there to approve each release.
