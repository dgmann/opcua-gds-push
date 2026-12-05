# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/dgmann/opcua-gds-push/security/advisories/new). Do not open a public issue.

Include what you found, how to reproduce it and which versions are affected. The report is acknowledged as soon as possible. Fixes are released as soon as they are ready, and the advisory is published together with the fix.

## Supported versions

The project is pre-1.0. Only the latest release of each artefact receives fixes.

## Scope

In scope are the libraries, the operator, its container image and the Helm chart. Of particular interest:

- ways to make the operator push a certificate or trust list that the issuer or the validation should have refused;
- leaks of credentials or private keys, for example in logs, events, status or the file system;
- ways to make the operator trust a server it should not trust;
- RBAC that grants more than the operator needs.

Vulnerabilities in the OPC UA stack itself belong to the [OPC Foundation](https://github.com/OPCFoundation/UA-.NETStandard/security), and those in cert-manager to the [cert-manager project](https://github.com/cert-manager/cert-manager/security).
