# CLAUDE.md

- Everything in this repository is written in English: code, comments, documentation, commit messages, issues and pull requests. This overrides any personal language preference. Conversation with the user can stay in their language.
- The repository will become public. Do not add personal data, internal hostnames, credentials or references to private infrastructure.
- The core library must not depend on Kubernetes. Dependency direction: operator → cert-manager signer → core. See `docs/spec.md`.
