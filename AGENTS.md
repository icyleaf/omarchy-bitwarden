# Agent Instructions — Omarchy Bitwarden Overlay

This repository owns the **Overlay** for Omarchy Shell only: the QML plugin,
its manifest, its QML tests and its plugin release tooling. The engine and CLI
live in [`omawarden/omawarden`](https://github.com/omawarden/omawarden); the
standalone desktop client lives in `omawarden/omawarden-app`.

## Canonical docs (thin pointers)

Architecture decisions, the domain glossary, contribution guidance, triage
labels and agent conventions are canonical in [`omawarden/home`](https://github.com/omawarden/home):

- [`GLOSSARY.md`](https://github.com/omawarden/home/blob/main/GLOSSARY.md)
- [ADR index](https://github.com/omawarden/home/tree/main/docs/adr)
- [Agent instructions](https://github.com/omawarden/home/tree/main/docs/agents)
- [CONTRIBUTING.md](https://github.com/omawarden/home/blob/main/CONTRIBUTING.md)

ADR 0040 in home records the repository boundary and the stable plugin-identity
contract. Do not copy these documents here; edit them in home.

## Repository-local conventions

- Branch off `develop`; formal plugin releases are prepared by
  `mise run bump` and `auto-release-pr.yml`, then merged into `main`.
- `ci.yml` runs frontend lint, QML suites and workflow contract tests only.
  Engine tests belong to the engine repository.
- Keep third-party Actions pinned to full commit SHAs; the pinning and runner
  contract tests live in `tests/`.
- The plugin identity `icyleaf.bitwarden`, the plugin path and the daemon
  protocol are stable contracts. Do not rename them in refactors.
