# CLAUDE.md

TLS inspection and PKI lab. PROJECT_SPEC.md is the source of truth: build phase by
phase and don't start a phase until the previous phase's acceptance check passes.

## Commands
make venv            # Python 3.13 venv with tlslab[dev]
make lint test       # ruff + unit tests (no Docker)
make pki pki-check   # build and verify both PKIs
make images policy deploy wait
make scenarios GROUP=core MODE=both
make scan report
make destroy

## Rules
- Never commit anything under pki/out/ or build/. No private keys in the repo, ever.
- Pure logic stays I/O free and unit tested. Network, Docker and stdin/stdout live
  at the edges behind injected callables.
- tlslab/validator/ must run on Python 3.12 (fw image). The scanner needs 3.13.
- Squid config only changes through policy/*.yaml and the renderer. If you change
  rendering, run `make golden` and include the golden diff in the same commit.
- Don't `docker restart` lab nodes: links are lost. Use `make redeploy`.
- Don't touch the host's firewall or network config. All networking lives in the lab.
- Keep the repo in the WSL filesystem, not /mnt/c.
- README and docs: plain first-person voice like Routing-Lab-as-Code, short
  paragraphs, no em dashes.
- When reality disagrees with the spec, fix the code and update PROJECT_SPEC.md in
  the same commit.
