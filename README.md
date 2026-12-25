# Immediatkommission

**Deterministic governance, denominator-preserving run capture, and cold-context auditing for LLM-assisted scientific pipelines.**

Core principle: *Aktenmaessigkeit* (*quod non est in actis, non est in mundo*) under management by exception. Isolated roles communicate strictly through immutable, SSH-signed, versioned files on disk across a human-controlled air gap.

## Role & Permission Matrix

| Term | Engineering Role | Access & Authority |
| :--- | :--- | :--- |
| **Minister** | Human PI / Operator | Holds the SSH signing key; sole air-gap router and sovereign over charters, impasses, and sign-off. |
| **Spine** (`registrator`, `jr`, `clerk`, `kanzlist`) | Zero-LLM CLI + Bare Git | Append-only run capture, SSH signature checks, denominator transfer, blind bundle staging, and packaging. |
| **Reskript** (`01_reskript.md`) | Frozen Phase Mandate | Scientific goal, invariants, non-goals, and kill criteria signed before observing results. |
| **Konzipist / Referent** | Sole Coding LLM | Read/write strictly inside active workspace (`code/` + `03_konzept/`); zero access to `registratur.git`, keys, or holdouts. |
| **Vorlage** | Promotion Gate | Verifies mandatory checks, citations, and clean-room replay; mints an immutable promotion tag. |
| **Korreferat / "Lynkeus"** | Cold Stateless Auditor | Fresh, read-only session inspecting only frozen mandate, full run denominator, code, and raw artifacts. |
| **Verschlusssache** | Sealed Holdout | Single-use blind test set executed strictly by the Minister during `entsiegelung`. |
| **Signatur / Mundum / ZDA** | Final Disposition | Binding human approval (`mundum` archive) or documented shelving (`zda`). |

## Install & Lifecycle

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate  |  Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
ssh-keygen -t ed25519 -f keys/minister_ed25519 -N ""
```

1. `registrator --config spine.toml init-registratur` & `custody-init`
2. `registrator --config spine.toml akte-init ...` (commits SSH-signed `01_reskript.md`)
3. Executor runs scripts exclusively via `jr` (appends every pass/fail to `registratur.git`)
4. `registrator --config spine.toml vorlage ...` & `clerk --config spine.toml bundle --akte <id> --out korreferat.md`
5. Run cold stateless audit -> `clerk file-votum` -> `clerk entsiegelung` (if cleared) -> `clerk signatur`

## Scope Honesty & Sovereignty Limit

Prevents **unnoticed nonsense** (silent bugs, hidden retries, stale caches, self-certified tests, flattered reviews). Deliberate sovereign exceptions (`nachtrag`, `impasse-ruling`, `zda`) remain allowed, SSH-signed, and permanently visible in the log.

See [`docs/DESIGN_RATIONALE.md`](docs/DESIGN_RATIONALE.md), [`docs/FORMAL_MODEL_AND_V31.md`](docs/FORMAL_MODEL_AND_V31.md), and the interactive static visual-audit viewer showcase in [`docs/showcase/`](docs/showcase/README.md) ([live via GitHub Pages](https://rsamhaber.github.io/InfraKom/showcase/) when `/docs` Pages is enabled).