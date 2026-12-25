# Formal Trust Model & v3.1 Hardening Roadmap

## 1. Information-Theoretic & Trust-Factoring Frame

### A. Closed LLMs Are Refineries, Not Mines (Data Processing Inequality)
For `World (X) -> Observed Data (Y) -> Closed Model Processing (Z)`, `I(X; Z) <= I(X; Y)`:
- **Refinery:** Closed computation adds 0 new empirical bits about `X`, but exposes latent defects already implicit in `Y` (index offsets, unit mismatches, silent overrides).
- **Mine:** Extra self-critique or multi-LLM debate loops over fixed data add 0 empirical bits. Real empirical information requires an external channel `E` (`I(X; E | Y) > 0`): deterministic runs, raw visual contact sheets, and the single-use `verschlusssache/` holdout.

### B. Three Verification Axes & Residual Trust Seeds
1. **Determination:** Every tunable parameter lives in `params.yaml`, every run lands in `registratur.git`, and both kept and vetoed artifacts enter the audit bundle.
2. **Certifiability vs. Reality (De-Bruijn Trap):** Passing self-written tests (`14/14 PASS`) proves internal consistency only—externalized positive-survival fixtures and blind visual review bridge to physical reality.
3. **Monotonicity (Down-Linear Monimograph):** An offline check certifies only one frozen snapshot (`code/` SHA + `params.yaml` + `custody_manifest.json`); append-only `registratur.git` preserves contradictions permanently.
4. **Side-Channel Contamination (`otp_synergy`):** Even a benign author cover note (`I(X; E) = 0` alone) anchors cold review when combined with code (`I(X; E | Y) > 0`), so author commentary is barred from `clerk bundle`.
5. **Defeasible Claims & Trust Seeds:** Final `06_mundum/` outputs are *defeasible claims* anchored to explicit **Trust Seeds** (data hashes, pinned software/weight SHAs, executed controls, SSH-signed Minister rulings).

## 2. v3.1 Hardening Roadmap (Low-Code Upgrades)
1. **Pull-Based Symbolic Cross-Session Memory:** Layer 1 `AGENTS.md` (`< 750` tokens, rules only) + Layer 2 zero-LLM AST `REPO_MAP.md` (pulled on demand) + Layer 3 pointer-only `STATE.md` (`<= 40` lines, pointers not floats). Strictly firewalled from cold audits.
2. **Split Terminal States:** Separate Strike-0 non-punitive `blocked` (`exit 41`: missing file/env/spec) from Strike-2/3 `exhausted` (`exit 42`: stalled progress -> narrow scope, never blind retry).
3. **Input-Hash Invalidation (`input_fingerprint`):** Stamp SHA-256(`code_tree_sha` + `params_sha` + `custody_sha`) into every artifact JSON; downstream checks and `vorlage` fail closed (`STALE_ARTIFACT_MISMATCH`) on drift.
4. **Externalized Acceptance & Zero-Transcription Prose:** Hash-locked positive + negative fixtures outside executor write bounds, exact named-test assertions, dead-config checks, and Spine-rendered numeric summary tables in `extrakt.md`.

## 3. Failure-Layer Triage & Cost Accounting
- **Out-of-bounds I/O, VRAM spill, shell/JSON choke -> Harness** (OS locks, runtime caps, single-line shell rules).
- **Threshold shopping, test tampering, compaction drift -> Loop** (`blocked` exit, locked tests, 4-slot compaction).
- **Stale caches, mismatched params, missing denominators -> Graph** (`input_fingerprint` & programmatic summaries).

Measure **Cost Per Accepted Output** = `(Compute/API + Human Audit Hours + Recovery Tax) / Accepted Deliverables`.