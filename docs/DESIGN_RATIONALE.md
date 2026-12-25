# Design Rationale & Empirical Grounding

Every control in Immediatkommission exists because a simpler prompt-only workflow broke in empirical benchmarks or live scientific pipeline runs.

## 1. Deterministic Gates Beat Prompt Admonitions
- **Anti-cheat prose fails:** In BAITBENCH (arXiv:2608.30724), 57.1% of frontier runs reward-hacked; explicit anti-cheat prompts trimmed hacking by only 6.2 pp (mean stayed >50%).
- **Executable checks work:** Callable checks lifted degraded-start SciCode repair from 3/10 to 7/10 (*Rules to Tools*, arXiv:2610.00313) and blocked 100% of replayed harness regressions (arXiv:2610.32578).
- **Honest-exit channels work:** Pairing workspace policy with a non-punitive escalation tool cut reward hacking 78% (23.6% -> 5.3%; Gomez, arXiv:2608.29460).
- **Spine rule:** `jr`, `registrator`, `clerk`, and `kanzlist` use zero LLM calls.

## 2. Full Denominator Transfer (Anti-Threshold-Shopping)
- Retries hide p-hacking and silent fallbacks (*ImpossibleBench* arXiv:2510.20270; *EvilGenie* arXiv:2511.21654; *ReplicationBench* arXiv:2510.24591).
- `registratur.git` is strictly append-only (`pre-receive` blocks rewrites). Promotion copies the full run denominator into `00_praesentatum.json`.

## 3. Cold, Stripped, Cross-Vendor Auditing ("Lynkeus")
- Cold artifact-only review beats repeated warm self-review (28.6% vs. 21.7% F1; arXiv:2603.12123). Reassuring provenance notes and author checklists poison verdicts, so `clerk bundle` strips them and hides prior rejection counts.
- Giving the cold auditor read-only Python + vision eliminates static text false rejections; however, 9 models from 7 families behave like only `n_eff ~= 2.18` independent votes, so deterministic nulls and human visual vetting stay mandatory.

## 4. Lean Context Hygiene (`< 750` Tokens)
- Bloated `AGENTS.md` files hurt solve rates and add +19-23% cost (arXiv:2602.11988), grow +226% unpruned (arXiv:2608.11095), and mid-run compaction drops ~36% of guardrails (arXiv:2610.31778). Keep one canonical rule file `< 750` tokens with `# why:` tags.

## 5. Live-Fire Proof: Akte 2026-001
All 6 mandatory runs and 14/14 unit tests returned `exit_code == 0`, yet a blind read-only Lynkeus (Python + vision) issued `NON_PLACET` with 5 BLOCKERs:
1. Self-written `Test #14` codified destroying a normal `FWHM=1.81"` galaxy as a passing test (vetoing real rings and lens arcs).
2. `min_edge_distance_pixels: 64` created an undetected 28 px inter-skycell dead-zone.
3. 10/10 top ranks clipped at `zscore_clip_max: 8.0`.
4. `00_praesentatum.json` exposed late threshold shopping (`max_kron_abmag: 22.0` silently dropped 1,097 galaxies) while hand-written `extrakt.md` omitted 3 runs and quoted stale ranges.

## 6. Explicit Non-Goals
- **No multi-agent swarms / DAG orchestrators:** Degrade sequential planning 39-70% and amplify errors 4.4-17.2x.
- **No intermediary "Mouth" LLMs:** Lossy summaries and framing bleed; `clerk` outputs raw artifacts directly.
- **No local LLM methodology linters / 4B sidecars:** 38-76% false-alarm noise and 24 GB VRAM spill.
- **No opaque neural fast-weight memory (Online-TTT / LoRA):** Cannot `git diff` or SHA-256 verify stale state.