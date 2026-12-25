"""Pure-Registratur DAG analyzer: denominator, run caps, Pflichtläufe & citations."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .frontmatter import ReskriptSpec
from .git_ops import (
    commit_sha_for_ref,
    commit_subject_and_body,
    list_tags,
    parse_trailers,
    rev_exists,
    rev_list_commits,
    show_file,
    tree_sha,
)
from .signatures import verify_commit_signature, verify_tag_signature

_RUN_PATH_RE = re.compile(r"\bruns/([0-9a-f]{7,40})\b")
_JR_TAG_RE = re.compile(r"\bjr/(\d{4}-\d{3})/(\d{1,6})\b")
_RUN_BRACKET_RE = re.compile(r"\[run:([0-9a-f]{7,40})\]", re.IGNORECASE)
_RUN_LABEL_RE = re.compile(r"\brun(?:\s+id)?[:\s#-]+`?([0-9a-f]{7,40})`?", re.IGNORECASE)
_BACKTICK_HEX12_RE = re.compile(r"`([0-9a-f]{12})`")


@dataclass(frozen=True)
class AkteHistory:
    akte_id: str
    reskript_commit: str
    end_rev: str
    runs: list[dict[str, Any]]
    runs_by_id: dict[str, dict[str, Any]]
    runs_by_tag: dict[str, dict[str, Any]]
    denominator: dict[str, Any]
    all_runs_table: list[dict[str, Any]]
    commit_log: list[dict[str, Any]]
    max_seq: int


@dataclass(frozen=True)
class CapStatus:
    allowed: bool
    reason: str
    checkpoint_ref: str
    checkpoint_commit: str
    runs_since_checkpoint: int
    consecutive_failures: int
    max_runs_since_checkpoint: int
    max_consecutive_failures: int
    strikes: int


@dataclass(frozen=True)
class PflichtlaufReport:
    ok: bool
    results: list[dict[str, Any]] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CitationReport:
    ok: bool
    cited_run_ids: list[str] = field(default_factory=list)
    orphan_citations: list[str] = field(default_factory=list)
    primary_cited: bool = False
    errors: list[str] = field(default_factory=list)


def _normalize_cmd(cmd: list[str] | str) -> list[str]:
    if isinstance(cmd, list):
        return [str(x) for x in cmd]
    return shlex.split(cmd, posix=True)


def scan_akte_history(
    registratur_path: Path,
    akte_id: str,
    end_rev: str,
    allowed_signers: Path,
    *,
    verify_signatures: bool = True,
) -> AkteHistory:
    """Walk `reskript/<akte_id>..end_rev` on the bare Registratur."""
    reskript_tag = f"reskript/{akte_id}"
    reskript_commit = commit_sha_for_ref(registratur_path, f"refs/tags/{reskript_tag}")
    end_commit = commit_sha_for_ref(registratur_path, end_rev)

    # Map jr tag target commits to tag names.
    tag_by_commit: dict[str, str] = {}
    max_seq = 0
    for tag in list_tags(registratur_path, f"jr/{akte_id}/*"):
        suffix = tag.rsplit("/", 1)[-1]
        if suffix.isdigit():
            max_seq = max(max_seq, int(suffix))
        tc = commit_sha_for_ref(registratur_path, f"refs/tags/{tag}")
        tag_by_commit[tc] = tag

    commits = rev_list_commits(registratur_path, f"{reskript_commit}..{end_commit}")
    runs_by_id: dict[str, dict[str, Any]] = {}
    runs_order: list[str] = []
    commit_log: list[dict[str, Any]] = []

    for csha in commits:
        subj, body = commit_subject_and_body(registratur_path, csha)
        trailers = parse_trailers(body)
        if verify_signatures:
            sig_info = verify_commit_signature(registratur_path, csha, allowed_signers)
            sig_valid = sig_info.valid
            sig_principal = sig_info.principal if sig_info.valid else ""
        else:
            sig_valid = False
            sig_principal = ""
        kind = trailers.get("IK-Kind", "")
        commit_log.append(
            {
                "commit": csha,
                "short": csha[:12],
                "subject": subj,
                "kind": kind,
                "vorgang": trailers.get("IK-Vorgang", ""),
                "minister_signed": sig_valid,
                "signer_principal": sig_principal,
            }
        )

        if kind == "jr-pre":
            run_id = trailers.get("IK-Run-ID") or csha[:12]
            seq_raw = trailers.get("IK-Seq", "0")
            seq = int(seq_raw) if seq_raw.isdigit() else 0
            max_seq = max(max_seq, seq)
            cmd_json = trailers.get("IK-Command-JSON", "")
            try:
                cmd_list = json.loads(cmd_json) if cmd_json else []
            except json.JSONDecodeError:
                cmd_list = []
            code_tree = tree_sha(registratur_path, csha, "code") or ""
            runs_by_id[run_id] = {
                "run_id": run_id,
                "seq": seq,
                "tag": f"jr/{akte_id}/{seq:04d}" if seq else "",
                "c_pre": csha,
                "c_post": None,
                "status": "unclosed",
                "vorgang": trailers.get("IK-Vorgang", ""),
                "note": trailers.get("IK-Note", ""),
                "command": cmd_list,
                "exit_code": None,
                "duration_s": None,
                "metrics": None,
                "code_tree_sha": code_tree,
                "minister_signed": sig_valid,
                "meta": None,
            }
            runs_order.append(run_id)
        elif kind == "jr-post":
            run_id = trailers.get("IK-Run-ID", "")
            if not run_id or run_id not in runs_by_id:
                continue
            entry = runs_by_id[run_id]
            entry["c_post"] = csha
            entry["status"] = "closed"
            if csha in tag_by_commit:
                entry["tag"] = tag_by_commit[csha]
            exit_raw = trailers.get("IK-Exit-Code", "")
            if exit_raw.lstrip("-").isdigit():
                entry["exit_code"] = int(exit_raw)
            meta_text = show_file(registratur_path, csha, f"runs/{run_id}/meta.json")
            if meta_text:
                try:
                    meta = json.loads(meta_text)
                except json.JSONDecodeError:
                    meta = None
                if isinstance(meta, dict):
                    entry["meta"] = meta
                    entry["exit_code"] = meta.get("exit_code", entry["exit_code"])
                    entry["duration_s"] = meta.get("duration_s")
                    entry["metrics"] = meta.get("metrics")
                    entry["command"] = meta.get("command") or entry["command"]
                    entry["vorgang"] = meta.get("vorgang") or entry["vorgang"]
                    entry["note"] = meta.get("note") or entry["note"]
                    entry["code_tree_sha"] = meta.get("code_tree_sha") or entry["code_tree_sha"]
            entry["minister_signed"] = bool(entry["minister_signed"] or sig_valid)

    runs = [runs_by_id[rid] for rid in runs_order]
    runs_by_tag = {r["tag"]: r for r in runs if r.get("tag")}

    runs_by_vorgang: dict[str, int] = {}
    closed_runs = 0
    unclosed_runs = 0
    exit_zero_runs = 0
    nonzero_runs = 0
    for r in runs:
        vg = r.get("vorgang") or "(untagged)"
        runs_by_vorgang[vg] = runs_by_vorgang.get(vg, 0) + 1
        if r["status"] == "unclosed":
            unclosed_runs += 1
        else:
            closed_runs += 1
            if r.get("exit_code") == 0:
                exit_zero_runs += 1
            else:
                nonzero_runs += 1

    denominator = {
        "akte_id": akte_id,
        "reskript_commit": reskript_commit,
        "end_commit": end_commit,
        "total_runs": len(runs),
        "closed_runs": closed_runs,
        "unclosed_runs": unclosed_runs,
        "exit_zero_runs": exit_zero_runs,
        "nonzero_runs": nonzero_runs,
        "runs_by_vorgang": dict(sorted(runs_by_vorgang.items())),
    }

    all_runs_table = [
        {
            "run_id": r["run_id"],
            "seq": r["seq"],
            "tag": r["tag"],
            "vorgang": r["vorgang"],
            "command": " ".join(r["command"]) if isinstance(r["command"], list) else str(r["command"]),
            "exit_code": r["exit_code"],
            "status": r["status"],
            "duration_s": r["duration_s"],
            "metrics": r["metrics"],
            "code_tree_sha": r["code_tree_sha"],
            "minister_signed": r["minister_signed"],
        }
        for r in runs
    ]

    return AkteHistory(
        akte_id=akte_id,
        reskript_commit=reskript_commit,
        end_rev=end_commit,
        runs=runs,
        runs_by_id=runs_by_id,
        runs_by_tag=runs_by_tag,
        denominator=denominator,
        all_runs_table=all_runs_table,
        commit_log=commit_log,
        max_seq=max_seq,
    )


def check_run_cap(
    registratur_path: Path,
    akte_id: str,
    reskript_spec: ReskriptSpec,
    allowed_signers: Path,
    *,
    strikes: int = 0,
    akte_state: str = "BEARBEITUNG",
) -> CapStatus:
    """Enforce Verwaltungsgrenze run cap since latest checkpoint."""
    branch_ref = f"refs/heads/akte/{akte_id}"
    head_commit = commit_sha_for_ref(registratur_path, branch_ref)
    reskript_ref = f"reskript/{akte_id}"
    reskript_commit = commit_sha_for_ref(registratur_path, f"refs/tags/{reskript_ref}")

    checkpoint_commits: dict[str, str] = {reskript_commit: reskript_ref}
    for vtag in list_tags(registratur_path, f"vorlage/{akte_id}/*"):
        if rev_exists(registratur_path, f"refs/tags/{vtag}"):
            checkpoint_commits[commit_sha_for_ref(registratur_path, f"refs/tags/{vtag}")] = vtag
    for itag in list_tags(registratur_path, f"impasse/{akte_id}/*"):
        # Only verified Minister SSH-signed impasse tags reset the run-cap budget.
        sig = verify_tag_signature(registratur_path, itag, allowed_signers)
        if sig.valid:
            checkpoint_commits[commit_sha_for_ref(registratur_path, f"refs/tags/{itag}")] = itag

    # Walk backwards from HEAD to find the most recent checkpoint commit on the branch.
    all_commits = rev_list_commits(registratur_path, f"{reskript_commit}..{head_commit}")
    latest_cp_commit = reskript_commit
    latest_cp_ref = reskript_ref
    for csha in all_commits:
        if csha in checkpoint_commits:
            latest_cp_commit = csha
            latest_cp_ref = checkpoint_commits[csha]

    window_commits = set(rev_list_commits(registratur_path, f"{latest_cp_commit}..{head_commit}"))
    history = scan_akte_history(
        registratur_path, akte_id, head_commit, allowed_signers, verify_signatures=False
    )
    window_runs = [r for r in history.runs if r["c_pre"] in window_commits]

    runs_since_cp = len(window_runs)
    consecutive_failures = 0
    for r in reversed(window_runs):
        if r["status"] == "unclosed" or r.get("exit_code") != 0:
            consecutive_failures += 1
        else:
            break

    max_runs = reskript_spec.max_runs_since_checkpoint
    max_fail = reskript_spec.max_consecutive_failures

    if akte_state == "IMPASSE" or strikes >= 2:
        return CapStatus(
            allowed=False,
            reason=f"Akte {akte_id} is halted in IMPASSE (strikes={strikes}). Awaiting signed Minister ruling.",
            checkpoint_ref=latest_cp_ref,
            checkpoint_commit=latest_cp_commit,
            runs_since_checkpoint=runs_since_cp,
            consecutive_failures=consecutive_failures,
            max_runs_since_checkpoint=max_runs,
            max_consecutive_failures=max_fail,
            strikes=strikes,
        )
    if runs_since_cp >= max_runs:
        return CapStatus(
            allowed=False,
            reason=(
                f"Verwaltungsgrenze hit: {runs_since_cp}/{max_runs} runs since checkpoint "
                f"{latest_cp_ref}. Write IMPASSE.md and await signed Minister ruling."
            ),
            checkpoint_ref=latest_cp_ref,
            checkpoint_commit=latest_cp_commit,
            runs_since_checkpoint=runs_since_cp,
            consecutive_failures=consecutive_failures,
            max_runs_since_checkpoint=max_runs,
            max_consecutive_failures=max_fail,
            strikes=strikes,
        )
    if consecutive_failures >= max_fail:
        return CapStatus(
            allowed=False,
            reason=(
                f"Verwaltungsgrenze hit: {consecutive_failures}/{max_fail} consecutive failures "
                f"since checkpoint {latest_cp_ref}. Write IMPASSE.md and await signed Minister ruling."
            ),
            checkpoint_ref=latest_cp_ref,
            checkpoint_commit=latest_cp_commit,
            runs_since_checkpoint=runs_since_cp,
            consecutive_failures=consecutive_failures,
            max_runs_since_checkpoint=max_runs,
            max_consecutive_failures=max_fail,
            strikes=strikes,
        )
    return CapStatus(
        allowed=True,
        reason="ok",
        checkpoint_ref=latest_cp_ref,
        checkpoint_commit=latest_cp_commit,
        runs_since_checkpoint=runs_since_cp,
        consecutive_failures=consecutive_failures,
        max_runs_since_checkpoint=max_runs,
        max_consecutive_failures=max_fail,
        strikes=strikes,
    )


def check_pflichtlaeufe(
    history: AkteHistory,
    candidate_code_tree_sha: str,
    pflichtlaeufe: dict[str, str],
) -> PflichtlaufReport:
    """Require every declared Pflichtlauf to have an exit-0 run matching `candidate_code_tree_sha`."""
    results: list[dict[str, Any]] = []
    missing: list[str] = []
    for label, required_cmd_str in pflichtlaeufe.items():
        req_argv = _normalize_cmd(required_cmd_str)
        matched_run: dict[str, Any] | None = None
        for r in reversed(history.runs):
            if r["status"] != "closed":
                continue
            if r.get("exit_code") != 0:
                continue
            if r.get("code_tree_sha") != candidate_code_tree_sha:
                continue
            if _normalize_cmd(r.get("command") or []) == req_argv:
                matched_run = r
                break
        if matched_run is not None:
            results.append(
                {
                    "label": label,
                    "command": required_cmd_str,
                    "satisfied": True,
                    "run_id": matched_run["run_id"],
                    "tag": matched_run["tag"],
                    "code_tree_sha": matched_run["code_tree_sha"],
                }
            )
        else:
            missing.append(label)
            results.append(
                {
                    "label": label,
                    "command": required_cmd_str,
                    "satisfied": False,
                    "run_id": None,
                    "tag": None,
                    "code_tree_sha": candidate_code_tree_sha,
                }
            )
    return PflichtlaufReport(ok=len(missing) == 0, results=results, missing=missing)


def _extract_citations(text: str, akte_id: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(token: str) -> None:
        tok = token.strip()
        if tok and tok not in seen:
            seen.add(tok)
            found.append(tok)

    for m in _RUN_PATH_RE.finditer(text):
        _add(m.group(1).lower())
    for m in _JR_TAG_RE.finditer(text):
        if m.group(1) == akte_id:
            _add(f"jr/{m.group(1)}/{int(m.group(2)):04d}")
    for m in _RUN_BRACKET_RE.finditer(text):
        _add(m.group(1).lower())
    for m in _RUN_LABEL_RE.finditer(text):
        tok = m.group(1).lower()
        # Require at least one digit to avoid plain English hex words like "decafed".
        if any(ch.isdigit() for ch in tok):
            _add(tok)
    for m in _BACKTICK_HEX12_RE.finditer(text):
        tok = m.group(1).lower()
        if any(ch.isdigit() for ch in tok) and any(ch in "abcdef" for ch in tok):
            _add(tok)
    return found


def resolve_run_ref(history: AkteHistory, ref: str) -> dict[str, Any] | None:
    """Resolve a run_id (full or >=7 prefix) or jr/<akte>/<seq> tag within `history`."""
    clean = ref.strip()
    if clean.startswith("jr/"):
        if clean in history.runs_by_tag:
            return history.runs_by_tag[clean]
        # Allow unpadded seq lookup like jr/2026-001/1
        parts = clean.split("/")
        if len(parts) == 3 and parts[2].isdigit():
            norm = f"jr/{parts[1]}/{int(parts[2]):04d}"
            return history.runs_by_tag.get(norm)
        return None
    low = clean.lower()
    matches = [r for rid, r in history.runs_by_id.items() if rid == low or rid.startswith(low)]
    if len(matches) == 1:
        return matches[0]
    return None


def check_citations(
    konzept_files: dict[str, str],
    history: AkteHistory,
    primary_run_id: str,
) -> CitationReport:
    """Check orphan citations and ensure primary promoted run is cited in `03_konzept/`."""
    errors: list[str] = []
    if not any(path.endswith("/extrakt.md") or path == "extrakt.md" for path in konzept_files):
        errors.append("Missing required 03_konzept/extrakt.md")

    cited_run_ids: list[str] = []
    cited_set: set[str] = set()
    orphans: list[str] = []
    orphan_set: set[str] = set()

    for rel_path in sorted(konzept_files):
        content = konzept_files[rel_path]
        tokens = _extract_citations(content, history.akte_id)
        for tok in tokens:
            resolved = resolve_run_ref(history, tok)
            if resolved is None:
                if tok not in orphan_set:
                    orphan_set.add(tok)
                    orphans.append(tok)
            else:
                rid = resolved["run_id"]
                if rid not in cited_set:
                    cited_set.add(rid)
                    cited_run_ids.append(rid)

    if orphans:
        errors.append(f"Orphan run citation(s) not found in Akte jr history: {orphans}")

    primary_cited = primary_run_id in cited_set
    if not primary_cited:
        errors.append(
            f"Primary promoted run {primary_run_id} is not cited anywhere in 03_konzept/"
        )

    return CitationReport(
        ok=len(errors) == 0,
        cited_run_ids=cited_run_ids,
        orphan_citations=orphans,
        primary_cited=primary_cited,
        errors=errors,
    )
