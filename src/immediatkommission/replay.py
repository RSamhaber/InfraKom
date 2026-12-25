"""Node 2 clean-clone Replay engine (full | smoke | entsiegelung-only)."""

from __future__ import annotations

import math
import shlex
import tempfile
from pathlib import Path
from typing import Any

from .config import SpineConfig
from .denominator import AkteHistory
from .frontmatter import ReskriptSpec
from .git_ops import clone_revision, rmtree_force
from .runner import cleanup_staging, create_runner, hydrate_declared_inputs


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def compare_metrics(
    expected: dict[str, Any] | None,
    actual: dict[str, Any] | None,
    tolerance: dict[str, Any] | None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Compare recorded vs replayed metrics using domain-level tolerances."""
    tol = tolerance or {}
    default_rel = float(tol.get("default_rel", 1e-6))
    default_abs = float(tol.get("default_abs", 1e-9))
    per_metric = tol.get("metrics") or {}
    if not isinstance(per_metric, dict):
        per_metric = {}

    if not expected:
        return True, []
    if not isinstance(actual, dict):
        return False, [{"metric": "*", "ok": False, "reason": "replayed run produced no metrics.json"}]

    details: list[dict[str, Any]] = []
    all_ok = True
    for key in sorted(expected):
        exp_val = expected[key]
        if key not in actual:
            all_ok = False
            details.append({"metric": key, "ok": False, "expected": exp_val, "actual": None, "reason": "missing"})
            continue
        act_val = actual[key]
        spec = per_metric.get(key)
        if not isinstance(spec, dict):
            spec = {}

        if _is_number(exp_val) and _is_number(act_val):
            ev = float(exp_val)
            av = float(act_val)
            if math.isnan(ev) and math.isnan(av):
                details.append({"metric": key, "ok": True, "expected": exp_val, "actual": act_val})
                continue
            if spec.get("exact") is True:
                ok = ev == av
                details.append({"metric": key, "ok": ok, "expected": exp_val, "actual": act_val, "mode": "exact"})
                if not ok:
                    all_ok = False
                continue
            diff = abs(av - ev)
            allowed_abs = float(spec.get("abs", default_abs))
            allowed_rel = float(spec.get("rel", default_rel))
            limit = max(allowed_abs, allowed_rel * abs(ev))
            ok = diff <= limit
            if "min" in spec and av < float(spec["min"]):
                ok = False
            if "max" in spec and av > float(spec["max"]):
                ok = False
            if not ok:
                all_ok = False
            details.append(
                {
                    "metric": key,
                    "ok": ok,
                    "expected": exp_val,
                    "actual": act_val,
                    "abs_diff": diff,
                    "limit": limit,
                }
            )
        else:
            ok = exp_val == act_val
            if not ok:
                all_ok = False
            details.append(
                {
                    "metric": key,
                    "ok": ok,
                    "expected": exp_val,
                    "actual": act_val,
                    "mode": "equality",
                }
            )
    return all_ok, details


def run_replay(
    config: SpineConfig,
    akte_id: str,
    akte_dir: str,
    c_candidate: str,
    reskript_spec: ReskriptSpec,
    primary_run: dict[str, Any],
    control_runs: list[dict[str, Any]],
    history: AkteHistory,
) -> dict[str, Any]:
    """Execute Node 2 clean-clone replay per `reskript_spec.replay_mode`."""
    mode = reskript_spec.replay_mode
    if mode == "entsiegelung-only":
        return {
            "mode": mode,
            "status": "deferred_to_entsiegelung",
            "executed": False,
            "passed": True,
            "candidate_commit": c_candidate,
            "runs": [],
        }

    runner = create_runner(config)
    config.work_root.mkdir(parents=True, exist_ok=True)
    clone_tmp = Path(tempfile.mkdtemp(prefix="ik_replay_clone_", dir=str(config.work_root)))
    try:
        clean_repo = clone_revision(config.registratur_path, clone_tmp / "repo", c_candidate)

        if mode == "smoke":
            smoke_cmd = shlex.split(reskript_spec.replay_smoke_command, posix=True)
            res = runner.execute(
                source_repo=clean_repo,
                akte_dir=akte_dir,
                command=smoke_cmd,
                hydrated_inputs=[],
                verschlusssache_dir=None,
            )
            try:
                passed = res.exit_code == 0
                smoke_entry = {
                    "kind": "smoke",
                    "command": smoke_cmd,
                    "exit_code": res.exit_code,
                    "duration_s": res.duration_s,
                    "metrics": res.metrics,
                    "passed": passed,
                    "stderr_tail": res.stderr[-1000:],
                    "runner_info": res.runner_info,
                }
                return {
                    "mode": mode,
                    "status": "passed" if passed else "failed",
                    "executed": True,
                    "passed": passed,
                    "candidate_commit": c_candidate,
                    "runs": [smoke_entry],
                }
            finally:
                cleanup_staging(res.staging_root)

        # mode == "full"
        targets = [("primary", primary_run)] + [("control", cr) for cr in control_runs]
        run_reports: list[dict[str, Any]] = []
        all_passed = True

        for role, run_entry in targets:
            meta = run_entry.get("meta") or {}
            command = list(run_entry.get("command") or meta.get("command") or [])
            declared_inputs = [
                str(item.get("ref"))
                for item in (meta.get("inputs") or [])
                if isinstance(item, dict) and item.get("ref")
            ]
            inputs_tmp = Path(tempfile.mkdtemp(prefix="ik_replay_in_", dir=str(config.work_root)))
            try:
                hydrated, _ = hydrate_declared_inputs(
                    config.registratur_path,
                    akte_id,
                    declared_inputs,
                    history.runs_by_id,
                    config.artifact_root(),
                    inputs_tmp,
                )
                res = runner.execute(
                    source_repo=clean_repo,
                    akte_dir=akte_dir,
                    command=command,
                    hydrated_inputs=hydrated,
                    verschlusssache_dir=None,
                )
                try:
                    metrics_ok, comparisons = compare_metrics(
                        meta.get("metrics"),
                        res.metrics,
                        reskript_spec.replay_tolerance,
                    )
                    passed = (res.exit_code == 0) and metrics_ok
                    if not passed:
                        all_passed = False
                    run_reports.append(
                        {
                            "role": role,
                            "run_id": run_entry["run_id"],
                            "tag": run_entry["tag"],
                            "command": command,
                            "exit_code": res.exit_code,
                            "duration_s": res.duration_s,
                            "metrics_ok": metrics_ok,
                            "metric_comparisons": comparisons,
                            "passed": passed,
                            "stderr_tail": res.stderr[-1000:],
                            "runner_info": res.runner_info,
                        }
                    )
                finally:
                    cleanup_staging(res.staging_root)
            finally:
                rmtree_force(inputs_tmp)

        return {
            "mode": mode,
            "status": "passed" if all_passed else "failed",
            "executed": True,
            "passed": all_passed,
            "candidate_commit": c_candidate,
            "runs": run_reports,
        }
    finally:
        rmtree_force(clone_tmp)
