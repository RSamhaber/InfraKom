"""Tests for Pflichtläufe, citations, multi-run Vorlage, Calibration/Steady State & Replay modes."""

from __future__ import annotations

import json
from pathlib import Path

from immediatkommission.clerk import main as clerk_main
from immediatkommission.denominator import scan_akte_history
from immediatkommission.git_ops import show_file
from immediatkommission.registrator import main as registrator_main
from immediatkommission.replay import compare_metrics
from conftest import PilotEnv, standard_code_files


def _write_extrakt(env: PilotEnv, content: str, akte_dir: str = "2026-001_pilot_test") -> None:
    p = env.node1_dir / "akten" / akte_dir / "03_konzept" / "extrakt.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _get_runs(env: PilotEnv, akte_id: str = "2026-001") -> list[dict]:
    h = scan_akte_history(
        env.registratur_path,
        akte_id,
        f"refs/heads/akte/{akte_id}",
        env.allowed_signers_path,
        verify_signatures=False,
    )
    return h.runs


def test_pflichtlaeufe_citation_and_multirun_vorlage(pilot_env: PilotEnv) -> None:
    reskript = pilot_env.write_reskript(
        pflichtlaeufe={"null_check": "python code/run_null.py"},
    )
    pilot_env.init_akte(reskript, standard_code_files())

    # Primary & control runs (Pflichtlauf NOT run yet)
    assert pilot_env.run_jr(["python", "code/run_main.py"], vorgang="main") == 0
    assert pilot_env.run_jr(["python", "code/run_control.py"], vorgang="ctrl") == 0
    runs = _get_runs(pilot_env)
    primary_id, ctrl_id = runs[0]["run_id"], runs[1]["run_id"]

    # Update extrakt citing primary + control and sync via a control run (Pflichtlauf still missing!).
    _write_extrakt(pilot_env, f"# Extrakt\n\nPrimary: `runs/{primary_id}`. Control: `runs/{ctrl_id}`.\n")
    assert pilot_env.run_jr(["python", "code/run_control.py"], vorgang="sync-extrakt") == 0

    # Vorlage refused because Pflichtlauf `null_check` has not run.
    rc = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "vorlage",
            "--akte",
            "2026-001",
            "--primary",
            primary_id,
            "--control",
            ctrl_id,
            "--signing-key",
            str(pilot_env.minister_key),
        ]
    )
    assert rc == 7

    # Run Pflichtlauf on same code tree.
    assert pilot_env.run_jr(["python", "code/run_null.py"], vorgang="pflicht") == 0

    # Calibration requires Minister signing key.
    rc_unsigned = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "vorlage",
            "--akte",
            "2026-001",
            "--primary",
            primary_id,
            "--control",
            ctrl_id,
        ]
    )
    assert rc_unsigned == 7

    # Happy multi-run Vorlage in Calibration with signing key!
    rc_ok = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "vorlage",
            "--akte",
            "2026-001",
            "--primary",
            primary_id,
            "--control",
            ctrl_id,
            "--signing-key",
            str(pilot_env.minister_key),
        ]
    )
    assert rc_ok == 0

    eingang = json.loads(
        show_file(
            pilot_env.registratur_path,
            "refs/tags/vorlage/2026-001/001",
            "akten/2026-001_pilot_test/02_eingang.json",
        )
    )
    assert eingang["primary_run"]["run_id"] == primary_id
    assert [c["run_id"] for c in eingang["control_runs"]] == [ctrl_id]
    assert eingang["pflichtlauf_runs"][0]["label"] == "null_check"

    # Modify code/ after Pflichtlauf -> Vorlage must fail because old Pflichtlauf code_tree_sha is stale!
    (pilot_env.node1_dir / "code" / "params.yaml").write_text("flux_threshold: 15.0\n", encoding="utf-8")
    assert pilot_env.run_jr(["python", "code/run_main.py"], vorgang="new-code") == 0
    new_primary = _get_runs(pilot_env)[-1]["run_id"]
    _write_extrakt(pilot_env, f"# Extrakt\n\nPrimary: `runs/{new_primary}`.\n")
    assert pilot_env.run_jr(["python", "code/run_control.py"], vorgang="sync") == 0
    rc_stale = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "vorlage",
            "--akte",
            "2026-001",
            "--primary",
            new_primary,
            "--signing-key",
            str(pilot_env.minister_key),
        ]
    )
    assert rc_stale == 7

    # Minister drops the Pflichtlauf via signed Nachtrag -> Vorlage now passes.
    assert (
        registrator_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "nachtrag",
                "--akte",
                "2026-001",
                "--note",
                "Drop null_check for pilot delta.",
                "--drop-pflichtlauf",
                "null_check",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    # Switch to Steady State -> unsigned Vorlage nomination passes!
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "set-mode",
                "--mode",
                "steady_state",
            ]
        )
        == 0
    )
    rc_steady = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "vorlage",
            "--akte",
            "2026-001",
            "--primary",
            new_primary,
        ]
    )
    assert rc_steady == 0


def test_orphan_and_zero_citation_gates(pilot_env: PilotEnv) -> None:
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, standard_code_files())

    # 1. Zero-citation bypass (no citation to primary run).
    _write_extrakt(pilot_env, "# Extrakt\n\nTrust me, it worked.\n")
    assert pilot_env.run_jr(["python", "code/run_main.py"]) == 0
    pid = _get_runs(pilot_env)[0]["run_id"]
    rc_zero = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "vorlage",
            "--akte",
            "2026-001",
            "--primary",
            pid,
            "--signing-key",
            str(pilot_env.minister_key),
        ]
    )
    assert rc_zero == 7

    # 2. Orphan citation (citing nonexistent run ID).
    _write_extrakt(pilot_env, f"# Extrakt\n\nPrimary: `runs/{pid}` and bogus `runs/deadbeef9999`.\n")
    assert pilot_env.run_jr(["python", "code/run_null.py"]) == 0
    rc_orphan = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "vorlage",
            "--akte",
            "2026-001",
            "--primary",
            pid,
            "--signing-key",
            str(pilot_env.minister_key),
        ]
    )
    assert rc_orphan == 7


def test_replay_modes_smoke_entsiegelung_only_and_tolerance(pilot_env: PilotEnv) -> None:
    # Unit test compare_metrics tolerance
    ok, _ = compare_metrics({"flux": 100.0, "n": 2}, {"flux": 100.0005, "n": 2}, {"default_rel": 1e-4})
    assert ok is True
    bad, _ = compare_metrics({"flux": 100.0, "n": 2}, {"flux": 101.0, "n": 2}, {"default_rel": 1e-4})
    assert bad is False

    # Smoke mode pass
    reskript_s = pilot_env.write_reskript(
        akte_id="2026-010",
        slug="smoke_ok",
        replay_mode="smoke",
        smoke_command="python code/run_null.py",
    )
    pilot_env.init_akte(reskript_s, standard_code_files(), akte_id="2026-010")
    assert pilot_env.run_jr(["python", "code/run_main.py"], akte_id="2026-010") == 0
    pid_s = _get_runs(pilot_env, "2026-010")[0]["run_id"]
    _write_extrakt(pilot_env, f"# Extrakt\n\nPrimary: `runs/{pid_s}`.\n", akte_dir="2026-010_smoke_ok")
    assert pilot_env.run_jr(["python", "code/run_null.py"], akte_id="2026-010") == 0
    assert (
        registrator_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "vorlage",
                "--akte",
                "2026-010",
                "--primary",
                pid_s,
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    praes_s = json.loads(
        show_file(
            pilot_env.registratur_path,
            "refs/tags/vorlage/2026-010/001",
            "akten/2026-010_smoke_ok/00_praesentatum.json",
        )
    )
    assert praes_s["replay"]["mode"] == "smoke"
    assert praes_s["replay"]["passed"] is True

    # entsiegelung-only mode
    reskript_e = pilot_env.write_reskript(
        akte_id="2026-011",
        slug="deferred",
        replay_mode="entsiegelung-only",
    )
    pilot_env.init_akte(reskript_e, standard_code_files(), akte_id="2026-011")
    assert pilot_env.run_jr(["python", "code/run_main.py"], akte_id="2026-011") == 0
    pid_e = _get_runs(pilot_env, "2026-011")[0]["run_id"]
    _write_extrakt(pilot_env, f"# Extrakt\n\nPrimary: `runs/{pid_e}`.\n", akte_dir="2026-011_deferred")
    assert pilot_env.run_jr(["python", "code/run_null.py"], akte_id="2026-011") == 0
    assert (
        registrator_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "vorlage",
                "--akte",
                "2026-011",
                "--primary",
                pid_e,
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    praes_e = json.loads(
        show_file(
            pilot_env.registratur_path,
            "refs/tags/vorlage/2026-011/001",
            "akten/2026-011_deferred/00_praesentatum.json",
        )
    )
    assert praes_e["replay"]["mode"] == "entsiegelung-only"
    assert praes_e["replay"]["executed"] is False
    assert praes_e["replay"]["status"] == "deferred_to_entsiegelung"
