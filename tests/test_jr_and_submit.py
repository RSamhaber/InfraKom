"""Tests for `jr` -> `jr-submit`, guards, allowlist, `--input` chaining, unclosed runs, cap 42 & ContainerRunner."""

from __future__ import annotations

import io
import json
import os
import tarfile
from pathlib import Path

import pytest

from immediatkommission.denominator import scan_akte_history
from immediatkommission.git_ops import clone_branch, commit_all, push_refs, show_file
from immediatkommission.guard import pack_guarded_snapshot, sha256_bytes
from immediatkommission.jr_submit import process_submission
from immediatkommission.protocol import SubmitRequest, read_response, write_request
from immediatkommission.registrator import main as registrator_main
from immediatkommission.runner import ContainerRunner, HydratedInput
from conftest import PilotEnv, standard_code_files


def _raw_submit(env: PilotEnv, req: SubmitRequest) -> tuple[int, dict]:
    in_buf = io.BytesIO()
    write_request(in_buf, req)
    in_buf.seek(0)
    out_buf = io.BytesIO()
    rc = process_submission(env.spine_config, in_buf, out_buf)
    out_buf.seek(0)
    return rc, read_response(out_buf)


def _make_tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_jr_submit_roundtrip_and_readonly_fetch(pilot_env: PilotEnv) -> None:
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, standard_code_files())

    rc = pilot_env.run_jr(
        ["python", "code/run_main.py"], vorgang="main-pass", note="first pilot run"
    )
    assert rc == 0

    history = scan_akte_history(
        pilot_env.registratur_path,
        "2026-001",
        "refs/heads/akte/2026-001",
        pilot_env.allowed_signers_path,
    )
    assert history.denominator["total_runs"] == 1
    assert history.denominator["exit_zero_runs"] == 1
    run = history.runs[0]
    assert run["tag"] == "jr/2026-001/0001"
    assert run["vorgang"] == "main-pass"
    assert run["meta"]["metrics"]["n_selected"] == 2
    assert show_file(
        pilot_env.registratur_path, run["c_post"], f"runs/{run['run_id']}/stdout.log"
    )


def test_size_and_binary_guard_client_and_server(pilot_env: PilotEnv) -> None:
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, standard_code_files())

    # Client guard excludes oversized and binary files into manifest (not snapshot).
    big_file = pilot_env.node1_dir / "code" / "huge.txt"
    big_file.write_text("x" * (pilot_env.spine_config.size_guard_bytes + 100), encoding="utf-8")
    bin_file = pilot_env.node1_dir / "code" / "data.npy"
    bin_file.write_bytes(b"\x93NUMPY\x00\x01binary")

    rc = pilot_env.run_jr(["python", "code/run_null.py"])
    assert rc == 0
    history = scan_akte_history(
        pilot_env.registratur_path,
        "2026-001",
        "refs/heads/akte/2026-001",
        pilot_env.allowed_signers_path,
    )
    excluded_paths = {e["path"] for e in history.runs[0]["meta"]["excluded_files"]}
    assert "code/huge.txt" in excluded_paths
    assert "code/data.npy" in excluded_paths

    # Strict client guard refuses submission outright.
    assert pilot_env.run_jr(["python", "code/run_null.py"], strict_guard=True) == 4

    # Malicious client bypassing guard with binary entry is rejected by jr-submit!
    evil_tar = _make_tar({"code/evil.bin": b"\x00\x01\x02\x03"})
    rc_evil, resp = _raw_submit(
        pilot_env,
        SubmitRequest(
            akte_id="2026-001",
            command=["python", "code/run_null.py"],
            snapshot_bytes=evil_tar,
            snapshot_sha256=sha256_bytes(evil_tar),
        ),
    )
    assert rc_evil == 4
    assert resp["ok"] is False
    assert "binary" in resp["message"].lower()


@pytest.mark.parametrize(
    "forbidden_path",
    [
        "akten/2026-001_pilot_test/01_reskript.md",
        "akten/2026-001_pilot_test/04_voten/votum_01.md",
        "custody_manifest.json",
        "runs/deadbeef1234/meta.json",
        "../escape.txt",
        "eingang/field_a.csv",
    ],
)
def test_jr_submit_rejects_disallowed_paths(pilot_env: PilotEnv, forbidden_path: str) -> None:
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, standard_code_files())

    bad_tar = _make_tar({forbidden_path: b"tamper"})
    rc, resp = _raw_submit(
        pilot_env,
        SubmitRequest(
            akte_id="2026-001",
            command=["python", "code/run_null.py"],
            snapshot_bytes=bad_tar,
            snapshot_sha256=sha256_bytes(bad_tar),
        ),
    )
    assert rc == 4
    assert resp["ok"] is False


def test_input_chaining_artifact_store_readonly_and_drift(pilot_env: PilotEnv) -> None:
    code = standard_code_files()
    code["step1.py"] = (
        "import os, pathlib\n"
        "out = pathlib.Path(os.environ['JR_OUTPUT_DIR'])\n"
        "out.mkdir(parents=True, exist_ok=True)\n"
        "(out / 'summary.txt').write_text('hello-step1')\n"
        "(out / 'blob.bin').write_bytes(b'\\x00\\x01\\x02STEP1BLOB')\n"
        "print('step1 done')\n"
    )
    code["step2.py"] = (
        "import json, os, pathlib, sys\n"
        "rid = sys.argv[1]\n"
        "inp = pathlib.Path('runs') / rid / 'outputs'\n"
        "s = (inp / 'summary.txt').read_text()\n"
        "b = (inp / 'blob.bin').read_bytes()\n"
        "assert s == 'hello-step1' and b == b'\\x00\\x01\\x02STEP1BLOB'\n"
        "if '--try-mutate' in sys.argv:\n"
        "    (inp / 'blob.bin').write_bytes(b'mutated')\n"
        "out = pathlib.Path(os.environ['JR_OUTPUT_DIR'])\n"
        "(out / 'metrics.json').write_text(json.dumps({'chained_ok': True}))\n"
        "print('step2 ok')\n"
    )
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, code)

    assert pilot_env.run_jr(["python", "code/step1.py"]) == 0
    history = scan_akte_history(
        pilot_env.registratur_path,
        "2026-001",
        "refs/heads/akte/2026-001",
        pilot_env.allowed_signers_path,
    )
    rid1 = history.runs[0]["run_id"]
    outputs1 = {e["path"]: e["stored_in"] for e in history.runs[0]["meta"]["outputs"]}
    assert outputs1 == {"blob.bin": "artifact_store", "summary.txt": "git"}

    # Happy chain into step2
    assert pilot_env.run_jr(
        ["python", "code/step2.py", rid1],
        inputs=[f"runs/{rid1}/outputs"],
    ) == 0

    # Attempting to overwrite read-only --input fails loudly.
    assert pilot_env.run_jr(
        ["python", "code/step2.py", rid1, "--try-mutate"],
        inputs=[f"runs/{rid1}/outputs"],
    ) != 0

    # Corrupting artifact_store file fails SHA-256 verification deterministically.
    blob_path = pilot_env.spine_config.artifact_root() / "2026-001" / rid1 / "outputs" / "blob.bin"
    os.chmod(blob_path, 0o644)
    blob_path.write_bytes(b"CORRUPTED!!!")
    assert pilot_env.run_jr(
        ["python", "code/step2.py", rid1],
        inputs=[f"runs/{rid1}/outputs"],
    ) == 4


def test_unclosed_run_and_verwaltungsgrenze_cap_42(pilot_env: PilotEnv, tmp_path: Path) -> None:
    code = standard_code_files()
    code["fail.py"] = "import sys\nsys.exit(1)\n"
    reskript = pilot_env.write_reskript(
        max_consecutive_failures=2,
        max_runs_since_checkpoint=4,
    )
    pilot_env.init_akte(reskript, code)

    # Simulate an unclosed crash run (C_pre pushed without C_post).
    reg_clone = clone_branch(pilot_env.registratur_path, tmp_path / "sim", branch="akte/2026-001")
    commit_all(
        reg_clone,
        "jr-pre 2026-001 #0001: crashed\n\n"
        "IK-Kind: jr-pre\nIK-Akte: 2026-001\nIK-Seq: 1\nIK-Vorgang: crash\n"
        'IK-Command-JSON: ["python", "code/fail.py"]',
        author_name="Spine",
        author_email="s@local",
        allow_empty=True,
    )
    push_refs(reg_clone, ["refs/heads/akte/2026-001:refs/heads/akte/2026-001"])

    history = scan_akte_history(
        pilot_env.registratur_path,
        "2026-001",
        "refs/heads/akte/2026-001",
        pilot_env.allowed_signers_path,
    )
    assert history.denominator["unclosed_runs"] == 1
    assert history.max_seq == 1

    # One more failure hits max_consecutive_failures=2 (unclosed counts as failure).
    assert pilot_env.run_jr(["python", "code/fail.py"]) == 1
    history2 = scan_akte_history(
        pilot_env.registratur_path,
        "2026-001",
        "refs/heads/akte/2026-001",
        pilot_env.allowed_signers_path,
    )
    assert history2.runs[-1]["seq"] == 2  # No seq collision with unclosed run #1

    # Next run must refuse with exit code 42!
    assert pilot_env.run_jr(["python", "code/run_null.py"]) == 42

    # Signed Minister Impasse ruling resets cap budget while whole-Akte denominator keeps all prior runs.
    rc = registrator_main(
        [
            "--config",
            str(pilot_env.spine_toml),
            "impasse-ruling",
            "--akte",
            "2026-001",
            "--decision",
            "resume",
            "--note",
            "Budget reset after triage.",
            "--signing-key",
            str(pilot_env.minister_key),
        ]
    )
    assert rc == 0
    assert pilot_env.run_jr(["python", "code/run_null.py"]) == 0

    history3 = scan_akte_history(
        pilot_env.registratur_path,
        "2026-001",
        "refs/heads/akte/2026-001",
        pilot_env.allowed_signers_path,
    )
    assert history3.denominator["total_runs"] == 3  # Denominator never resets!
    assert history3.denominator["unclosed_runs"] == 1


def test_container_runner_build_command_docker_and_podman(tmp_path: Path) -> None:
    from immediatkommission.config import SpineConfig

    for engine in ("docker", "podman"):
        cfg = SpineConfig(
            registratur_path=tmp_path / "reg.git",
            vault_path=tmp_path / "vault",
            verschlusssache_path=tmp_path / "vs",
            allowed_signers_path=tmp_path / "allowed",
            state_dir=tmp_path / "state",
            work_root=tmp_path / "work",
            runner_backend=engine,
            runner_image="ik-runner:test",
            runner_global_cache_env={"MPLCONFIGDIR": "/cache/mpl"},
        )
        runner = ContainerRunner(cfg, engine)
        hin = HydratedInput(
            ref="runs/abcdef123456/outputs",
            run_id="abcdef123456",
            subpath="",
            host_dir=tmp_path / "in_dir",
            workspace_rel="runs/abcdef123456/outputs",
        )
        argv = runner.build_command(
            workspace_dir=tmp_path / "ws",
            tmp_dir=tmp_path / "tmp",
            raw_outputs_dir=tmp_path / "out",
            command=["python", "code/run_main.py"],
            hydrated_inputs=[hin],
            verschlusssache_dir=None,
        )
        assert argv[:4] == [engine, "run", "--rm", "--network=none"]
        assert f"{(tmp_path / 'vault').resolve()}:/workspace/eingang:ro" in argv
        assert f"{(tmp_path / 'in_dir').resolve()}:/workspace/runs/abcdef123456/outputs:ro" in argv
        assert "TMPDIR=/workspace/.jr_tmp" in argv
        assert "MPLCONFIGDIR=/cache/mpl" in argv
        assert not any("verschlusssache" in a for a in argv)

        argv_vs = runner.build_command(
            workspace_dir=tmp_path / "ws",
            tmp_dir=tmp_path / "tmp",
            raw_outputs_dir=tmp_path / "out",
            command=["python", "code/run_main.py"],
            hydrated_inputs=[],
            verschlusssache_dir=tmp_path / "vs",
        )
        assert f"{(tmp_path / 'vs').resolve()}:/workspace/verschlusssache:ro" in argv_vs
        assert "IK_VERSCHLUSSSACHE_DIR=/workspace/verschlusssache" in argv_vs
