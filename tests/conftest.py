"""Shared fixtures for Immediatkommission v3.0 Pilot v1 tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from immediatkommission.config import ClientConfig, SpineConfig, load_spine_config
from immediatkommission.frontmatter import render_frontmatter
from immediatkommission.git_ops import clone_branch, init_bare_registratur, rmtree_force
from immediatkommission.jr_client import main as jr_main
from immediatkommission.registrator import main as registrator_main


def _keygen(key_path: Path, comment: str) -> tuple[Path, Path]:
    key_path.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {proc.stderr or proc.stdout}")
    return key_path, key_path.with_suffix(".pub")


def _toml_str(val: Path | str) -> str:
    return json.dumps(str(val).replace("\\", "/"))


@dataclass
class PilotEnv:
    root: Path
    spine_toml: Path
    client_toml: Path
    spine_config: SpineConfig
    registratur_path: Path
    vault_path: Path
    verschlusssache_path: Path
    allowed_signers_path: Path
    state_dir: Path
    work_root: Path
    node1_dir: Path
    minister_key: Path
    minister_pub: Path
    rogue_key: Path
    rogue_pub: Path
    minister_principal: str = "minister@immediatkommission.local"

    def write_reskript(
        self,
        *,
        akte_id: str = "2026-001",
        slug: str = "pilot_test",
        confirmatory: bool = True,
        replay_mode: str = "full",
        smoke_command: str = "",
        pflichtlaeufe: dict[str, str] | None = None,
        max_consecutive_failures: int = 3,
        max_runs_since_checkpoint: int = 10,
        tolerance: dict[str, Any] | None = None,
        params_file: str = "code/params.yaml",
        body: str = "# Pilot Test Reskript\n\nObjective: verify Pilot v1 end-to-end.\n",
    ) -> Path:
        data: dict[str, Any] = {
            "akte_id": akte_id,
            "slug": slug,
            "confirmatory": confirmatory,
            "question_type": "detection" if confirmatory else "exploratory",
            "pruefverfahren": (
                {
                    "kind": "injektion",
                    "independent_unit": "field",
                    "verschlusssache": "injection_list.json",
                    "pass_fail_criterion": "recovery >= 0.8",
                }
                if confirmatory
                else {"kind": "none"}
            ),
            "replay": {
                "mode": replay_mode,
                "smoke_command": smoke_command,
                "tolerance": tolerance or {"default_rel": 1e-6, "default_abs": 1e-9},
            },
            "caps": {
                "max_consecutive_failures": max_consecutive_failures,
                "max_runs_since_checkpoint": max_runs_since_checkpoint,
            },
            "params_file": params_file,
            "pflichtlaeufe": pflichtlaeufe if pflichtlaeufe is not None else {},
        }
        p = self.root / f"reskript_{akte_id}.md"
        p.write_text(render_frontmatter(data) + "\n" + body, encoding="utf-8")
        return p

    def seed_node1_from_registratur(self, akte_id: str) -> Path:
        if self.node1_dir.exists():
            rmtree_force(self.node1_dir)
        clone_branch(self.registratur_path, self.node1_dir, branch=f"akte/{akte_id}")
        return self.node1_dir

    def run_jr(
        self,
        command: list[str],
        *,
        akte_id: str = "2026-001",
        vorgang: str = "",
        note: str | None = None,
        inputs: list[str] | None = None,
        strict_guard: bool = False,
        no_fetch: bool = False,
    ) -> int:
        argv = [
            "--config",
            str(self.client_toml),
            "--project",
            str(self.node1_dir),
            "--akte",
            akte_id,
        ]
        if vorgang:
            argv.extend(["-t", vorgang])
        if note is not None:
            argv.extend(["-m", note])
        for inp in inputs or []:
            argv.extend(["--input", inp])
        if strict_guard:
            argv.append("--strict-guard")
        if no_fetch:
            argv.append("--no-fetch")
        argv.append("--")
        argv.extend(command)
        return jr_main(argv)

    def init_akte(
        self,
        reskript_path: Path,
        code_files: dict[str, str],
        *,
        akte_id: str = "2026-001",
    ) -> None:
        code_dir = self.root / f"seed_code_{akte_id}"
        if code_dir.exists():
            shutil.rmtree(code_dir)
        code_dir.mkdir(parents=True)
        for rel, content in code_files.items():
            fp = code_dir / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")

        rc = registrator_main(
            [
                "--config",
                str(self.spine_toml),
                "akte-init",
                "--reskript",
                str(reskript_path),
                "--code-dir",
                str(code_dir),
                "--signing-key",
                str(self.minister_key),
            ]
        )
        assert rc == 0
        self.seed_node1_from_registratur(akte_id)


@pytest.fixture
def pilot_env(tmp_path: Path) -> PilotEnv:
    root = tmp_path.resolve()
    registratur_path = root / "registratur.git"
    vault_path = root / "vault"
    verschlusssache_path = root / "verschlusssache"
    state_dir = root / "state"
    work_root = root / "work"
    node1_dir = root / "node1_workspace"
    keys_dir = root / "keys"

    vault_path.mkdir(parents=True)
    verschlusssache_path.mkdir(parents=True)
    state_dir.mkdir(parents=True)
    work_root.mkdir(parents=True)

    # Seed raw custody files (read-only 0444) and Verschlusssache.
    raw_file = vault_path / "field_a.csv"
    raw_file.write_text("id,flux\ns1,10.0\ns2,25.5\ns3,42.0\n", encoding="utf-8")
    os.chmod(raw_file, 0o444)

    vs_file = verschlusssache_path / "injection_list.json"
    vs_file.write_text(
        json.dumps({"planted_ids": ["s2", "s3"], "expected_min_flux": 20.0}) + "\n",
        encoding="utf-8",
    )
    os.chmod(vs_file, 0o444)

    minister_key, minister_pub = _keygen(keys_dir / "minister_ed25519", "minister")
    rogue_key, rogue_pub = _keygen(keys_dir / "rogue_ed25519", "rogue")

    minister_principal = "minister@immediatkommission.local"
    allowed_signers = keys_dir / "allowed_signers"
    pub_text = minister_pub.read_text(encoding="utf-8").strip()
    allowed_signers.write_text(f"{minister_principal} {pub_text}\n", encoding="utf-8")

    spine_toml = root / "spine.toml"
    spine_toml.write_text(
        "\n".join(
            [
                f"registratur_path = {_toml_str(registratur_path)}",
                f"vault_path = {_toml_str(vault_path)}",
                f"verschlusssache_path = {_toml_str(verschlusssache_path)}",
                f"allowed_signers_path = {_toml_str(allowed_signers)}",
                f"state_dir = {_toml_str(state_dir)}",
                f"work_root = {_toml_str(work_root)}",
                'runner_backend = "venv"',
                f"venv_python = {_toml_str(sys.executable)}",
                "size_guard_bytes = 65536",
                "max_snapshot_bytes = 16777216",
                f"minister_principal = {_toml_str(minister_principal)}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    transport = [
        sys.executable,
        "-m",
        "immediatkommission.jr_submit",
        "--config",
        str(spine_toml),
    ]
    client_toml = root / "client.toml"
    client_toml.write_text(
        "\n".join(
            [
                'ssh_target = "local-pipe"',
                f"registratur_fetch_url = {_toml_str(registratur_path)}",
                "size_guard_bytes = 65536",
                f"transport_command = {json.dumps(transport)}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    init_bare_registratur(registratur_path)
    spine_cfg = load_spine_config(spine_toml)

    yield PilotEnv(
        root=root,
        spine_toml=spine_toml,
        client_toml=client_toml,
        spine_config=spine_cfg,
        registratur_path=registratur_path,
        vault_path=vault_path,
        verschlusssache_path=verschlusssache_path,
        allowed_signers_path=allowed_signers,
        state_dir=state_dir,
        work_root=work_root,
        node1_dir=node1_dir,
        minister_key=minister_key,
        minister_pub=minister_pub,
        rogue_key=rogue_key,
        rogue_pub=rogue_pub,
        minister_principal=minister_principal,
    )

    # Restore write bit on vault/verschlusssache inside tmp_path so pytest cleanup succeeds on Windows.
    for d in (vault_path, verschlusssache_path):
        for p in d.rglob("*"):
            if p.is_file():
                try:
                    os.chmod(p, 0o644)
                except OSError:
                    pass
    rmtree_force(work_root)


def standard_code_files() -> dict[str, str]:
    """Small deterministic analysis suite reading eingang/ and optional verschlusssache/."""
    return {
        "params.yaml": "flux_threshold: 20.0\n",
        "run_main.py": (
            "import csv, json, os, pathlib\n"
            "out_dir = pathlib.Path(os.environ['JR_OUTPUT_DIR'])\n"
            "out_dir.mkdir(parents=True, exist_ok=True)\n"
            "threshold = 20.0\n"
            "for line in pathlib.Path('code/params.yaml').read_text().splitlines():\n"
            "    if line.startswith('flux_threshold:'):\n"
            "        threshold = float(line.split(':', 1)[1].strip())\n"
            "rows = list(csv.DictReader(pathlib.Path('eingang/field_a.csv').open()))\n"
            "selected = [r['id'] for r in rows if float(r['flux']) >= threshold]\n"
            "metrics = {'threshold': threshold, 'n_selected': len(selected), 'sum_flux': sum(float(r['flux']) for r in rows if r['id'] in selected)}\n"
            "vs_dir = os.environ.get('IK_VERSCHLUSSSACHE_DIR')\n"
            "if vs_dir:\n"
            "    vs = json.loads((pathlib.Path(vs_dir) / 'injection_list.json').read_text())\n"
            "    hits = len(set(selected) & set(vs['planted_ids']))\n"
            "    metrics['recovery'] = hits / len(vs['planted_ids'])\n"
            "(out_dir / 'metrics.json').write_text(json.dumps(metrics, indent=2))\n"
            "(out_dir / 'selected.txt').write_text('\\n'.join(selected) + '\\n')\n"
            "print(json.dumps(metrics))\n"
        ),
        "run_null.py": (
            "import json, os, pathlib\n"
            "out_dir = pathlib.Path(os.environ['JR_OUTPUT_DIR'])\n"
            "out_dir.mkdir(parents=True, exist_ok=True)\n"
            "metrics = {'false_alarms': 0, 'ok': True}\n"
            "(out_dir / 'metrics.json').write_text(json.dumps(metrics))\n"
            "print('null ok')\n"
        ),
        "run_control.py": (
            "import json, os, pathlib\n"
            "out_dir = pathlib.Path(os.environ['JR_OUTPUT_DIR'])\n"
            "out_dir.mkdir(parents=True, exist_ok=True)\n"
            "metrics = {'control_recovered': True, 'snr': 12.5}\n"
            "(out_dir / 'metrics.json').write_text(json.dumps(metrics))\n"
            "print('control ok')\n"
        ),
    }
