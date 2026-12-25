"""Thin plain-Git helper layer (no DataLad, no git-annex)."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from .errors import GitError

ZERO_OID = "0" * 40

PRE_RECEIVE_HOOK = """#!/bin/sh
# Immediatkommission v3.0 append-only Registratur guard
zero="0000000000000000000000000000000000000000"
while read oldrev newrev refname; do
  case "$refname" in
    refs/tags/*)
      if [ "$oldrev" != "$zero" ] && [ "$newrev" = "$zero" ]; then
        echo "REJECTED: deleting tag $refname is forbidden" >&2
        exit 1
      fi
      if [ "$oldrev" != "$zero" ] && [ "$oldrev" != "$newrev" ]; then
        echo "REJECTED: overwriting immutable tag $refname is forbidden" >&2
        exit 1
      fi
      ;;
    refs/heads/akte/*)
      if [ "$newrev" = "$zero" ]; then
        echo "REJECTED: deleting Akte branch $refname is forbidden" >&2
        exit 1
      fi
      ;;
  esac
done
exit 0
"""


def _onexc_remove_readonly(func: Callable[..., Any], path: str, exc: BaseException) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    func(path)


def rmtree_force(path: Path) -> None:
    """Remove an ephemeral directory tree that may contain 0444 read-only files."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        path.unlink(missing_ok=True)
        return
    shutil.rmtree(path, onexc=_onexc_remove_readonly)


def git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("LC_ALL", "C")
    if extra:
        env.update(extra)
    return env


def run_git(
    args: list[str],
    cwd: Path | None = None,
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
    binary: bool = False,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[Any]:
    cmd = ["git", *args]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=git_env(env),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=not binary,
        encoding=None if binary else "utf-8",
        errors=None if binary else "replace",
    )
    if check and proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace") if binary else proc.stderr
        out = proc.stdout.decode("utf-8", "replace") if binary else proc.stdout
        raise GitError(
            f"git {' '.join(args)} failed (exit {proc.returncode}): {(err or out).strip()}"
        )
    return proc


def author_config_args(name: str, email: str) -> list[str]:
    return ["-c", f"user.name={name}", "-c", f"user.email={email}"]


def init_bare_registratur(
    registratur_path: Path,
    *,
    author_name: str = "Immediat Spine",
    author_email: str = "spine@kanzlei.local",
) -> Path:
    """Create or harden the bare append-only Registratur repository."""
    registratur_path = registratur_path.resolve()
    registratur_path.mkdir(parents=True, exist_ok=True)
    if not (registratur_path / "HEAD").is_file():
        res = run_git(["init", "--bare", "-b", "main", str(registratur_path)], check=False)
        if res.returncode != 0:
            run_git(["init", "--bare", str(registratur_path)])
            run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=registratur_path)

    run_git(["config", "receive.denyNonFastForwards", "true"], cwd=registratur_path)
    run_git(["config", "receive.denyDeletes", "true"], cwd=registratur_path)
    run_git(["config", "receive.denyDeleteCurrent", "true"], cwd=registratur_path)

    hooks_dir = registratur_path / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-receive"
    hook_path.write_text(PRE_RECEIVE_HOOK, encoding="utf-8", newline="\n")
    try:
        hook_path.chmod(0o755)
    except OSError:
        pass

    # Seed main branch if empty so cloning/branching works deterministically.
    has_main = run_git(
        ["rev-parse", "--verify", "refs/heads/main"], cwd=registratur_path, check=False
    )
    if has_main.returncode != 0:
        tmp = Path(tempfile.mkdtemp(prefix="ik_seed_"))
        try:
            seed_repo = tmp / "seed"
            run_git(["clone", str(registratur_path), str(seed_repo)])
            run_git(["checkout", "-b", "main"], cwd=seed_repo, check=False)
            readme = seed_repo / "REGISTRATUR.md"
            readme.write_text(
                "# Immediatkommission v3.0 Registratur\n\n"
                "Append-only bare mirror. Work happens on `akte/YYYY-NNN` branches.\n",
                encoding="utf-8",
            )
            run_git(["add", "REGISTRATUR.md"], cwd=seed_repo)
            run_git(
                [
                    *author_config_args(author_name, author_email),
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-m",
                    "Initialize Registratur main branch",
                ],
                cwd=seed_repo,
            )
            run_git(["push", "origin", "refs/heads/main:refs/heads/main"], cwd=seed_repo)
        finally:
            rmtree_force(tmp)
    return registratur_path


def verify_registratur_protections(registratur_path: Path) -> dict[str, Any]:
    """Verify bare Registratur exists and enforces append-only protections."""
    if not (registratur_path / "HEAD").is_file():
        return {"ok": False, "reason": f"Registratur not initialized: {registratur_path}"}
    dnff = run_git(
        ["config", "--bool", "--get", "receive.denyNonFastForwards"],
        cwd=registratur_path,
        check=False,
    ).stdout.strip()
    ddel = run_git(
        ["config", "--bool", "--get", "receive.denyDeletes"],
        cwd=registratur_path,
        check=False,
    ).stdout.strip()
    hook_ok = (registratur_path / "hooks" / "pre-receive").is_file()
    ok = (dnff == "true") and (ddel == "true") and hook_ok
    return {
        "ok": ok,
        "deny_non_fast_forwards": dnff == "true",
        "deny_deletes": ddel == "true",
        "pre_receive_hook": hook_ok,
    }


def clone_branch(registratur_path: Path, dest: Path, branch: str | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    args = ["clone"]
    if branch:
        args.extend(["--branch", branch, "--single-branch"])
    args.extend([registratur_path.resolve().as_posix(), str(dest)])
    run_git(args)
    return dest


def clone_revision(registratur_path: Path, dest: Path, rev: str) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    run_git(["clone", "--no-checkout", registratur_path.resolve().as_posix(), str(dest)])
    run_git(["checkout", "--detach", rev], cwd=dest)
    return dest


def rev_exists(repo: Path, rev: str) -> bool:
    res = run_git(["rev-parse", "--verify", "--quiet", rev], cwd=repo, check=False)
    return res.returncode == 0


def rev_parse(repo: Path, rev: str) -> str:
    return run_git(["rev-parse", "--verify", rev], cwd=repo).stdout.strip()


def commit_sha_for_ref(repo: Path, ref: str) -> str:
    return run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=repo).stdout.strip()


def tree_sha(repo: Path, rev: str, subpath: str = "") -> str | None:
    spec = f"{rev}:{subpath}" if subpath else f"{rev}^{{tree}}"
    res = run_git(["rev-parse", "--verify", "--quiet", spec], cwd=repo, check=False)
    if res.returncode != 0:
        return None
    return res.stdout.strip()


def show_file(repo: Path, rev: str, rel_path: str, *, binary: bool = False) -> Any:
    spec = f"{rev}:{rel_path.replace(chr(92), '/')}"
    res = run_git(["show", spec], cwd=repo, check=False, binary=binary)
    if res.returncode != 0:
        return None
    return res.stdout


def list_tree_files(repo: Path, rev: str, prefix: str = "") -> list[str]:
    args = ["ls-tree", "-r", "--name-only", rev]
    if prefix:
        args.extend(["--", prefix.replace("\\", "/")])
    res = run_git(args, cwd=repo, check=False)
    if res.returncode != 0:
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def list_tags(repo: Path, pattern: str) -> list[str]:
    res = run_git(["tag", "--list", pattern], cwd=repo, check=False)
    if res.returncode != 0:
        return []
    return sorted(line.strip() for line in res.stdout.splitlines() if line.strip())


def is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    res = run_git(["merge-base", "--is-ancestor", ancestor, descendant], cwd=repo, check=False)
    return res.returncode == 0


def diff_paths(repo: Path, rev_a: str, rev_b: str, paths: list[str]) -> str:
    return run_git(["diff", rev_a, rev_b, "--", *paths], cwd=repo).stdout


def commit_all(
    repo: Path,
    message: str,
    *,
    author_name: str,
    author_email: str,
    signing_args: list[str] | None = None,
    allow_empty: bool = False,
    stage_paths: list[str] | None = None,
) -> str:
    if stage_paths is None:
        run_git(["add", "-A"], cwd=repo)
    else:
        for p in stage_paths:
            run_git(["add", "-A", "--", p], cwd=repo)
    sign_opts = list(signing_args) if signing_args else ["-c", "commit.gpgsign=false"]
    args = [*author_config_args(author_name, author_email), *sign_opts, "commit"]
    if allow_empty:
        args.append("--allow-empty")
    args.extend(["-m", message])
    run_git(args, cwd=repo)
    return rev_parse(repo, "HEAD")


def create_tag(
    repo: Path,
    tag_name: str,
    target: str,
    message: str,
    *,
    author_name: str,
    author_email: str,
    signing_args: list[str] | None = None,
) -> None:
    sign_opts = list(signing_args) if signing_args else []
    flag = "-s" if signing_args else "-a"
    run_git(
        [*author_config_args(author_name, author_email), *sign_opts, "tag", flag, tag_name, target, "-m", message],
        cwd=repo,
    )


def push_refs(repo: Path, refs: list[str], remote: str = "origin") -> None:
    run_git(["push", remote, *refs], cwd=repo)


def fetch_readonly(repo: Path, remote_url: str, *, branch: str | None = None) -> None:
    args = ["fetch", "--tags", remote_url]
    if branch:
        args.append(f"+refs/heads/{branch}:refs/remotes/registratur/{branch}")
    else:
        args.append("+refs/heads/akte/*:refs/remotes/registratur/akte/*")
    run_git(args, cwd=repo)


def resolve_akte_dir_in_rev(repo: Path, rev: str, akte_id: str) -> str:
    """Find the unique `akten/<akte_id>_<slug>` directory name inside a Git revision."""
    res = run_git(["ls-tree", "--name-only", f"{rev}:akten"], cwd=repo, check=False)
    if res.returncode != 0:
        raise GitError(f"No 'akten/' directory found in revision {rev}")
    prefix = f"{akte_id}_"
    matches = [line.strip() for line in res.stdout.splitlines() if line.strip().startswith(prefix)]
    if len(matches) != 1:
        raise GitError(
            f"Expected exactly 1 directory matching akten/{prefix}* in {rev}, found: {matches}"
        )
    return matches[0]


def archive_tag(repo: Path, tag: str, out_tar_gz: Path, *, prefix: str = "") -> Path:
    out_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    args = ["archive", "--format=tar.gz"]
    if prefix:
        args.append(f"--prefix={prefix.rstrip('/')}/")
    args.extend(["-o", str(out_tar_gz), tag])
    run_git(args, cwd=repo)
    return out_tar_gz


def object_type(repo: Path, ref: str) -> str | None:
    res = run_git(["cat-file", "-t", ref], cwd=repo, check=False)
    if res.returncode != 0:
        return None
    return res.stdout.strip()


def commit_subject_and_body(repo: Path, rev: str) -> tuple[str, str]:
    out = run_git(["log", "-1", "--format=%s%x00%b", rev], cwd=repo).stdout
    if "\x00" in out:
        subj, body = out.split("\x00", 1)
    else:
        subj, body = out, ""
    return subj.strip(), body.strip()


def parse_trailers(body: str) -> dict[str, str]:
    """Parse `IK-*` key: value trailers from a commit body."""
    trailers: dict[str, str] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith("IK-") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        trailers[k.strip()] = v.strip()
    return trailers


def rev_list_commits(repo: Path, rev_range: str) -> list[str]:
    """Return commit SHAs oldest-first for a rev range."""
    res = run_git(["rev-list", "--reverse", "--first-parent", rev_range], cwd=repo, check=False)
    if res.returncode != 0:
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]
