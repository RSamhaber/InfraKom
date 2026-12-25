"""Strict stdlib YAML front-matter parser/serializer for 01_reskript.md & 05_signatur.md."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .errors import GateError

AKTE_ID_RE = re.compile(r"^\d{4}-\d{3}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
VALID_REPLAY_MODES = frozenset({"full", "smoke", "entsiegelung-only"})
VALID_SIGNATUR_DECISIONS = frozenset({"MUNDUM", "ZDA"})
_INT_RE = re.compile(r"^-?\d+$")
_FLOAT_RE = re.compile(r"^-?(?:\d+\.\d*|\.\d+|\d+[eE][+-]?\d+|\d+\.\d*[eE][+-]?\d+)$")


@dataclass(frozen=True)
class ReskriptSpec:
    """Validated machine-readable header of 01_reskript.md."""

    akte_id: str
    slug: str
    confirmatory: bool
    question_type: str
    pruefverfahren: dict[str, Any]
    replay_mode: str
    replay_smoke_command: str
    replay_tolerance: dict[str, Any]
    max_consecutive_failures: int
    max_runs_since_checkpoint: int
    params_file: str = "code/params.yaml"
    pflichtlaeufe: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
                buf.append(ch)
            elif ch in "]}":
                depth -= 1
                buf.append(ch)
            elif ch == sep and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    if depth != 0 or in_single or in_double:
        raise GateError(f"Malformed inline YAML value: {text!r}")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value(content: str, lineno: int) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip()
                if not key:
                    raise GateError(f"Empty YAML key at front-matter line {lineno}")
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = key[1:-1]
                val = content[idx + 1 :].strip()
                return key, val
    raise GateError(f"Expected 'key: value' at front-matter line {lineno}: {content!r}")


def _parse_scalar(raw: str, lineno: int) -> Any:
    val = raw.strip()
    if val == "" or val in {"null", "Null", "NULL", "~"}:
        return None
    if val in {"true", "True", "TRUE"}:
        return True
    if val in {"false", "False", "FALSE"}:
        return False
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if val.startswith('"'):
        if not val.endswith('"') or len(val) < 2:
            raise GateError(f"Unterminated double-quoted string at line {lineno}")
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise GateError(f"Invalid double-quoted string at line {lineno}: {exc}") from exc
    if val.startswith("'"):
        if not val.endswith("'") or len(val) < 2:
            raise GateError(f"Unterminated single-quoted string at line {lineno}")
        return val[1:-1].replace("''", "'")
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item, lineno) for item in _split_top_level(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_top_level(inner):
            k, v = _split_key_value(item, lineno)
            out[k] = _parse_scalar(v, lineno)
        return out
    if _INT_RE.match(val):
        return int(val)
    if _FLOAT_RE.match(val):
        return float(val)
    return val


def parse_yaml_subset(yaml_text: str) -> dict[str, Any]:
    """Parse a strict, indentation-based YAML subset into a dict."""
    tokens: list[tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(yaml_text.splitlines(), start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise GateError(f"Tab indentation is forbidden in YAML front matter (line {lineno})")
        stripped = _strip_comment(raw_line)
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        tokens.append((lineno, indent, stripped.lstrip(" ")))

    if not tokens:
        return {}

    def _parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        lineno, indent, content = tokens[index]
        if indent != expected_indent:
            raise GateError(
                f"Unexpected indentation at front-matter line {lineno}: "
                f"expected {expected_indent}, got {indent}"
            )
        if content.startswith("- ") or content == "-":
            items: list[Any] = []
            while index < len(tokens):
                ln, ind, cnt = tokens[index]
                if ind < expected_indent:
                    break
                if ind > expected_indent:
                    raise GateError(f"Unexpected indentation in list at line {ln}")
                if not (cnt.startswith("- ") or cnt == "-"):
                    break
                rest = cnt[1:].strip() if cnt == "-" else cnt[2:].strip()
                index += 1
                if not rest:
                    if index < len(tokens) and tokens[index][1] > expected_indent:
                        child, index = _parse_block(index, tokens[index][1])
                        items.append(child)
                    else:
                        items.append(None)
                else:
                    # Check if inline mapping item (e.g., "- key: value")
                    try:
                        k, v = _split_key_value(rest, ln)
                    except GateError:
                        items.append(_parse_scalar(rest, ln))
                    else:
                        obj: dict[str, Any] = {}
                        if v == "":
                            if index < len(tokens) and tokens[index][1] > expected_indent:
                                child, index = _parse_block(index, tokens[index][1])
                                obj[k] = child
                            else:
                                obj[k] = None
                        else:
                            obj[k] = _parse_scalar(v, ln)
                        if index < len(tokens) and tokens[index][1] > expected_indent:
                            extra, index = _parse_block(index, tokens[index][1])
                            if not isinstance(extra, dict):
                                raise GateError(f"Invalid continuation in list map at line {ln}")
                            obj.update(extra)
                        items.append(obj)
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(tokens):
            ln, ind, cnt = tokens[index]
            if ind < expected_indent:
                break
            if ind > expected_indent:
                raise GateError(f"Unexpected indentation in mapping at line {ln}")
            if cnt.startswith("- ") or cnt == "-":
                break
            key, val = _split_key_value(cnt, ln)
            if key in mapping:
                raise GateError(f"Duplicate YAML key {key!r} at front-matter line {ln}")
            index += 1
            if val == "":
                if index < len(tokens) and tokens[index][1] > expected_indent:
                    child, index = _parse_block(index, tokens[index][1])
                    mapping[key] = child
                else:
                    mapping[key] = None
            else:
                mapping[key] = _parse_scalar(val, ln)
        return mapping, index

    first_indent = tokens[0][1]
    if first_indent != 0:
        raise GateError(f"Front matter must start at column 0 (line {tokens[0][0]})")
    result, next_idx = _parse_block(0, 0)
    if next_idx != len(tokens):
        raise GateError(f"Trailing unexpected YAML at line {tokens[next_idx][0]}")
    if not isinstance(result, dict):
        raise GateError("YAML front matter root must be a mapping")
    return result


def split_frontmatter(markdown_text: str) -> tuple[dict[str, Any], str]:
    """Split markdown text with leading `---` YAML front matter."""
    text = markdown_text.replace("\r\n", "\n")
    if not text.startswith("---\n"):
        raise GateError("Markdown file must start with YAML front matter delimited by '---'")
    end_marker = text.find("\n---\n", 4)
    if end_marker == -1:
        if text.endswith("\n---"):
            yaml_text = text[4:-4]
            body = ""
        else:
            raise GateError("Unterminated YAML front matter (missing closing '---')")
    else:
        yaml_text = text[4:end_marker]
        body = text[end_marker + 5 :]
    data = parse_yaml_subset(yaml_text)
    return data, body


def _format_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        if value == "" or any(ch in value for ch in (":", "#", "\n", '"', "'", "[", "]", "{", "}")):
            return json.dumps(value, ensure_ascii=False)
        if value.lower() in {"true", "false", "null", "~"} or _INT_RE.match(value) or _FLOAT_RE.match(value):
            return json.dumps(value, ensure_ascii=False)
        if value.strip() != value:
            return json.dumps(value, ensure_ascii=False)
        return value
    raise GateError(f"Unsupported scalar type in front matter: {type(value).__name__}")


def _render_yaml_value(value: Any, indent: int = 0) -> list[str]:
    pad = " " * indent
    lines: list[str] = []
    if isinstance(value, dict):
        if not value:
            return [f"{pad}{{}}"]
        for k, v in value.items():
            key_str = str(k)
            if isinstance(v, dict):
                if not v:
                    lines.append(f"{pad}{key_str}: {{}}")
                else:
                    lines.append(f"{pad}{key_str}:")
                    lines.extend(_render_yaml_value(v, indent + 2))
            elif isinstance(v, list):
                if not v:
                    lines.append(f"{pad}{key_str}: []")
                else:
                    lines.append(f"{pad}{key_str}:")
                    lines.extend(_render_yaml_value(v, indent + 2))
            else:
                lines.append(f"{pad}{key_str}: {_format_scalar(v)}")
        return lines
    if isinstance(value, list):
        if not value:
            return [f"{pad}[]"]
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}-")
                lines.extend(_render_yaml_value(item, indent + 2))
            else:
                lines.append(f"{pad}- {_format_scalar(item)}")
        return lines
    return [f"{pad}{_format_scalar(value)}"]


def render_frontmatter(data: dict[str, Any]) -> str:
    """Serialize a dict as a leading YAML front-matter block."""
    body_lines = _render_yaml_value(data, indent=0)
    return "---\n" + "\n".join(body_lines) + "\n---\n"


def parse_reskript(markdown_text: str) -> tuple[ReskriptSpec, str]:
    """Parse and strictly validate `01_reskript.md`."""
    data, body = split_frontmatter(markdown_text)

    akte_id = str(data.get("akte_id") or "").strip()
    if not AKTE_ID_RE.match(akte_id):
        raise GateError(f"Invalid or missing akte_id {akte_id!r} (expected YYYY-NNN)")

    slug = str(data.get("slug") or "").strip()
    if not SLUG_RE.match(slug):
        raise GateError(
            f"Invalid or missing slug {slug!r} (expected ^[a-z0-9][a-z0-9_-]*$)"
        )

    confirmatory = data.get("confirmatory")
    if not isinstance(confirmatory, bool):
        raise GateError("01_reskript.md front matter requires boolean 'confirmatory'")

    question_type = str(data.get("question_type") or "").strip()
    if not question_type:
        raise GateError("01_reskript.md front matter requires non-empty 'question_type'")

    pruefverfahren = data.get("pruefverfahren")
    if pruefverfahren is None:
        pruefverfahren = {}
    if not isinstance(pruefverfahren, dict):
        raise GateError("'pruefverfahren' must be a mapping")

    if confirmatory:
        kind = str(pruefverfahren.get("kind") or "").strip()
        if not kind or kind.lower() == "none":
            raise GateError(
                "Confirmatory Reskript requires pruefverfahren.kind (not 'none')"
            )
        for req_key in ("independent_unit", "verschlusssache", "pass_fail_criterion"):
            val = str(pruefverfahren.get(req_key) or "").strip()
            if not val:
                raise GateError(
                    f"Confirmatory Reskript requires non-empty pruefverfahren.{req_key}"
                )

    replay = data.get("replay")
    if not isinstance(replay, dict):
        raise GateError("01_reskript.md front matter requires 'replay' mapping")
    replay_mode = str(replay.get("mode") or "").strip().lower()
    if replay_mode not in VALID_REPLAY_MODES:
        raise GateError(
            f"Invalid replay.mode {replay_mode!r}; expected one of {sorted(VALID_REPLAY_MODES)}"
        )
    smoke_command = str(replay.get("smoke_command") or "").strip()
    if replay_mode == "smoke" and not smoke_command:
        raise GateError("replay.mode='smoke' requires non-empty replay.smoke_command")

    tolerance = replay.get("tolerance")
    if tolerance is None:
        tolerance = {}
    if not isinstance(tolerance, dict):
        raise GateError("replay.tolerance must be a mapping")

    caps = data.get("caps")
    if not isinstance(caps, dict):
        raise GateError("01_reskript.md front matter requires 'caps' mapping")
    try:
        max_fail = int(caps["max_consecutive_failures"])
        max_runs = int(caps["max_runs_since_checkpoint"])
    except (KeyError, TypeError, ValueError) as exc:
        raise GateError(
            "caps requires integer 'max_consecutive_failures' and 'max_runs_since_checkpoint'"
        ) from exc
    if max_fail < 1 or max_runs < 1:
        raise GateError("caps values must both be >= 1")

    params_file = str(data.get("params_file") or "code/params.yaml").strip().replace("\\", "/")
    if not params_file or params_file.startswith("/") or ".." in params_file.split("/"):
        raise GateError(f"Invalid params_file {params_file!r}")

    pflicht_raw = data.get("pflichtlaeufe")
    if pflicht_raw is None:
        pflicht_raw = {}
    if not isinstance(pflicht_raw, dict):
        raise GateError("'pflichtlaeufe' must be a mapping of label -> command string")
    pflichtlaeufe: dict[str, str] = {}
    for label, cmd in pflicht_raw.items():
        if not isinstance(label, str) or not label.strip():
            raise GateError(f"Invalid pflichtlauf label: {label!r}")
        if not isinstance(cmd, str) or not cmd.strip():
            raise GateError(f"Invalid pflichtlauf command for {label!r}: {cmd!r}")
        pflichtlaeufe[label.strip()] = cmd.strip()

    spec = ReskriptSpec(
        akte_id=akte_id,
        slug=slug,
        confirmatory=confirmatory,
        question_type=question_type,
        pruefverfahren=dict(pruefverfahren),
        replay_mode=replay_mode,
        replay_smoke_command=smoke_command,
        replay_tolerance=dict(tolerance),
        max_consecutive_failures=max_fail,
        max_runs_since_checkpoint=max_runs,
        params_file=params_file,
        pflichtlaeufe=pflichtlaeufe,
        raw=dict(data),
    )
    return spec, body


def parse_signatur(markdown_text: str) -> tuple[dict[str, Any], str]:
    """Parse and validate `05_signatur.md`."""
    data, body = split_frontmatter(markdown_text)
    decision = str(data.get("decision") or "").strip().upper()
    if decision not in VALID_SIGNATUR_DECISIONS:
        raise GateError(
            f"Invalid 05_signatur.md decision {decision!r}; expected one of {sorted(VALID_SIGNATUR_DECISIONS)}"
        )
    data["decision"] = decision
    return data, body
