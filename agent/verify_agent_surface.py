#!/usr/bin/env python3
"""Zero-dependency verifier for argonmesh-proxy's machine-readable agent adoption surface."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argonmesh_proxy import __version__  # noqa: E402

_PYPROJECT_VER_RE = re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE)
_SECRET_RE = re.compile(r"(gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|BEGIN [A-Z ]*PRIVATE KEY)")


def verify_surface(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    index_path = root / "agent" / "index.json"
    agents_md = root / "AGENTS.md"
    pyproject = root / "pyproject.toml"

    if not index_path.exists():
        return ["missing agent/index.json"]
    if not agents_md.exists():
        errors.append("missing AGENTS.md")
    else:
        md_text = agents_md.read_text(encoding="utf-8")
        if "agent/index.json" not in md_text:
            errors.append("AGENTS.md does not reference agent/index.json")
        if _SECRET_RE.search(md_text):
            errors.append("secret pattern detected in AGENTS.md")

    try:
        index = json.loads(index_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"invalid agent/index.json: {exc}"]

    if index.get("schema") != "argonmesh.agent-surface/1":
        errors.append(f"unexpected schema: {index.get('schema')!r}")
    if index.get("package") != "argonmesh-proxy":
        errors.append(f"unexpected package: {index.get('package')!r}")
    if index.get("version") != __version__:
        errors.append(f"version mismatch: index={index.get('version')!r} vs __version__={__version__!r}")

    py_text = pyproject.read_text(encoding="utf-8") if pyproject.exists() else ""
    m = _PYPROJECT_VER_RE.search(py_text)
    if not m or m.group(1) != __version__:
        errors.append(f"pyproject.toml version mismatch vs __version__={__version__!r}")

    if index.get("container_image") != f"ghcr.io/argonmesh/argonmesh-proxy:{__version__}":
        errors.append(f"container_image version mismatch: {index.get('container_image')!r}")

    templates = index.get("templates")
    if not isinstance(templates, list) or not templates:
        errors.append("agent/index.json must declare at least one template")
    else:
        for tpl in templates:
            rel = str(tpl.get("path") or "")
            target = root / rel
            if not rel or not target.exists():
                errors.append(f"missing template file: {rel!r}")
                continue
            raw = target.read_text(encoding="utf-8")
            if _SECRET_RE.search(raw):
                errors.append(f"secret pattern detected in template {rel}")
            if target.suffix == ".json":
                try:
                    json.loads(raw)
                except Exception as exc:
                    errors.append(f"invalid JSON template {rel}: {exc}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify argonmesh-proxy agent adoption surface.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if any drift is detected.")
    parser.parse_args(argv)
    errs = verify_surface()
    if errs:
        for err in errs:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: argonmesh-proxy v{__version__} agent surface verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
