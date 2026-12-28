"""Audit the isolated auditor and the exact installed matrix Python environment."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path


def canonical_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def inventory(target: Path) -> dict[str, str]:
    result = subprocess.run(  # noqa: S603
        [str(target), "-m", "pip", "list", "--local", "--format=json"],
        capture_output=True,
        text=True,
        check=True,
    )
    return {canonical_name(item["name"]): item["version"] for item in json.loads(result.stdout)}


def audit(auditor: Path, target: Path) -> None:
    # pip-api selects the requested interpreter's actual pip inventory, rather
    # than resolving dependencies for the auditor's Python version.
    env = {**os.environ, "PIPAPI_PYTHON_LOCATION": str(target)}
    expected = inventory(target)
    print(f"Auditing {len(expected)} installed distributions for {target}", flush=True)
    result = subprocess.run(  # noqa: S603
        [
            str(auditor),
            "-m",
            "pip_audit",
            "--local",
            "--timeout",
            "60",
            "--format=json",
            "--progress-spinner=off",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    # Preserve the advisory service's failure status and evidence.
    print(result.stdout, flush=True)
    if result.stderr:
        print(result.stderr, file=sys.stderr, flush=True)
    result.check_returncode()

    entries = json.loads(result.stdout)["dependencies"]
    audited = {canonical_name(item["name"]): item for item in entries}
    if set(audited) != set(expected):
        raise RuntimeError("Dependency audit inventory does not match the target interpreter")
    for name, version in expected.items():
        entry = audited[name]
        if entry.get("skip_reason"):
            # The package under development may not yet exist on PyPI. Every
            # third-party distribution must be audited, not silently skipped.
            if name != "vigilo":
                raise RuntimeError(f"Dependency audit skipped {name}")
            continue
        if entry.get("version") != version:
            raise RuntimeError(f"Dependency audit version mismatch for {name}")
    print("Audit inventory matches the installed environment", flush=True)


def main() -> None:
    audit_venv = Path(os.environ["VIGILO_AUDIT_VENV"])
    relative_python = Path("Scripts/python.exe") if os.name == "nt" else Path("bin/python")
    auditor = audit_venv / relative_python
    audit(auditor, auditor)
    audit(auditor, Path(sys.executable))


if __name__ == "__main__":
    main()
