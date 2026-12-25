# Copyright 2026 Roy Woods
"""Cross-language differential parity harness. Exit 0 only on 0 gap / 0 fail."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

from reference import PYTHON_PATHS, SOURCE_COMMIT  # noqa: E402


def verify_source() -> None:
    # In a fresh-history repository, compare against origin/main when available on PRs,
    # otherwise verify the working tree matches HEAD on the Python reference paths.
    git = shutil.which("git") or "git"
    ref = SOURCE_COMMIT
    has_ref = (
        subprocess.run(  # noqa: S603
            [git, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
            cwd=ROOT,
            check=False,
            capture_output=True,
        ).returncode
        == 0
    )
    if not has_ref:
        has_origin_main = (
            subprocess.run(  # noqa: S603
                [git, "rev-parse", "--verify", "--quiet", "origin/main^{commit}"],
                cwd=ROOT,
                check=False,
                capture_output=True,
            ).returncode
            == 0
        )
        ref = "origin/main" if has_origin_main else "HEAD"
    cmd = [git, "diff", "--quiet", ref, "--", *PYTHON_PATHS]
    result = subprocess.run(cmd, cwd=ROOT, check=False)  # noqa: S603
    if result.returncode != 0:
        raise SystemExit(f"Python library/test paths differ from frozen reference {ref}")


def load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", required=True)
    args = parser.parse_args()
    del args
    verify_source()
    golden = load(HERE / "golden" / "outputs.json")
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "parity.sqlite3"
        py = subprocess.run(  # noqa: S603
            [sys.executable, str(HERE / "reference.py"), "--database", str(db)],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        python_out = json.loads(py.stdout)
        cargo = shutil.which("cargo") or "cargo"
        rust = subprocess.run(  # noqa: S603
            [cargo, "run", "--quiet", "--manifest-path", str(ROOT / "rust" / "Cargo.toml"),
             "--bin", "parity_dump", "--", str(db)],
            cwd=ROOT / "rust",
            check=True,
            capture_output=True,
            text=True,
        )
        rust_out = json.loads(rust.stdout)
    gaps = []
    fails = []
    if python_out != golden:
        fails.append("python reference drifted from golden outputs")
    if rust_out != golden:
        fails.append("rust dump drifted from golden outputs")
    keys = set(golden) | set(python_out) | set(rust_out)
    for key in sorted(keys):
        if python_out.get(key) != rust_out.get(key):
            gaps.append(key)
    report = {"gap": len(gaps), "fail": len(fails), "gaps": gaps, "fails": fails, "keys": sorted(keys)}
    print(json.dumps(report, indent=2))
    return 0 if not gaps and not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
