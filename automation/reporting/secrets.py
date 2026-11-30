"""Scan a bounded tracked and unignored source snapshot with the pinned scanner."""

import argparse
import os
import shutil
import stat
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from automation.stage02 import ROOT


def candidate_tree(destination):
    paths = subprocess.check_output(
        ("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"),
        cwd=ROOT,
        timeout=15,
    )
    size = 0
    for entry in sorted(set(paths.split(b"\0")) - {b""}):
        name = Path(os.fsdecode(entry))
        if name.is_absolute() or ".." in name.parts:
            raise ValueError("candidate escapes the repository")
        if name.parts[0] in {"generated", "artifacts"} and name != Path("artifacts/.gitignore"):
            raise ValueError("runtime evidence must remain ignored")
        source = ROOT / name
        if not source.exists() and not source.is_symlink():
            continue
        details = source.lstat()
        size += details.st_size
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_size > 8 * 1024 * 1024
            or size > 64 * 1024 * 1024
        ):
            raise ValueError("unsupported or oversized source candidate")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        shutil.copyfile(source, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gitleaks")
    args = parser.parse_args()
    with TemporaryDirectory() as scratch:
        path = Path(scratch)
        candidate_tree(path)
        return subprocess.run(
            (args.gitleaks, "dir", "--redact", scratch), check=False, timeout=100
        ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
