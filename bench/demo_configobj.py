"""The README's scan --diff example, made by running it (configobj 5.0.8, CVE-2023-26112).

    python3 -m bench.demo_configobj   # needs pypi.org; writes docs/demo-configobj.diff

It downloads configobj 5.0.8 (the release the advisory names) from PyPI into
bench/_work, checks its sha256 against PyPI, unpacks it without running any
of it, and runs `python3 -m hangproof scan src/configobj/validate.py --diff
--target-python 3.5` in the unpacked folder, exactly as the README shows. The file it writes holds
that command and the diff's hunk for the advisory's regex (_func_re).

Only that hunk is kept: the scan may flag other regexes in the release, and
an unreviewed finding in a published package is never named here (see
bench/METHOD.md). readme_numbers --write copies the file into the README, and
--check fails when they differ.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "bench" / "_work" / "demo_configobj"
OUT = ROOT / "docs" / "demo-configobj.diff"
PROJECT, VERSION = "configobj", "5.0.8"
TARGET = "src/configobj/validate.py"
# configobj 5.0.8 supports Python 3.5 and later, so its patch must not use possessive
# quantifiers or atomic groups, which need Python 3.11.
COMMAND = ["python3", "-m", "hangproof", "scan", TARGET, "--diff", "--target-python", "3.5"]
# The advisory's regex, as validate.py binds it: the hunk that rewrites it is kept.
ADVISORY_LINE = "_func_re = re.compile("


def main() -> int:
    source = _download_and_unpack()
    diff, account = _scan(source)
    hunk = advisory_hunk(diff)
    if hunk is None:
        print("no verified rewrite of the advisory's regex at this commit; the scan said:\n"
              + account, file=sys.stderr)
        return 1
    OUT.write_text(f"$ {' '.join(COMMAND)}\n{hunk}", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


def _download_and_unpack() -> Path:
    """The unpacked sdist, downloaded once and checked against PyPI's sha256."""
    url = f"https://pypi.org/pypi/{PROJECT}/{VERSION}/json"
    with urllib.request.urlopen(url, timeout=60) as response:
        files = json.load(response)["urls"]
    sdist = next(f for f in files if f["packagetype"] == "sdist")
    WORK.mkdir(parents=True, exist_ok=True)
    archive = WORK / sdist["filename"]
    if not archive.exists():
        urllib.request.urlretrieve(sdist["url"], archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != sdist["digests"]["sha256"]:
        raise SystemExit(f"{archive.name}: sha256 does not match PyPI")
    unpacked = WORK / f"{PROJECT}-{VERSION}"
    if not unpacked.exists():
        with tarfile.open(archive) as bundle:
            # The archive is untrusted: the data filter refuses paths and links out of WORK.
            bundle.extractall(WORK, filter="data")
    return unpacked


def _scan(source: Path) -> tuple[str, str]:
    """The diff (stdout) and the per-site account (stderr) of the README's command."""
    env = dict(os.environ, PYTHONPATH=str(ROOT), NO_COLOR="1")
    completed = subprocess.run([sys.executable, *COMMAND[1:]], capture_output=True, text=True,
                               cwd=source, env=env)
    return completed.stdout, completed.stderr


def advisory_hunk(diff: str) -> str | None:
    """The diff's file header and the one hunk that rewrites the advisory's regex, or None."""
    lines = diff.splitlines(keepends=True)
    header = [line for line in lines[:2] if line.startswith(("--- ", "+++ "))]
    hunks, current = [], []
    for line in lines[len(header):]:
        if line.startswith("@@") and current:
            hunks.append(current)
            current = []
        current.append(line)
    if current:
        hunks.append(current)
    for hunk in hunks:
        if any(line.startswith("-") and ADVISORY_LINE in line for line in hunk):
            return "".join(header + hunk)
    return None


if __name__ == "__main__":
    sys.exit(main())
