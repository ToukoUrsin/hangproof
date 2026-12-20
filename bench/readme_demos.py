"""The README's demo outputs, kept equal to the files the demo commands write.

/tmp/_benchall.sh (the freeze) regenerates docs/demo-nested.txt and docs/demo-cloudflare.txt by
running the commands the README shows. sync_blocks copies each file into the README's code block
that follows its anchor sentence, and demo_facts reads the numbers the prose around the
Cloudflare block quotes, so readme_numbers can check and rewrite that prose too.
"""
from __future__ import annotations

import re
from pathlib import Path

from bench.fragments import NOT_SO

ROOT = Path(__file__).resolve().parent.parent
NESTED = ROOT / "docs" / "demo-nested.txt"
CLOUDFLARE = ROOT / "docs" / "demo-cloudflare.txt"
CONFIGOBJ = ROOT / "docs" / "demo-configobj.diff"     # written by python3 -m bench.demo_configobj

# (README sentence just before the block, file whose text the block holds)
BLOCKS = (
    ("Real output (exit code 1 means a measured hang", NESTED),
    # A prefix: the link target differs between README.md and docs/RESULTS.md.
    ("Real output, also in [docs/demo-cloudflare.txt]", CLOUDFLARE),
    ("On configobj 5.0.8, the release with CVE-2023-26112", CONFIGOBJ),
)

PROSE_FRAGMENTS = (
    "{cf_pumps} double quotes and an exclamation mark keep `re.search` busy for seconds "
    "({cf_seconds} s in this run; the exact time depends on the machine)",
    "(static degree {cf_degree})",
    "its prover still finds a hang at {cf_partial_chars} characters",
)

_HANG = re.compile(r"took ([\d.]+) s on a ([\d,]+)-character input \([^)]*?degree (\d+)\)")
_PUMPS = re.compile(r"^attack .*\* (\d+) \+", re.MULTILINE)
_PARTIAL = re.compile(r"still hangs at ([\d,]+) chars")


def demo_facts() -> dict:
    """The numbers the Cloudflare prose quotes, read from docs/demo-cloudflare.txt."""
    text = CLOUDFLARE.read_text(encoding="utf-8")
    hang, pumps, partial = _HANG.search(text), _PUMPS.search(text), _PARTIAL.search(text)
    return {"cf_seconds": hang.group(1) if hang else NOT_SO,
            "cf_degree": hang.group(3) if hang else NOT_SO,
            "cf_pumps": pumps.group(1) if pumps else NOT_SO,
            "cf_partial_chars": partial.group(1) if partial else NOT_SO}


def _block_span(readme: str, anchor: str) -> tuple[int, int] | None:
    """Start and end of the text inside the first code block after the anchor sentence."""
    at = readme.find(anchor)
    if at < 0:
        return None
    fence = readme.find("```", at)
    start = readme.find("\n", fence) + 1
    end = readme.find("```", start)
    return (start, end) if fence >= 0 and end >= 0 else None


def stale_blocks(*documents: str) -> list[str]:
    """The demo files whose code block is in none of the documents, or differs from the file."""
    stale = []
    for anchor, path in BLOCKS:
        holder = next((text for text in documents if anchor in text), None)
        span = None if holder is None else _block_span(holder, anchor)
        if span is None or holder[span[0]:span[1]] != path.read_text(encoding="utf-8"):
            stale.append(str(path.relative_to(ROOT)))
    return stale


def sync_blocks(readme: str) -> tuple[str, list[str]]:
    """The README with each demo block replaced by its file; the anchors it could not find."""
    missing = []
    for anchor, path in BLOCKS:
        span = _block_span(readme, anchor)
        if span is None:
            missing.append(anchor)
            continue
        readme = readme[:span[0]] + path.read_text(encoding="utf-8") + readme[span[1]:]
    return readme, missing
