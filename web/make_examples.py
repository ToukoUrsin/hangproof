"""Pre-measure the demo's example patterns, so the page shows a real result before anyone clicks.

Run from the repo root: python3 -m web.make_examples. It writes web/examples.json,
which the server only reads; the page labels these results with when and where
they were measured, and the Check button measures them again live.
"""
from __future__ import annotations

import json
import platform
from datetime import datetime, timezone
from pathlib import Path

from hangproof.__main__ import CLOUDFLARE_2019
from hangproof.api import check
# The worker's own serialiser, so a cached example carries the same keys as a
# live answer (severity, attack_length, ...) and the page renders both alike.
from web.worker import _document

# (label, pattern, mode, source). Each outage regex is copied from the company's own post-mortem.
EXAMPLES = [
    ("Cloudflare, 2 Jul 2019", CLOUDFLARE_2019, "search",
     "https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/"),
    ("Stack Overflow, 20 Jul 2016", r"^[\s\u200c]+|[\s\u200c]+$", "search",
     "https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016"),
    (r"Nested repeat ^(\w+\s?)*$", r"^(\w+\s?)*$", "fullmatch", ""),
    ("Python only: the Kelvin sign", r"(?i)^(?:\u212ab|kb)+$", "match", ""),
    (r"Python only: (\d|\w)+ is safe", r"^(\d|\w)+$", "match", ""),
    ("A safe regex", r"^[a-z0-9]+(?:-[a-z0-9]+)*$", "fullmatch", ""),
]


def main() -> None:
    measured_at = datetime.now(timezone.utc).strftime("%d %b %Y")
    where = f"CPython {platform.python_version()}"
    out = []
    for label, pattern, mode, source in EXAMPLES:
        result = check(pattern, mode=mode)
        out.append({"label": label, "source": source, "measured_at": f"{measured_at}, {where}",
                    "result": json.loads(_document(result))})
        print(f"{label}: {result.verdict.value}")
    path = Path(__file__).with_name("examples.json")
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
