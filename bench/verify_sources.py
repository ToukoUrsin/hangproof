"""Check that every regex in data/regexes.json is copied from the page it cites.

For each row, fetch source_url (a commit as its .diff, a GitHub file as its raw text, any other
page as served) and require every string in "literal" to occur in it verbatim. Writes
bench/sources_check.json and exits 1 if any row fails. Needs network; not part of the unit tests.

    python3 -m bench.verify_sources
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEV_PATH = ROOT / "data" / "regexes.json"
OUT_PATH = ROOT / "bench" / "sources_check.json"
COMMIT = re.compile(r"^https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{40})$")
BLOB = re.compile(r"^https://github\.com/([^/]+/[^/]+)/blob/(.+)$")
FETCH_ATTEMPTS = 3


def fetch_url(source_url: str) -> str:
    """The URL whose body holds the cited text: GitHub pages are fetched in their plain form."""
    page = source_url.split("#", 1)[0]
    if match := COMMIT.match(page):
        return f"https://github.com/{match[1]}/commit/{match[2]}.diff"
    if match := BLOB.match(page):
        return f"https://raw.githubusercontent.com/{match[1]}/{match[2]}"
    return page


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "hangproof-dataset-check"})
    for attempt in range(FETCH_ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read().decode("utf-8", errors="replace")
        except OSError:
            if attempt == FETCH_ATTEMPTS - 1:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def check_all(rows: list[dict]) -> list[dict]:
    urls = sorted({fetch_url(row["source_url"]) for row in rows})
    with ThreadPoolExecutor(max_workers=8) as pool:
        bodies = dict(zip(urls, pool.map(_fetch_or_none, urls)))
    results = []
    for row in rows:
        body = bodies[fetch_url(row["source_url"])]
        missing = [part for part in row["literal"] if body is None or part not in body]
        results.append({"id": row["id"], "fetched": body is not None, "missing_literals": missing})
    return results


def _fetch_or_none(url: str) -> str | None:
    try:
        return fetch(url)
    except OSError:
        return None


def main() -> int:
    rows = json.loads(DEV_PATH.read_text(encoding="utf-8"))
    results = check_all(rows)
    failures = [r for r in results if not r["fetched"] or r["missing_literals"]]
    OUT_PATH.write_text(json.dumps({
        "checked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rows": len(results),
        "verified": len(results) - len(failures),
        "failures": failures,
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(results) - len(failures)}/{len(results)} rows: every literal found at its source_url")
    for failure in failures:
        print(f"FAIL {failure['id']}: fetched={failure['fetched']} missing={failure['missing_literals']}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
