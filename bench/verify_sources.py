"""Check that every regex in both datasets is copied from the page it cites.

For each row, fetch source_url (a commit as its .diff, a GitHub file as its raw text, any other
page as served) and look for the regex in it. Writes bench/sources_check.json and exits 1 if any
row is not found. Needs network; not part of the unit tests.

    python3 -m bench.verify_sources

data/regexes.json records the regex as written ("literal", one or more pieces), so each piece must
occur verbatim. data/heldout.json records only the regex the engine sees ("regex"), which is not
always the text on the page, so a held-out row is tried in three steps, each reported separately:

1. verbatim: the regex occurs in the page as it is;
2. unescaped: it occurs once the page is read as text (HTML tags such as syntax highlighting
   removed and entities like &lt; decoded, as on advisory pages) or once the regex is written back
   as a string literal would hold it (each backslash doubled, quotes escaped), as in a non-raw
   Python, JavaScript or JSON string;
3. joined: it occurs once both sides are reduced to a skeleton without string-literal seams:
   quotes, + and whitespace removed, doubled backslashes collapsed, \t \n \r escapes dropped;
   on the page side also diff markers, string prefixes (r, b, rb) and comments after a closing
   quote. This is how a regex built from adjacent pieces (r"a"  # note, b"b", 'a' + 'b') is
   found. The skeleton is lossy, which is why these rows are counted on their own.
"""
from __future__ import annotations

import html
import json
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEV_PATH = ROOT / "data" / "regexes.json"
HELDOUT_PATH = ROOT / "data" / "heldout.json"
OUT_PATH = ROOT / "bench" / "sources_check.json"
COMMIT = re.compile(r"^https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{40})$")
BLOB = re.compile(r"^https://github\.com/([^/]+/[^/]+)/blob/(.+)$")
DIFF_MARKER = re.compile(r"^[-+ ]", re.MULTILINE)
HTML_TAG = re.compile(r"<[^<>]+>")
STRING_PREFIX = re.compile(r"(?<![\w])[rRbBuU]{1,2}(?=[\"'])")
# A comment needs a space before its "#": b"#define" opens a string, it does not end one.
COMMENT_AFTER_STRING = re.compile(r"(?<=[\"'])[ \t]+#[^\n]*")
LITERAL_SEAMS = re.compile(r"\\[tnr]|\s|[\"'+`]")
FETCH_ATTEMPTS = 3


def fetch_url(source_url: str) -> str:
    """The URL whose body holds the cited text: GitHub pages are fetched in their plain form."""
    page = source_url.split("#", 1)[0]
    if match := COMMIT.match(page):
        return f"https://github.com/{match[1]}/commit/{match[2]}.diff"
    if match := BLOB.match(page):
        return f"https://raw.githubusercontent.com/{match[1]}/{match[2]}"
    return page


def fetch(url: str) -> str | None:
    request = urllib.request.Request(url, headers={"User-Agent": "hangproof-dataset-check"})
    for attempt in range(FETCH_ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read().decode("utf-8", errors="replace")
        except OSError:
            time.sleep(2 ** attempt)
    return None


def fetch_all(urls: set[str]) -> dict[str, str | None]:
    ordered = sorted(urls)
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(zip(ordered, pool.map(fetch, ordered)))


def as_string_literal(regex: str) -> list[str]:
    """How the regex reads inside a non-raw string literal, with and without escaped quotes."""
    doubled = regex.replace("\\", "\\\\")
    return [doubled, doubled.replace('"', '\\"'), doubled.replace("'", "\\'")]


def skeleton(text: str) -> str:
    return LITERAL_SEAMS.sub("", text.replace("\\\\", "\\"))


def page_text(page: str) -> str:
    """The page as a reader sees it: tags removed, entities decoded."""
    return html.unescape(HTML_TAG.sub("", page))


def source_skeleton(page: str, is_diff: bool) -> str:
    source = DIFF_MARKER.sub("", page) if is_diff else page
    source = COMMENT_AFTER_STRING.sub("", source)
    return skeleton(STRING_PREFIX.sub("", source))


def heldout_match(regex: str, page: str, url: str) -> str:
    """The first normalisation step at which the regex is found in the page (see module doc).

    Only web pages are read as HTML: source files and diffs hold regexes such as <[^>]+> that
    stripping tags would destroy.
    """
    if regex in page:
        return "verbatim"
    is_diff = url.endswith(".diff")
    is_code = is_diff or url.startswith("https://raw.githubusercontent.com/")
    text = page if is_code else page_text(page)
    if regex in text or any(form in page for form in as_string_literal(regex)):
        return "unescaped"
    if skeleton(regex) in source_skeleton(text, is_diff):
        return "joined"
    return "not found"


def check_dev(rows: list[dict], pages: dict) -> list[dict]:
    results = []
    for row in rows:
        page = pages[fetch_url(row["source_url"])]
        missing = [part for part in row["literal"] if page is None or part not in page]
        results.append({"id": row["id"], "fetched": page is not None, "missing_literals": missing})
    return results


def check_heldout(rows: list[dict], pages: dict) -> list[dict]:
    results = []
    for row in rows:
        url = fetch_url(row["source_url"])
        page = pages[url]
        found = "not fetched" if page is None else heldout_match(row["regex"], page, url)
        results.append({"id": row["id"], "found": found})
    return results


def main() -> int:
    dev = json.loads(DEV_PATH.read_text(encoding="utf-8"))
    heldout = json.loads(HELDOUT_PATH.read_text(encoding="utf-8")) if HELDOUT_PATH.exists() else []
    pages = fetch_all({fetch_url(row["source_url"]) for row in dev + heldout})
    dev_results, heldout_results = check_dev(dev, pages), check_heldout(heldout, pages)

    dev_failures = [r for r in dev_results if not r["fetched"] or r["missing_literals"]]
    steps = {step: [r["id"] for r in heldout_results if r["found"] == step]
             for step in ("verbatim", "unescaped", "joined", "not found", "not fetched")}
    OUT_PATH.write_text(json.dumps({
        "checked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rows": len(dev_results),
        "verified": len(dev_results) - len(dev_failures),
        "failures": dev_failures,
        "heldout": {"rows": len(heldout_results), **steps},
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"dev: {len(dev_results) - len(dev_failures)}/{len(dev_results)} rows: every literal found at its source_url")
    for failure in dev_failures:
        print(f"dev FAIL {failure['id']}: fetched={failure['fetched']} missing={failure['missing_literals']}")
    print(f"heldout: {len(heldout_results)} rows: " + ", ".join(f"{step} {len(ids)}" for step, ids in steps.items()))
    for step in ("joined", "not found", "not fetched"):
        for row_id in steps[step]:
            print(f"heldout {step}: {row_id}")
    unverified = len(dev_failures) + len(steps["not found"]) + len(steps["not fetched"])
    return 1 if unverified else 0


if __name__ == "__main__":
    sys.exit(main())
