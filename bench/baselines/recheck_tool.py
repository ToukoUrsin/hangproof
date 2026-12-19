"""recheck (npm "recheck", https://makenowjust-labs.github.io/recheck/) as a baseline.

recheck analyses JavaScript semantics. We hand it the regex as JavaScript would see it (the
original JS source when the regex came from JS, otherwise a Python regex with its Python-only
spellings rewritten), take its verdict and attack, and measure the attack in CPython's re
like every other tool's.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from bench.measure import Attack
from bench.verdict import ABSTAIN, CLEAR, FLAGGED, ToolVerdict

RUNNER = Path(__file__).with_name("recheck_runner.mjs")
BATCH_LIMIT_SECONDS = 3 * 3600

# Python-only spellings with an exact JavaScript equivalent. Anything else Python-only is
# passed through unchanged and recheck reports it as invalid (an abstention, not a miss).
_ESCAPES_TO_JS = {"\\A": "^", "\\Z": "$"}
# The whitespace sre_parse skips under VERBOSE (re/_parser.py WHITESPACE).
_VERBOSE_WHITESPACE = frozenset(" \t\n\r\v\f")
_JS_FLAGS = {"i": "i", "m": "m", "s": "s", "x": "", "a": ""}


def rewrite_python_only(pattern: str) -> str:
    r"""Rewrite \A, \Z, (?P<name> and (?P=name) into JavaScript; escaped text stays as it is."""
    out, i = [], 0
    while i < len(pattern):
        if pattern[i] == "\\":
            pair = pattern[i:i + 2]
            out.append(_ESCAPES_TO_JS.get(pair, pair))
            i += 2
        elif pattern.startswith("(?P<", i):
            out.append("(?<")
            i += 4
        elif pattern.startswith("(?P=", i) and (close := pattern.find(")", i)) > 0:
            out.append("\\k<" + pattern[i + 4:close] + ">")
            i = close + 1
        else:
            out.append(pattern[i])
            i += 1
    return "".join(out)


def strip_verbose(pattern: str) -> str:
    """The pattern with VERBOSE whitespace and # comments removed, as sre_parse skips them.

    JavaScript has no VERBOSE flag, so this is how a verbose Python regex reaches recheck with
    the same meaning. Escaped characters and character classes are kept as written, because
    VERBOSE does not apply inside them; a "]" right after "[" or "[^" is a literal, not the end.
    """
    out, i, in_class = [], 0, False
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            out.append(pattern[i:i + 2])
            i += 2
        elif in_class:
            in_class = char != "]"
            out.append(char)
            i += 1
        elif char == "[":
            opening = re.match(r"\[\^?\]?", pattern[i:]).group()
            out.append(opening)
            in_class = True
            i += len(opening)
        elif char in _VERBOSE_WHITESPACE:
            i += 1
        elif char == "#":
            newline = pattern.find("\n", i)
            i = len(pattern) if newline < 0 else newline + 1
        else:
            out.append(char)
            i += 1
    return "".join(out)


def js_form(row: dict) -> tuple[str, str]:
    """(source, flags) for recheck.

    The real call mode is kept where JS can say it: re.match is a sticky (y) regex, and
    re.fullmatch is a sticky regex wrapped in ^(?:...)$, which means the same without the m flag.
    """
    if row["lang"] == "js":
        source = row.get("pattern_original") or row["pattern"]
    else:
        pattern = strip_verbose(row["pattern"]) if "x" in row["flags"] else row["pattern"]
        source = rewrite_python_only(pattern)
    flags = "".join(_JS_FLAGS[letter] for letter in row["flags"])
    if row["mode"] == "fullmatch" and "m" not in flags:
        source, flags = f"^(?:{source})$", flags + "y"
    elif row["mode"] in ("match", "fullmatch"):
        flags += "y"
    return source, flags


def run_batch(rows: list[dict]) -> dict[str, dict]:
    """recheck's raw diagnostics per row key, from one node process for the whole batch."""
    jobs = []
    for row in rows:
        source, flags = js_form(row)
        jobs.append({"id": row["key"], "source": source, "flags": flags})
    done = subprocess.run(["node", str(RUNNER)], input=json.dumps(jobs), capture_output=True,
                          text=True, timeout=BATCH_LIMIT_SECONDS, check=True)
    results = (json.loads(line) for line in done.stdout.splitlines())
    return {result["id"]: result for result in results}


def _attack(attack: dict) -> Attack:
    """recheck's AttackPattern: each pump repeats base + bias times, then the suffix follows."""
    parts = tuple((p["prefix"], p["pump"], p["bias"]) for p in attack["pumps"])
    return Attack(parts, attack["suffix"])


def verdict(raw: dict) -> ToolVerdict:
    seconds = raw.get("seconds", 0.0)
    if raw["status"] == "safe":
        return ToolVerdict(CLEAR, seconds=seconds, detail=raw["complexity"]["summary"])
    if raw["status"] != "vulnerable":
        error = raw.get("error") or {}
        return ToolVerdict(ABSTAIN, seconds=seconds,
                           detail=f"{error.get('kind', 'unknown')}: {error.get('message', '')}".strip())
    return ToolVerdict(FLAGGED, (_attack(raw["attack"]),), seconds, detail=raw["complexity"]["summary"])


def attack_matches_string(raw: dict) -> bool:
    """Our reading of AttackPattern rebuilds recheck's own attack string (a self-check)."""
    attack = raw["attack"]
    return _attack(attack).text(attack["base"]) == attack["string"]
