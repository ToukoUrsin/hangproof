"""Load the two datasets into one row shape: id, label, pattern, flags, mode, lang (+ provenance).

data/regexes.json (the development set) records flags and call mode as fields. The held-out set,
data/heldout.json, was written separately in a lighter schema: no mode, and flags only in the
prose of each entry's "note". It is never edited to suit the bench; instead the spellings its
notes use are mapped here, by an explicit table, and anything the table cannot express is
reported in bench/numbers.json rather than guessed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

FLAG_BITS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE, "a": re.ASCII}

# Spellings of Python flags in held-out notes ("flags re.IGNORECASE | re.DOTALL", "re.I | re.M").
# re.UNICODE is the default for str patterns, so it adds no letter.
_PYTHON_FLAG = re.compile(r"\bre\.(IGNORECASE|DOTALL|MULTILINE|VERBOSE|ASCII|UNICODE|[ISMXAU])\b")
_PYTHON_FLAG_LETTER = {
    "IGNORECASE": "i", "I": "i", "DOTALL": "s", "S": "s", "MULTILINE": "m", "M": "m",
    "VERBOSE": "x", "X": "x", "ASCII": "a", "A": "a", "UNICODE": "", "U": "",
}
# Prose for other engines' flags, written as the Python flag with the same meaning.
_PHRASE_LETTERS = {
    "case-insensitive": "i",
    "Ruby ^ is per-line": "m",       # Ruby's ^ and $ always match at line breaks
    "Ruby /m = Python DOTALL": "s",
}
# A bytes pattern has no str form with identical classes (\d, \w, \s are ASCII-only on bytes);
# such rows run as str patterns, and the bench lists them so a reader can discount them.
# (PCRE's u flag needs no entry: Python str patterns are Unicode already.)
_UNEXPRESSED = ("bytes pattern", "bytes)")
_HELDOUT_LANG = {"python": "python", "javascript": "js"}
HELDOUT_MODE = "search"   # no call site recorded; search is the worst case of the three


def flag_bits(letters: str) -> int:
    bits = 0
    for letter in letters:
        bits |= FLAG_BITS[letter]
    return bits


def flags_from_note(note: str) -> tuple[str, list[str]]:
    """(flag letters, phrases with no Python flag) read from a held-out note."""
    letters = {_PYTHON_FLAG_LETTER[name] for name in _PYTHON_FLAG.findall(note)}
    letters |= {letter for phrase, letter in _PHRASE_LETTERS.items() if phrase in note}
    unexpressed = [phrase for phrase in _UNEXPRESSED if phrase in note]
    return "".join(sorted(letters - {""})), unexpressed


def _dev_row(entry: dict) -> dict:
    return {
        "id": entry["id"], "label": entry["label"], "pattern": entry["pattern"],
        "flags": entry["flags"], "mode": entry["mode"], "lang": entry["lang"],
        "pattern_original": entry.get("pattern_original"), "source_url": entry["source_url"],
    }


def _heldout_row(entry: dict) -> dict:
    flags, unexpressed = flags_from_note(entry.get("note", ""))
    return {
        "id": entry["id"], "label": entry["label"], "pattern": entry["regex"],
        "flags": flags, "mode": HELDOUT_MODE,
        "lang": _HELDOUT_LANG.get(entry["language"], "other"),
        "pattern_original": None, "source_url": entry["source_url"],
        "flags_not_expressed": unexpressed,
    }


def load(name: str, path: Path) -> list[dict]:
    """Rows of one dataset file, each with "dataset" and a "key" unique across datasets."""
    entries = json.loads(path.read_text(encoding="utf-8"))
    adapt = _heldout_row if name == "heldout" else _dev_row
    return [{**adapt(entry), "dataset": name, "key": f"{name}/{entry['id']}"} for entry in entries]
