"""Fixture: regex literals in every quoting style that --diff meets."""
import re

_RAW = re.compile(r"^(a+)+$")
_PLAIN = re.compile("^(b\\d+)+$")
_TRIPLE = re.compile(r'''^(c+)+$''')
_QUOTES = re.compile(r"^(['x]+)+$")
_SPLIT = re.compile(r"^(d+)" r"+$")
_FSTRING = re.compile(f"^(e+)+$")
_NAMED = r"^(g+)+$"
_LEAKED = re.compile(r"^(k+)+$")
_PRICE = re.compile(r"\d+\.\d\d")
_STARTS = re.compile(r"^(s+)+$")
PUBLIC = re.compile(r"^(p+)+$")


def use(text):
    found = [_RAW.match(text), _PLAIN.match(text), _TRIPLE.match(text), _QUOTES.match(text)]
    found += [_SPLIT.match(text), _FSTRING.match(text), re.match(_NAMED, text)]
    found += [_PRICE.findall(text), _STARTS.match(text, 1), PUBLIC.match(text)]
    return found
