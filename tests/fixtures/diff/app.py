"""Fixture: regex literals in every quoting style that --diff meets."""
import re

RAW = re.compile(r"^(a+)+$")
PLAIN = re.compile("^(b\\d+)+$")
TRIPLE = re.compile(r'''^(c+)+$''')
QUOTES = re.compile(r"^(['x]+)+$")
SPLIT = re.compile(r"^(d+)" r"+$")
FSTRING = re.compile(f"^(e+)+$")
NAMED = r"^(g+)+$"
LEAKED = re.compile(r"^(k+)+$")


def use(text):
    found = [RAW.match(text), PLAIN.match(text), TRIPLE.match(text), QUOTES.match(text)]
    found += [SPLIT.match(text), FSTRING.match(text), re.match(NAMED, text)]
    return found
