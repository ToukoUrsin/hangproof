"""Fixture: direct re calls in every literal form the scanner accepts."""
import re
import re as rx
from re import IGNORECASE as IC, compile as make, fullmatch

re.search(r"\d+$", "x")
rx.match("a" "b", "ab")
fullmatch(f"(x|y)+", "xy")
re.sub("a+", "", "aaa", 0, re.M | re.S)
re.findall(pattern="b+", string="bb", flags=IC)
re.split(r"\s*,\s*", "a, b", flags=re.RegexFlag.VERBOSE)
re.compile("c+").fullmatch("ccc")
make("m+").search("mm")
re.match(r"^(a+)+$", "aaaa!")
re.search("d+", "dd", re.DEBUG)
