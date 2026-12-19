"""Fixture: regex calls the scanner finds but must not analyse."""
import re

PATTERN = "dyn" + "amic"
re.search(PATTERN, "x")
re.search(f"{PATTERN}+", "x")
re.match(b"bytes+", b"x")
re.match("a", "a", flags=FLAGS)
re.match(*("a", "a"))
re.compile()
re.match("a", "a", **OPTIONS)
