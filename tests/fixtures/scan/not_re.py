"""Fixture: another engine bound to the name re, and look-alike calls."""
import regex as re

re.search("(a+)+$", "x")
"text".find("a+")
