"""Fixture: patterns bound to a name once, then passed to re."""
import re

MODULE_PATTERN = r"(a|b)+c"
REBOUND = "x+"
REBOUND = "y+"


def local_constant(text):
    local_pattern = r"\d+$"
    return re.search(local_pattern, text)


def module_constant(text):
    return re.fullmatch(MODULE_PATTERN, text)


def rebound(text):
    return re.match(REBOUND, text)


def parameter(pattern, text):
    return re.match(pattern, text)
