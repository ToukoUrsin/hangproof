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


def binds_hidden():
    hidden = r"(x+)+$"
    return hidden


def uses_hidden(text):
    return re.search(hidden, text)


class Holder:
    CLASS_PATTERN = r"(y+)+$"

    def method(self, text):
        return re.search(CLASS_PATTERN, text)


def outer(text):
    enclosing = r"(z+)+$"

    def inner():
        return re.search(enclosing, text)
    return inner
