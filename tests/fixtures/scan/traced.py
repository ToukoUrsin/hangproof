"""Fixture: compiled patterns traced to the methods called on them."""
import re

WORD = re.compile(r"\w+", re.I)
_SPACE = re.compile(r"\s+")
LEAK = re.compile("leak")
UNUSED = re.compile("unused")


def words(text):
    return WORD.findall(text)


def tidy(text):
    if _SPACE.match(text):
        return _SPACE.fullmatch(text)
    return _SPACE.pattern


def leak():
    return LEAK


class Parser:
    KEY = re.compile("k+")

    def __init__(self):
        self.value = re.compile("v+")

    def parse(self, text):
        return self.KEY.match(text) and self.value.fullmatch(text)
