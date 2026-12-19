"""Fixture: re reaches this file only through a star import, as in nltk's corpus readers."""
from package.api import *

PARA = re.compile(r"<p>(.*?)</p>")
