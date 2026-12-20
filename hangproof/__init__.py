"""hangproof: prove whether a Python regular expression can hang, and prove the fix."""
from .sre_shape import check_re_internals

__version__ = "0.1.0"

# Before anything else: the analysis reads CPython's private re parser, and
# a parser of another shape must stop the import, not mislead the analysis.
check_re_internals()
