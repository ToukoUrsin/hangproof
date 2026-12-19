"""Notes: what each stage of the analysis says about its own approximations.

Several stages add the same remark more than once (a \b note for every \b
in the pattern), and the reader wants each remark once, in the order it was
first made.
"""
from __future__ import annotations

from collections.abc import Iterable


class Notes:
    """An ordered set of messages."""

    def __init__(self, messages: Iterable[str] = ()) -> None:
        self._messages: dict[str, None] = dict.fromkeys(messages)

    def add(self, message: str) -> None:
        self._messages.setdefault(message)

    def extend(self, messages: Iterable[str]) -> None:
        for message in messages:
            self.add(message)

    def as_tuple(self) -> tuple[str, ...]:
        return tuple(self._messages)
