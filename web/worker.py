"""Run one check in its own process group, so the server can stop it as a whole.

The server starts this module for every visitor check and kills the whole
process group if it runs past the deadline: hangproof's own timing runs are
child processes too, and they must die with it.
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict
from enum import Enum

from hangproof.api import check


def _plain(value):
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"cannot serialise {type(value).__name__}")


def main() -> None:
    request = json.loads(sys.stdin.read())
    # The page asks twice: first without the fix search, so the measured hang
    # shows in seconds, then with it.
    result = check(request["pattern"], flags=request.get("flags", 0), mode=request["mode"],
                   budget_s=request["budget_s"], fix=request.get("fix", True),
                   pasted=True)  # a visitor pastes text, so check the regex it probably wraps too
    document = asdict(result)
    # derived fields asdict leaves out: how long an input the proof needed
    document["severity"] = result.severity
    document["attack_length"] = result.attack_length
    sys.stdout.write(json.dumps(document, default=_plain))


if __name__ == "__main__":
    main()
