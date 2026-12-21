"""Run one check for the demo server, and answer before the server's deadline.

The server starts this module for every visitor check and kills its whole
process group at server.CHECK_DEADLINE_S. On the demo's small shared CPU a
proof can need longer than that (a quadratic hang must grow its input to
thousands of characters before one run passes the budget), and a killed
check would leave the visitor with no answer at all. So the static verdict
is computed first, in this process, and the measured check runs in a child
process group of its own with a shorter limit. When that limit passes, the
child is stopped and the visitor gets the static verdict, marked unfinished,
with the command that finishes the measurement on their own machine.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from dataclasses import asdict, fields, replace
from enum import Enum

from hangproof.api import add_fix, check, unfinished_sweep
from hangproof.model import Proof, Pump, Result, Verdict

# The flag letters the command line takes, for the command that finishes a check.
_FLAG_LETTERS = {"A": re.ASCII, "I": re.IGNORECASE, "M": re.MULTILINE, "S": re.DOTALL,
                 "X": re.VERBOSE}
_STATIC_ONLY_NOTE = "proof not run: this is a static finding only"


def main() -> None:
    request = json.loads(sys.stdin.read())
    if "--measure" in sys.argv[1:]:
        sys.stdout.write(_document(_measure(request)))
        return
    if request.get("measured") is not None:
        sys.stdout.write(_fix_for_measured(request))
        return
    started = time.monotonic()
    static = _check(request, measure=False)
    # An invalid pattern, or one with nothing the analysis could follow, has
    # nothing to measure: the static answer is the whole answer.
    if static.verdict in (Verdict.INVALID, Verdict.UNSUPPORTED):
        sys.stdout.write(_document(static))
        return
    remaining = request["measure_s"] - (time.monotonic() - started)
    measured = _measured_in_child(request, remaining) if remaining > 0 else None
    if measured is None:
        measured = _document(_unfinished(static, request), finish=finish_command(request))
    sys.stdout.write(measured)


def _check(request: dict, measure: bool) -> Result:
    # The page asks twice: first without the fix search, so the measured hang
    # shows in seconds, then with it. pasted: a visitor pastes text, so the
    # regex it probably wraps is checked too.
    return check(request["pattern"], flags=request.get("flags", 0), mode=request["mode"],
                 budget_s=request["budget_s"], prove=measure,
                 fix=measure and request.get("fix", True), pasted=True)


def _measure(request: dict) -> Result:
    # The page's fix request after a measured verdict brings that verdict along:
    # then only the fix search runs, and the proof is not repeated.
    if request.get("measured") is not None:
        return add_fix(_result_from(request["measured"]))
    return _check(request, measure=True)


def _fix_for_measured(request: dict) -> str:
    """The fix search for a verdict the quick request already measured, within the limit."""
    answer = _measured_in_child(request, request["measure_s"])
    if answer is not None:
        return answer
    measured = _result_from(request["measured"])
    stopped = (f"the fix search did not finish within the demo server's "
               f"{request['measure_s']:g} s; run {finish_command(request)} for a fix")
    return _document(replace(measured, notes=(*measured.notes, stopped)))


def _result_from(document: dict) -> Result:
    """The Result a measured answer's JSON was written from (its fix left out)."""
    proof = document["proof"]
    if proof is not None:
        proof = _build(Proof, {**proof, "curve": tuple(tuple(run) for run in proof["curve"])})
    return _build(Result, {
        **document,
        "verdict": Verdict(document["verdict"]),
        "pumps": tuple(_build(Pump, pump) for pump in document["pumps"]),
        "proof": proof,
        "fix": None,
        "unsupported": tuple(document["unsupported"]),
        "notes": tuple(document["notes"]),
    })


def _build(cls, data: dict):
    # Derived keys the JSON adds (severity, attack_length, ...) are not fields.
    return cls(**{field.name: data[field.name] for field in fields(cls) if field.name in data})


def _measured_in_child(request: dict, limit_s: float) -> str | None:
    """The measured check's JSON from a child process group, or None if it ran past limit_s.

    A new session makes the child the leader of its own process group, so one
    killpg also stops the timing runs it started.
    """
    child = subprocess.Popen([sys.executable, "-m", "web.worker", "--measure"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        out, _ = child.communicate(json.dumps(request).encode("utf-8"), timeout=limit_s)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.communicate()
        return None
    if child.returncode != 0:
        raise RuntimeError(f"the measured check exited with {child.returncode}")
    return out.decode("utf-8")


def _unfinished(static: Result, request: dict) -> Result:
    """The static verdict, saying plainly that its measurement was stopped, and how to finish it."""
    notes = tuple(note for note in static.notes if note != _STATIC_ONLY_NOTE)
    stopped = (f"unfinished: the demo server stopped measuring after "
               f"{request['measure_s']:g} s, before any run passed the "
               f"{request['budget_s']:g} s budget; finish it with {finish_command(request)}")
    if static.verdict is Verdict.SAFE:
        stopped = ("unfinished: the measured sweep that confirms SAFE did not finish within "
                   f"the demo server's {request['measure_s']:g} s; finish it with "
                   f"{finish_command(request)}")
        # never SAFE on an unfinished sweep (judge round 9): not fully analysed
        static = unfinished_sweep(static)
    return replace(static, notes=(stopped, *notes))


def finish_command(request: dict) -> str:
    """The command line that runs the same check, unhurried, on the visitor's machine."""
    letters = "".join(letter for letter, bit in _FLAG_LETTERS.items()
                      if request.get("flags", 0) & bit)
    flags = f" --flags {letters}" if letters else ""
    return (f"python3 -m hangproof check --mode {request['mode']}{flags} -- "
            f"{shlex.quote(request['pattern'])}")


def _document(result: Result, finish: str | None = None) -> str:
    """The JSON the page reads; finish is the command for a check stopped unfinished."""
    document = asdict(result)
    # The CLI's JSON rule (report.to_json): "fix" holds only a verified rewrite, so
    # a client that applies it can never apply a partial or an unverified one;
    # anything else the fix search found goes under "candidate".
    verified = result.fix is not None and result.fix.verified
    document["candidate"] = None if verified else document["fix"]
    if not verified:
        document["fix"] = None
    # derived fields asdict leaves out: how long an input the proof needed
    document["severity"] = result.severity
    document["attack_length"] = result.attack_length
    document["unfinished"] = finish is not None
    document["finish_command"] = finish
    return json.dumps(document, default=_plain)


def _plain(value):
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"cannot serialise {type(value).__name__}")


if __name__ == "__main__":
    main()
