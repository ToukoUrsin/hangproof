"""The live demo: a one-page site that runs hangproof on a pattern the visitor types.

Standard library only (http.server), like the tool itself. The server measures
regexes in CPython's real re module, so a visitor can make it burn CPU on
purpose; every limit below exists to keep one visitor from taking the demo down
for the next one.
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections import OrderedDict, defaultdict, deque
from enum import Enum
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
EXAMPLES = json.loads((HERE / "examples.json").read_text(encoding="utf-8"))
# The page's empty slot for the examples. Filled in here, the example buttons and
# the first result are on screen at first paint, with no wait for /api/examples.
EXAMPLES_SLOT = '<script type="application/json" id="examplesData">null</script>'


def _page_with_examples(page: str, examples: list) -> bytes:
    if page.count(EXAMPLES_SLOT) != 1:
        raise ValueError("index.html must hold the examples slot exactly once")
    # "</" inside the JSON would end the script element early; "<\/" is the same JSON.
    data = json.dumps(examples, ensure_ascii=False).replace("</", "<\\/")
    filled = EXAMPLES_SLOT.replace(">null<", ">" + data + "<")
    return page.replace(EXAMPLES_SLOT, filled).encode("utf-8")


PAGE = _page_with_examples((HERE / "index.html").read_text(encoding="utf-8"), EXAMPLES)

MAX_PATTERN_CHARS = 2_000      # the famous outage regexes are all under 200 chars
BUDGET_S = 1.0                 # a measured run this slow counts as a proven hang
MAX_BODY_BYTES = 16_384
# The flags a visitor can tick, by the letter Python's inline syntax uses.
FLAG_BITS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE, "a": re.ASCII}
REQUESTS_PER_MINUTE = 20       # checks per client address; the fix follow-up of a check is free
# A check that finds the single analysis slot taken waits its turn, in arrival order,
# for up to this long; only then does it answer "busy" with a retry hint, so
# visitors who arrive together are all answered instead of refused.
QUEUE_WAIT_S = 40
RETRY_AFTER_S = 5
# A whole check (analysis, proof and fix search) is stopped after this long, so
# one hostile pattern cannot hold the single analysis slot for minutes.
CHECK_DEADLINE_S = 45
# The worker stops measuring after this long and answers with the static verdict,
# marked unfinished, so a check still gets an answer well inside CHECK_DEADLINE_S
# (Python start-up and the static analysis come before and after it).
MEASURE_DEADLINE_S = 30

class _FifoSlot:
    """One holder at a time, handed over in the order the waiters arrived.

    threading.Semaphore wakes an arbitrary waiter, so a visitor could wait out
    the whole queue time while later arrivals overtake them.
    """

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._waiting: deque[object] = deque()
        self._held = False

    def acquire(self, timeout: float | None = None) -> bool:
        ticket = object()
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._changed:
            self._waiting.append(ticket)
            while self._held or self._waiting[0] is not ticket:
                left = None if deadline is None else deadline - time.monotonic()
                if left is not None and left <= 0:
                    self._waiting.remove(ticket)
                    self._changed.notify_all()  # the next in line may now be first
                    return False
                self._changed.wait(left)
            self._waiting.popleft()
            self._held = True
            return True

    def release(self) -> None:
        with self._changed:
            self._held = False
            self._changed.notify_all()


# One analysis at a time: the machine has one shared CPU, and timing runs that
# compete for it would report inflated, unreproducible numbers.
_analysis_lock = _FifoSlot()
_recent_requests: dict[str, list[float]] = defaultdict(list)
_rate_lock = threading.Lock()


def _to_json(value):
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"cannot serialise {type(value).__name__}")


def _allowed(client: str) -> bool:
    now = time.monotonic()
    with _rate_lock:
        # Forget idle clients so the table cannot grow without bound.
        for idle in [c for c, times in _recent_requests.items() if not times or now - times[-1] >= 60]:
            del _recent_requests[idle]
        window = [t for t in _recent_requests[client] if now - t < 60]
        if len(window) >= REQUESTS_PER_MINUTE:
            _recent_requests[client] = window
            return False
        window.append(now)
        _recent_requests[client] = window
        return True


# The same pattern asked again (a visitor re-checking, two visitors trying the same
# example) is answered from memory: a proof costs seconds of the single CPU.
_answers: OrderedDict = OrderedDict()
_answers_lock = threading.Lock()
MAX_REMEMBERED = 256


def _remembered(key):
    with _answers_lock:
        if key in _answers:
            _answers.move_to_end(key)
            return _answers[key]
    return None


def _remember(key, body) -> None:
    with _answers_lock:
        _answers[key] = body
        while len(_answers) > MAX_REMEMBERED:
            _answers.popitem(last=False)


def _refund(client: str) -> None:
    with _rate_lock:
        if _recent_requests.get(client):
            _recent_requests[client].pop()


class Handler(BaseHTTPRequestHandler):
    server_version = "hangproof-demo"
    # A client that sends less body than it announced must not hold a thread forever.
    timeout = 15

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            self._send(HTTPStatus.OK, PAGE, "text/html; charset=utf-8")
        elif path == "/healthz":
            self._send(HTTPStatus.OK, b"ok", "text/plain")
        elif path == "/api/examples":
            self._send_json(HTTPStatus.OK, EXAMPLES)
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/check":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        request, error = self._read_request()
        if error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": error})
            return
        key = (request["pattern"], request["mode"], request["flags"], request["fix"])
        cached = _remembered(key)
        if cached is not None:
            self._send_json(HTTPStatus.OK, {**cached, "remembered": True})
            return
        client = self.headers.get("Fly-Client-IP") or self.client_address[0]
        # The page's fix request after a measured verdict is part of the same check:
        # only the check itself counts against the visitor's rate limit.
        counted = not _is_fix_follow_up(request)
        if counted and not _allowed(client):
            self._send_json(HTTPStatus.TOO_MANY_REQUESTS,
                            {"error": "Too many checks from your address. Try again in a minute."})
            return
        # A pattern re cannot compile is answered by re.compile alone, with no timing
        # run, so it never waits for the slot.
        if not _compiles(request):
            self._answer(request, key)
            return
        if not _analysis_lock.acquire(timeout=QUEUE_WAIT_S):
            if counted:
                _refund(client)  # a check that never ran must not use up the visitor's quota
            self._send_busy()
            return
        try:
            self._answer(request, key)
        finally:
            _analysis_lock.release()

    def _answer(self, request: dict, key: tuple) -> None:
        started = time.perf_counter()
        try:
            body = _run_check(_with_measured_verdict(request))
        except RuntimeError:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"error": "The check failed on the server. Try the command-line tool."})
            return
        if body is None:
            self._send_json(HTTPStatus.GATEWAY_TIMEOUT, {"error": (
                f"This pattern took more than {CHECK_DEADLINE_S} s to check on this small shared server, "
                "so the check was stopped. Run the command-line tool on your own machine for the full answer.")})
            return
        body["elapsed_s"] = round(time.perf_counter() - started, 3)
        # An unfinished measurement may finish next time, on a less busy machine.
        if "error" not in body and not body.get("unfinished"):
            _remember(key, body)
        self._send_json(HTTPStatus.OK, body)

    def _send_busy(self) -> None:
        payload = {"error": (f"Other visitors' checks kept this small server busy for {QUEUE_WAIT_S} s. "
                             "Try again in a few seconds."),
                   "busy": True, "retry_after_s": RETRY_AFTER_S}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(HTTPStatus.SERVICE_UNAVAILABLE)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Retry-After", str(RETRY_AFTER_S))
        self.end_headers()
        self.wfile.write(body)

    def _read_request(self) -> tuple[dict, str | None]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return {}, "Content-Length must be a number."
        if length <= 0 or length > MAX_BODY_BYTES:
            return {}, f"Send a JSON body of 1 to {MAX_BODY_BYTES} bytes."
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}, "The body must be UTF-8 JSON."
        pattern = data.get("pattern") if isinstance(data, dict) else None
        mode = data.get("mode", "search") if isinstance(data, dict) else None
        if not isinstance(pattern, str):
            return {}, "Give a pattern as a string."
        if pattern == "":
            return {}, ("Type a regular expression first. (The empty pattern is valid and safe: "
                        "it matches every string at once.)")
        if len(pattern) > MAX_PATTERN_CHARS:
            return {}, f"Patterns are limited to {MAX_PATTERN_CHARS} characters on this demo; the command-line tool accepts up to 100,000."
        if mode not in ("search", "match", "fullmatch"):
            return {}, "mode must be search, match or fullmatch."
        flag_letters = data.get("flags", "")
        if not isinstance(flag_letters, str) or any(letter not in FLAG_BITS for letter in flag_letters):
            return {}, "flags must be letters from " + "".join(FLAG_BITS) + "."
        fix = data.get("fix", True)
        if not isinstance(fix, bool):
            return {}, "fix must be true or false."
        flags = 0
        for letter in flag_letters:
            flags |= FLAG_BITS[letter]
        return {"pattern": pattern, "mode": mode, "flags": flags, "fix": fix}, None

    def _send_json(self, status: HTTPStatus, payload) -> None:
        self._send(status, json.dumps(payload, default=_to_json).encode("utf-8"), "application/json")

    def _send(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store" if content_type == "application/json" else "public, max-age=300")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        # Fly collects stdout; keep one short line per request and never log patterns,
        # which are visitor input.
        print(f"{self.command} {urlparse(self.path).path} {args[1] if len(args) > 1 else ''}", flush=True)


def _compiles(request: dict) -> bool:
    try:
        re.compile(request["pattern"], request["flags"])
    except (re.error, OverflowError, RecursionError):
        return False
    return True


def _remembered_verdict(request: dict) -> dict | None:
    """The quick request's measured answer for the same check, when remembered and finished."""
    quick = _remembered((request["pattern"], request["mode"], request["flags"], False))
    if quick is None or quick.get("verdict") not in ("hangs-proven", "can-hang"):
        return None
    return quick


def _is_fix_follow_up(request: dict) -> bool:
    """A fix request for a check whose measured verdict is already remembered."""
    return request["fix"] and _remembered_verdict(request) is not None


def _with_measured_verdict(request: dict) -> dict:
    """A fix request, with the verdict the quick request already measured, when remembered.

    The page asks for the verdict first and the fix second; the second need
    not prove the hang again, so its time goes to the fix search. With nothing
    remembered (a cold cache, or an unfinished measurement), it proves as before.
    """
    quick = _remembered_verdict(request) if request["fix"] else None
    if quick is None:
        return request
    measured = {key: value for key, value in quick.items()
                if key not in ("remembered", "elapsed_s")}
    return {**request, "measured": measured}


def _run_check(request: dict) -> dict | None:
    """Run one check in a separate process group; None when it passed the deadline.

    A new session makes the worker the leader of its own process group, so one
    killpg also stops the timing runs it started.
    """
    worker = subprocess.Popen(
        [sys.executable, "-m", "web.worker"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, start_new_session=True, cwd=HERE.parent)
    payload = json.dumps({**request, "budget_s": BUDGET_S,
                          "measure_s": MEASURE_DEADLINE_S}).encode("utf-8")
    try:
        out, _ = worker.communicate(payload, timeout=CHECK_DEADLINE_S)
    except subprocess.TimeoutExpired:
        os.killpg(worker.pid, signal.SIGKILL)
        worker.communicate()
        return None
    if worker.returncode != 0:
        raise RuntimeError(f"worker exited with {worker.returncode}")
    return json.loads(out)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
