"""The live demo's server: input limits, error messages and the per-check deadline.

These run the real http.server on a free local port; the deadline test swaps in
a tiny deadline instead of waiting 45 seconds.
"""
import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from dataclasses import fields, replace
from http.server import ThreadingHTTPServer
from unittest import mock

from hangproof.api import check
from hangproof.model import Fix, Result, Verdict
from web import server, worker


class DemoServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.quiet = mock.patch.object(server.Handler, "log_message", lambda *args: None)
        cls.quiet.start()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.quiet.stop()

    def setUp(self):
        server._recent_requests.clear()
        server._answers.clear()

    def post(self, payload, raw=None):
        data = raw if raw is not None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(self.base + "/api/check", data=data,
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_page_health_and_examples_are_served(self):
        for path, kind in (("/", "text/html"), ("/healthz", "text/plain"), ("/api/examples", "application/json")):
            with urllib.request.urlopen(self.base + path, timeout=10) as response:
                self.assertEqual(response.status, 200)
                self.assertIn(kind, response.headers["Content-Type"])

    def test_the_page_arrives_with_the_examples_in_it(self):
        # The example buttons and the first result paint without waiting for /api/examples.
        with urllib.request.urlopen(self.base + "/", timeout=10) as response:
            page = response.read().decode("utf-8")
        self.assertEqual(_embedded_examples(page), server.EXAMPLES)

    def test_embedded_examples_cannot_end_their_script_early(self):
        hostile = [{"label": "</script><script>alert(1)</script>"}]
        page = server._page_with_examples(server.EXAMPLES_SLOT, hostile).decode("utf-8")
        self.assertEqual(page.count("</script>"), 1)
        self.assertEqual(_embedded_examples(page), hostile)

    def test_unknown_paths_are_404_json(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.base + "/nope", timeout=10)
        self.assertEqual(caught.exception.code, 404)

    def test_bad_requests_get_one_plain_sentence(self):
        cases = [
            (None, b"not json"),
            ({"mode": "search"}, None),
            ({"pattern": 5}, None),
            ({"pattern": "a", "mode": "scan"}, None),
            ({"pattern": "a" * (server.MAX_PATTERN_CHARS + 1)}, None),
        ]
        for payload, raw in cases:
            status, body = self.post(payload, raw)
            self.assertEqual(status, 400, (payload, raw))
            self.assertIsInstance(body["error"], str)

    def test_flags_and_fix_choice_are_validated(self):
        for payload in ({"pattern": "a", "flags": "q"}, {"pattern": "a", "flags": 3}, {"pattern": "a", "fix": "yes"}):
            status, body = self.post(payload)
            self.assertEqual(status, 400, payload)

    def test_flags_reach_the_check(self):
        # The two branches only overlap when IGNORECASE folds the Kelvin sign into k.
        status, plain = self.post({"pattern": "^(?:\u212ab|kb)+$", "mode": "fullmatch", "fix": False})
        status_i, folded = self.post({"pattern": "^(?:\u212ab|kb)+$", "mode": "fullmatch", "flags": "i", "fix": False})
        self.assertEqual((status, status_i), (200, 200))
        self.assertEqual(plain["flags"], 0)
        self.assertNotEqual(folded["flags"], 0)
        self.assertEqual(plain["verdict"], "safe")
        self.assertIn(folded["verdict"], ("hangs-proven", "can-hang"))

    def test_without_the_fix_search_no_fix_is_returned(self):
        status, body = self.post({"pattern": "^(a+)+$", "mode": "fullmatch", "fix": False})
        self.assertEqual(status, 200)
        self.assertIsNone(body["fix"])

    def test_a_safe_pattern_is_answered_with_a_full_result(self):
        status, body = self.post({"pattern": "^[a-z]+$", "mode": "fullmatch"})
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "safe")
        self.assertIn("elapsed_s", body)

    def test_a_check_past_the_deadline_is_stopped_and_explained(self):
        with mock.patch.object(server, "CHECK_DEADLINE_S", 0.01):
            status, body = self.post({"pattern": "^(a+)+$", "mode": "fullmatch"})
        self.assertEqual(status, 504)
        self.assertIn("command-line tool", body["error"])

    def test_a_measurement_past_its_limit_answers_with_the_static_verdict_marked_unfinished(self):
        # A quadratic hang needs thousands of characters before a run passes 1 s;
        # with a 1 s measuring limit the worker must stop and still answer.
        payload = {"pattern": r"^\s*\S*\s*$", "mode": "search", "fix": False}
        with mock.patch.object(server, "MEASURE_DEADLINE_S", 1.0):
            status, body = self.post(payload)
            _, again = self.post(payload)
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "can-hang")
        self.assertTrue(body["unfinished"])
        self.assertEqual(body["finish_command"],
                         "python3 -m hangproof check --mode search -- '^\\s*\\S*\\s*$'")
        self.assertTrue(
            body["notes"][0].startswith("unfinished: the demo server stopped measuring"))
        self.assertNotIn("proof not run: this is a static finding only", body["notes"])
        self.assertFalse(again.get("remembered", False), "an unfinished answer is not remembered")

    def test_a_finished_check_says_it_is_not_unfinished(self):
        status, body = self.post({"pattern": "^[a-z]+$", "mode": "fullmatch", "fix": False})
        self.assertEqual(status, 200)
        self.assertEqual((body["unfinished"], body["finish_command"]), (False, None))

    def test_the_fix_request_reuses_the_measured_verdict(self):
        payload = {"pattern": "^(a+)+$", "mode": "fullmatch"}
        _, quick = self.post({**payload, "fix": False})
        status, full = self.post({**payload, "fix": True})
        self.assertEqual((status, quick["verdict"]), (200, "hangs-proven"))
        # A second proof would time new runs; the very same curve shows it was reused.
        self.assertEqual(full["proof"], quick["proof"])
        self.assertIsNotNone(full["fix"])

    def test_with_nothing_remembered_the_fix_request_proves_as_before(self):
        status, full = self.post({"pattern": "^(a+)+$", "mode": "fullmatch", "fix": True})
        self.assertEqual((status, full["verdict"]), (200, "hangs-proven"))
        self.assertTrue(full["proof"]["curve"])
        self.assertIsNotNone(full["fix"])

    def test_a_fix_search_past_the_limit_keeps_the_measured_verdict(self):
        payload = {"pattern": "^(a+)+$", "mode": "fullmatch"}
        _, quick = self.post({**payload, "fix": False})
        with mock.patch.object(server, "MEASURE_DEADLINE_S", 0.01):
            status, full = self.post({**payload, "fix": True})
        self.assertEqual(status, 200)
        self.assertEqual((full["verdict"], full["proof"]), (quick["verdict"], quick["proof"]))
        self.assertFalse(full["unfinished"])
        self.assertIsNone(full["fix"])
        self.assertIn("the fix search did not finish", full["notes"][-1])

    def test_a_busy_demo_answers_busy_after_its_queue_wait_with_a_retry_hint(self):
        server._analysis_lock.acquire()
        try:
            with mock.patch.object(server, "QUEUE_WAIT_S", 0.05):
                started = time.monotonic()
                status, body = self.post({"pattern": "^[a-z]+$", "mode": "fullmatch"})
                waited = time.monotonic() - started
        finally:
            server._analysis_lock.release()
        self.assertEqual(status, 503)
        self.assertTrue(body["busy"])
        self.assertEqual(body["retry_after_s"], server.RETRY_AFTER_S)
        self.assertLess(waited, 5)

    def test_parallel_checks_wait_their_turn_instead_of_being_refused(self):
        payloads = [{"pattern": f"^[a-z]{{{n}}}$", "mode": "fullmatch", "fix": False} for n in range(1, 5)]
        answers = [None] * len(payloads)

        def ask(i):
            answers[i] = self.post(payloads[i])

        threads = [threading.Thread(target=ask, args=(i,)) for i in range(len(payloads))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual([status for status, _ in answers], [200] * len(payloads))

    def test_an_invalid_or_empty_pattern_never_waits_for_the_slot(self):
        server._analysis_lock.acquire()
        try:
            invalid = self.post({"pattern": "(a", "mode": "search", "fix": False})
            empty = self.post({"pattern": "", "mode": "search"})
        finally:
            server._analysis_lock.release()
        self.assertEqual((invalid[0], invalid[1]["verdict"]), (200, "invalid"))
        self.assertEqual(empty[0], 400)
        self.assertIn("Type a regular expression first", empty[1]["error"])

    def test_a_remembered_answer_never_waits_for_the_busy_slot(self):
        payload = {"pattern": "^[a-z]+$", "mode": "fullmatch", "fix": False}
        self.post(payload)
        server._analysis_lock.acquire()
        try:
            status, body = self.post(payload)
        finally:
            server._analysis_lock.release()
        self.assertEqual(status, 200)
        self.assertTrue(body["remembered"])

    def test_only_the_check_counts_against_the_rate_limit_not_its_fix_follow_up(self):
        payload = {"pattern": "^(a+)+$", "mode": "fullmatch"}
        with mock.patch.object(server, "REQUESTS_PER_MINUTE", 1):
            quick_status, _ = self.post({**payload, "fix": False})
            fix_status, _ = self.post({**payload, "fix": True})
            next_status, _ = self.post({"pattern": "^(b+)+$", "mode": "fullmatch", "fix": False})
        self.assertEqual((quick_status, fix_status, next_status), (200, 200, 429))

    def test_the_same_request_is_answered_from_memory(self):
        payload = {"pattern": "^[a-z]+$", "mode": "fullmatch", "fix": False}
        self.post(payload)
        status, body = self.post(payload)
        self.assertEqual(status, 200)
        self.assertTrue(body.get("remembered"))

    def test_one_client_is_rate_limited(self):
        with mock.patch.object(server, "REQUESTS_PER_MINUTE", 1):
            self.post({"pattern": "a"})
            status, body = self.post({"pattern": "b"})
        self.assertEqual(status, 429)
        self.assertIn("minute", body["error"])



def _embedded_examples(page: str):
    start = page.index('id="examplesData">') + len('id="examplesData">')
    return json.loads(page[start:page.index("</script>", start)])


class FifoSlotTest(unittest.TestCase):
    def test_waiters_get_the_slot_in_arrival_order(self):
        slot, order = server._FifoSlot(), []
        slot.acquire()

        def wait(name):
            slot.acquire()
            order.append(name)
            slot.release()

        threads = []
        for name in "abc":
            threads.append(threading.Thread(target=wait, args=(name,)))
            threads[-1].start()
            time.sleep(0.05)  # so each arrives after the one before
        slot.release()
        for thread in threads:
            thread.join(5)
        self.assertEqual(order, ["a", "b", "c"])

    def test_a_waiter_past_its_timeout_gives_up_and_leaves_the_queue(self):
        slot = server._FifoSlot()
        slot.acquire()
        self.assertFalse(slot.acquire(timeout=0.05))
        slot.release()
        self.assertTrue(slot.acquire(timeout=0.05))


class WorkerDocumentTest(unittest.TestCase):
    """The worker's answer follows the CLI's JSON rule: "fix" is only ever a verified
    rewrite. A judge found a partial (still hangs at 65,536 chars) under "fix" for
    '^\\s*#.*$' with re.MULTILINE, through the page's fix follow-up."""

    def setUp(self):
        self.base = check("^(a+)+$", mode="fullmatch", prove=False, fix=False)

    def document(self, rewrite):
        return json.loads(worker._document(replace(self.base, fix=rewrite)))

    def test_a_partial_rewrite_is_a_candidate_not_a_fix(self):
        partial = Fix("^(?>a+)+$", "atomic group", 0.0001, 3000, 0,
                      shortfall="partial: defuses the found attack, still hangs at 65,536 chars")
        answer = self.document(partial)
        self.assertIsNone(answer["fix"])
        self.assertEqual(answer["candidate"]["shortfall"], partial.shortfall)

    def test_a_rewrite_that_changes_the_results_is_a_candidate_not_a_fix(self):
        answer = self.document(Fix("^a+$", "collapse", 0.0001, 2990, 10, counterexample="a\n"))
        self.assertIsNone(answer["fix"])
        self.assertEqual(answer["candidate"]["disagreed"], 10)

    def test_a_verified_rewrite_is_the_fix(self):
        answer = self.document(Fix("^(?>a+)+$", "atomic group", 0.0001, 3000, 0))
        self.assertEqual(answer["fix"]["pattern"], "^(?>a+)+$")
        self.assertIsNone(answer["candidate"])

    def test_no_rewrite_is_neither(self):
        answer = self.document(None)
        self.assertEqual((answer["fix"], answer["candidate"]), (None, None))


class CachedExamplesTest(unittest.TestCase):
    """web/examples.json caches engine results that the page shows before any check.

    A stale cache once showed the Cloudflare example as FIX: VERIFIED after the
    engine had learned that its best rewrite still hangs (a partial). These
    tests fail when the cache no longer matches the current engine, so it is
    regenerated (python3 -m web.make_examples) before it can ship.
    """

    def test_every_cached_result_has_the_current_result_shape(self):
        # The keys a live answer has: the Result's fields plus the ones the worker
        # derives; without severity the cached Cloudflare card lost its badge.
        current = {field.name for field in fields(Result)} | {
            "candidate", "severity", "attack_length", "unfinished", "finish_command"}
        for example in server.EXAMPLES:
            with self.subTest(example["label"]):
                self.assertEqual(set(example["result"]), current)

    def test_cached_severity_is_what_the_result_derives(self):
        for example in server.EXAMPLES:
            cached = example["result"]
            result = worker._result_from(cached)
            with self.subTest(example["label"]):
                self.assertEqual(cached["severity"], result.severity)
                self.assertEqual(cached["attack_length"], result.attack_length)
                self.assertFalse(cached["unfinished"])

    def test_no_cached_verified_fix_still_hangs(self):
        # What makes a rewrite a partial rather than a fix: the prover finds it hanging.
        for example in server.EXAMPLES:
            result, fix = example["result"], example["result"]["fix"]
            verified = (fix is not None and fix["disagreed"] == 0 and fix["agreed"] > 0
                        and not fix.get("shortfall"))
            if not verified:
                continue
            with self.subTest(example["label"]):
                rewrite = check(fix["pattern"], result["flags"], result["mode"], fix=False)
                self.assertIsNot(rewrite.verdict, Verdict.HANGS_PROVEN,
                                 "examples.json shows a verified fix that the current engine "
                                 "proves hanging: run python3 -m web.make_examples")


if __name__ == "__main__":
    unittest.main()
