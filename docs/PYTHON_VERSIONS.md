# Python versions hangproof has been tested on

hangproof reads CPython's private regex parser (`re._parser`), so every Python
version it claims has to be one the tests have passed on. `hangproof/sre_shape.py`
checks the parser's shape at import and refuses to run, naming the Python
version, if it differs.

Written by `bench/python_versions.sh 58eb4c6 HOST` on 2026-12-21 07:46 UTC, from a `git archive` of
commit 58eb4c6 (exactly that commit, not a working tree). Machine: Darwin 21.6.0 x86_64,
shared with other jobs (load average when each run started in the last column).
The interpreters are python-build-standalone builds.

Per interpreter:

    python3 -c "import hangproof"     # the import check
    python3 -m unittest tests.quick   # the quick tier

| Python | import check | quick tier | failing tests | load average |
|---|---|---|---|---|
| 3.11.18 | ok | Ran 774 tests in 44.843s OK (skipped=1) | none | 8.03 7.58 7.43 |
| 3.12.8 | ok | Ran 774 tests in 47.324s OK (skipped=3) | none | 8.20 7.68 7.47 |
| 3.13.18 | ok | Ran 774 tests in 45.719s OK (skipped=3) | none | 8.32 7.80 7.53 |
| 3.14.11 | ok | Ran 774 tests in 48.482s OK (skipped=3) | none | 8.06 7.83 7.55 |
| 3.15.3 | ok | Ran 774 tests in 47.588s OK (skipped=3) | none | 7.91 7.83 7.57 |

The quick tier is the full suite without the tests listed in `tests/quick.py`
(those that prove real hangs by timing CPython's `re`, wait out deadlines, or
load the machine on purpose). The full suite has been run on CPython 3.12
on Linux; on the other versions, and on macOS, only the quick tier has.
