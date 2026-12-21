# Python versions hangproof has been tested on

hangproof reads CPython's private regex parser (`re._parser`), so every Python
version it claims has to be one the tests have passed on. `hangproof/sre_shape.py`
checks the parser's shape at import and refuses to run, naming the Python
version, if it differs.

Written by `bench/python_versions.sh b8744c1 HOST` on 2026-12-21 01:40 UTC, from a `git archive` of
commit b8744c1 (exactly that commit, not a working tree). Machine: Darwin 21.6.0 x86_64,
shared with other jobs (load average when each run started in the last column).
The interpreters are python-build-standalone builds.

Per interpreter:

    python3 -c "import hangproof"     # the import check
    python3 -m unittest tests.quick   # the quick tier

| Python | import check | quick tier | failing tests | load average |
|---|---|---|---|---|
| 3.11.18 | ok | Ran 754 tests in 37.786s OK (skipped=1) | none | 7.81 6.77 7.05 |
| 3.12.8 | ok | Ran 754 tests in 39.990s OK (skipped=3) | none | 7.77 6.88 7.07 |
| 3.13.18 | ok | Ran 754 tests in 38.864s OK (skipped=3) | none | 7.93 7.03 7.12 |
| 3.14.11 | ok | Ran 754 tests in 40.420s OK (skipped=3) | none | 8.04 7.18 7.17 |
| 3.15.3 | ok | Ran 754 tests in 39.948s OK (skipped=3) | none | 7.75 7.23 7.19 |

The quick tier is the full suite without the tests listed in `tests/quick.py`
(those that prove real hangs by timing CPython's `re`, wait out deadlines, or
load the machine on purpose). The full suite has been run on CPython 3.12
on Linux; on the other versions, and on macOS, only the quick tier has.
