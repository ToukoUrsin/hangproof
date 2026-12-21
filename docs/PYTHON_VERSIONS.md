# Python versions hangproof has been tested on

hangproof reads CPython's private regex parser (`re._parser`), so every Python
version it claims has to be one the tests have passed on. `hangproof/sre_shape.py`
checks the parser's shape at import and refuses to run, naming the Python
version, if it differs.

Written by `bench/python_versions.sh 0d307f7 HOST` on 2026-12-21 06:19 UTC, from a `git archive` of
commit 0d307f7 (exactly that commit, not a working tree). Machine: Darwin 21.6.0 x86_64,
shared with other jobs (load average when each run started in the last column).
The interpreters are python-build-standalone builds.

Per interpreter:

    python3 -c "import hangproof"     # the import check
    python3 -m unittest tests.quick   # the quick tier

| Python | import check | quick tier | failing tests | load average |
|---|---|---|---|---|
| 3.11.18 | ok | Ran 778 tests in 92.090s OK (skipped=1) | none | 6.36 6.98 6.97 |
| 3.12.8 | ok | Ran 778 tests in 100.915s OK (skipped=3) | none | 7.66 7.27 7.08 |
| 3.13.18 | ok | Ran 778 tests in 91.840s OK (skipped=3) | none | 8.32 7.61 7.23 |
| 3.14.11 | ok | Ran 778 tests in 96.461s OK (skipped=3) | none | 8.16 7.77 7.33 |
| 3.15.3 | ok | Ran 778 tests in 96.080s OK (skipped=3) | none | 8.24 7.89 7.42 |

The quick tier is the full suite without the tests listed in `tests/quick.py`
(those that prove real hangs by timing CPython's `re`, wait out deadlines, or
load the machine on purpose). The full suite has been run on CPython 3.12
on Linux; on the other versions, and on macOS, only the quick tier has.
