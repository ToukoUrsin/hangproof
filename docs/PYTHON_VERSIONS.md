# Python versions hangproof has been tested on

hangproof reads CPython's private regex parser (`re._parser`), so every Python
version it claims has to be one the tests have passed on. `hangproof/sre_shape.py`
checks the parser's shape at import and refuses to run, naming the Python
version, if it differs.

Written by `bench/python_versions.sh 02f199e HOST` on 2026-12-21 09:45 UTC, from a `git archive` of
commit 02f199e (exactly that commit, not a working tree). Machine: Darwin 21.6.0 x86_64,
shared with other jobs (load average when each run started in the last column).
The interpreters are python-build-standalone builds.

Per interpreter:

    python3 -c "import hangproof"     # the import check
    python3 -m unittest tests.quick   # the quick tier

| Python | import check | quick tier | failing tests | load average |
|---|---|---|---|---|
| 3.11.18 | ok | Ran 786 tests in 60.934s OK (skipped=1) | none | 8.81 7.00 7.04 |
| 3.12.8 | ok | Ran 786 tests in 64.776s OK (skipped=3) | none | 8.80 7.33 7.16 |
| 3.13.18 | ok | Ran 786 tests in 63.018s OK (skipped=3) | none | 8.47 7.53 7.25 |
| 3.14.11 | ok | Ran 786 tests in 65.407s OK (skipped=3) | none | 8.12 7.61 7.30 |
| 3.15.3 | ok | Ran 786 tests in 64.520s OK (skipped=3) | none | 8.09 7.70 7.36 |

The quick tier is the full suite without the tests listed in `tests/quick.py`
(those that prove real hangs by timing CPython's `re`, wait out deadlines, or
load the machine on purpose). The full suite has been run on CPython 3.12
on Linux; on the other versions, and on macOS, only the quick tier has.
