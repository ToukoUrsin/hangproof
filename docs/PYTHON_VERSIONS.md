# Python versions hangproof has been tested on

hangproof reads CPython's private regex parser (`re._parser`), so every Python
version it claims has to be one the tests have passed on. `hangproof/sre_shape.py`
checks the parser's shape at import and refuses to run, naming the Python
version, if it differs.

Run on 2026-12-20, 08:14-08:16 UTC, at commit a7e9e58, from a clean `git archive`
of that commit. Machine: macOS 12, x86_64, 4 shared cores, at a load average of 7 to 22 from
other jobs. Each interpreter is a python-build-standalone 20261215 build
(`cpython-<version>+20261215-x86_64-apple-darwin-install_only`).

Commands, per interpreter:

    python3 -c "import hangproof; print('import check ok')"
    python3 -m unittest tests.quick

| Python | import check | quick tier |
|---|---|---|
| 3.11.18 | ok | Ran 595 tests in 27.766s, OK (skipped=1) |
| 3.12.8 | ok | Ran 595 tests in 29.801s, OK (skipped=3) |
| 3.13.18 | ok | Ran 595 tests in 26.156s, OK (skipped=3) |
| 3.14.11 | ok | Ran 595 tests in 27.793s, OK (skipped=3) |
| 3.15.3 | ok | Ran 595 tests in 26.957s, OK (skipped=3) |

The quick tier is the full suite without the tests listed in `tests/quick.py`
(those that prove real hangs by timing CPython's `re`, wait out deadlines, or
load the machine on purpose). The full suite has been run on CPython 3.12
on Linux; on 3.11, 3.13, 3.14 and 3.15, and on macOS, only the quick tier has.
