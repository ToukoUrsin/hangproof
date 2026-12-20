# Design notes

hangproof answers one question about a Python regular expression: can `re` take
super-linear time on it, and if so, on which input? Every answer is backed by evidence
the user can rerun. [WALKTHROUGH.md](WALKTHROUGH.md) follows one pattern through every
stage. This page covers what holds across all of them.

## Rules every output follows

Each rule has tests that fail if it is broken (named here by file).

- **HANGS only when measured.** A hang is claimed only when CPython's own `re` ran
  for longer than the time budget on the printed attack string, in a child process that
  can be killed. A finding from the analysis alone says "can hang", never "hangs".
  A run stopped at the time limit is reported as "over N s", never as its exact time.
  (`tests/test_cli.py`, `tests/test_prove.py`)
- **Never SAFE about a part that was not analysed.** Backreferences, conditionals, and
  patterns past the analysis budget make the verdict UNSUPPORTED and are named. If a
  hang is found elsewhere in the same pattern, they are still listed.
  (`tests/test_cli.py`, `tests/test_engine.py`)
- **A fix is only offered when it is verified.** A rewrite counts as a fix only if three
  things hold. The attack string no longer hangs it. It agrees with the original on
  thousands of generated strings, in every call shape it is offered for. A fresh analysis
  states its remaining worst case. A rewrite that fails is shown as a rejected candidate,
  never in the fix slot; JSON gives it a separate `candidate` key. A rewrite that means the
  same and defuses the attack found, but that the prover still finds hanging on a longer
  input, is labelled a partial with that length (the Cloudflare regex's best rewrite is one).
  (`tests/test_fix.py`, `tests/test_cli.py`)
- **A scan never hides what it did not look at.** Patterns built at run time, flags it
  cannot resolve, and files it cannot read or parse are listed as skipped, with the
  reason. They push the exit code to 3 ("not fully analysed").
  (`tests/test_scan.py`)
- **`scan --diff` never edits a file.** It prints a diff that rewrites a literal only
  when all of these hold: the hang was measured, the fix was verified for every way that
  pattern is used, and Python reads the new literal back as exactly the verified pattern.
  (`tests/test_diff.py`)
- **Hostile input gets one plain line, never a traceback.** Exit codes: 0 safe,
  1 a hang proven by a measured run, 2 usage error or invalid pattern, 3 unsupported or
  not fully analysed, 4 can hang (a static finding no measured run has proven).
  (`tests/test_cli.py`)

## Why the analysis reads CPython's own parse tree

`syntax.py` parses with `re._parser`, the parser `re.compile` uses, so the analysis
sees the pattern after CPython has rewritten it. For example, `(a|a)*` and `(\d|\w)+`
behave differently in Python than they read on the page. The README section "How it
works, and why" gives the examples.

## The contracts between stages

- `hangproof/model.py`: the frozen result types (`Pump`, `Proof`, `Fix`,
  `FixStep`, `Result`) and the shared vocabularies (`MODES`, pump kinds).
- `hangproof/report.py`, `result_to_json` and `scan_to_json`: the JSON schema,
  documented key by key and versioned by `JSON_SCHEMA_VERSION`.
- `hangproof/api.py`, `check` and `check_worst`: the one entry point for programs.
