# hangproof: design contract (internal working notes for builders; becomes docs/DESIGN.md later)

Goal: `hangproof` tells whether a Python regular expression can hang (catastrophic backtracking, ReDoS), proves it with a measured
hang in CPython's real `re` engine, and proposes a rewrite whose safety and equivalence it also checks. Lane: Precision
(correctness under hostile input; every claim has a test). Python >= 3.11, standard library only, zero dependencies.

## Package layout (one owner per module; do not edit modules you do not own without telling the lead)
- hangproof/syntax.py   parse(pattern: str, flags: int) -> Node tree, from CPython's own parser (re._parser), so we analyse
                        exactly what the matcher runs. Raises InvalidPattern (not a regex) or reports Unsupported constructs.
- hangproof/nfa.py      build(tree, flags) -> NFA (Glushkov-style positions with char predicates; epsilon-free edges carry
                        the count of distinct parse paths so ambiguity of empty alternatives is not lost).
- hangproof/ambiguity.py analyse(nfa, mode) -> list[Pump]: EDA (exponential) and IDA degree k (polynomial) with
                        prefix / pump / suffix strings; mode in {"search","match","fullmatch"} changes what counts as a dead end.
- hangproof/prove.py    prove(pattern, flags, mode, pump, budget_s=1.0, cap_chars=100_000) -> Proof: grows the pump count,
                        times the real re call in a child process with a hard kill, fits the growth (exp base / poly degree),
                        verdict PROVEN only when a measured run passes budget_s.
- hangproof/fix.py      suggest(pattern, flags, analysis) -> Fix | None: rewrites with possessive quantifiers / atomic groups
                        (3.11+), then verifies: (a) the attack string now runs fast, (b) old and new agree (match/no-match and
                        span) on N generated strings (from the NFA plus mutations).
- hangproof/scan.py     scan(path) -> list[Site]: walks .py files with ast, finds re.compile/search/match/fullmatch/sub/subn/
                        split/findall/finditer calls with literal patterns, records flags and the call mode (compile sites are
                        traced to their method calls where possible; unknown -> "search", the worst case).
- hangproof/api.py      check(pattern, flags=0, mode="search", prove=True, fix=True, budget_s=1.0) -> Result
- hangproof/report.py   text and JSON rendering (no colour when not a TTY; NO_COLOR respected).
- hangproof/__main__.py CLI: `python3 -m hangproof check PATTERN [--mode] [--flags] [--json] [--no-prove]`,
                        `python3 -m hangproof scan PATH`, `python3 -m hangproof demo cloudflare`.
                        Exit codes: 0 safe, 1 can hang (or proven), 2 usage/invalid input, 3 unsupported/unknown.

## Result model (hangproof/model.py, dataclasses, frozen)
Verdict: SAFE | HANGS_PROVEN | CAN_HANG (static only, proof not run or under budget) | UNSUPPORTED | INVALID
Pump: kind ("exponential"|"polynomial"), degree (int|None), prefix, pump, suffix (str), path (human-readable location in the
pattern, e.g. "group 1 '(a+)+' at 1..6")
Proof: curve [(chars, seconds)], verdict_s (float), growth ("x2.0 per +2 chars" or "n^3.8"), call ("re.search")
Fix: pattern, kind, attack_seconds_after, agreed (int), disagreed (int), verified (bool)
Result: pattern, flags, mode, verdict, pumps, proof, fix, notes (list[str]), unsupported (list[str])

## Truth rules
- Never print "hangs" unless a measured run passed the budget; static findings say "can hang (not yet proven)".
- Never call a regex "safe" when a construct was not analysed (backreferences, conditionals): say UNSUPPORTED and name it.
- Every number in README comes from bench/numbers.json generated on the final commit.
