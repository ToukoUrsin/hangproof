# hangproof

**Can this regular expression hang your Python service? hangproof answers with a measurement, not a warning, and then proves its fix.**

Live demo: **https://hk-codeolympics-com-winte.fly.dev** · Discipline: **Precision** · Python 3.11+, standard library only, zero dependencies

At 13:42 UTC on 2 July 2019 an engineer on Cloudflare's firewall team deployed a minor change to the rules for XSS detection. One regular expression in it exhausted every CPU core that handles HTTP traffic on Cloudflare's network, worldwide, and the service went down for 27 minutes ([post-mortem](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)). Three years earlier a post with roughly 20,000 consecutive whitespace characters on one comment line took Stack Overflow down for 34 minutes the same way ([post-mortem](https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016)).

```
git clone https://github.com/ToukoUrsin/hangproof && cd hangproof
python3 -m hangproof demo cloudflare
```

<!-- DEMO_OUTPUT -->

## What it does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs the prefix, pump and suffix that force the engine to try every path.
2. **Proves it.** It runs the attack in a child process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a one-line reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
3. **Proves the fix.** It rewrites the pattern with meaning-preserving rules (possessive quantifiers and atomic groups from Python 3.11, collapsed nested repeats, a search-start guard) and accepts a rewrite only when the attack now runs in under 10 ms **and** the old and new patterns agree (match, span and group spans) on thousands of generated strings. It then re-analyses the rewrite and tells you what worst case is left.

`python3 -m hangproof scan PATH` finds every regex in a Python codebase (via `ast`, never by importing it), works out how each one is called, and checks it.

## Run the tests (Precision)

```
python3 -m unittest discover -s tests
```

<!-- TEST_SUMMARY -->

## Edge cases, named and tested

<!-- EDGE_CASES -->

## What it does not handle

<!-- LIMITS -->

## Measured against other tools

<!-- BENCH -->

## How it works, and why

<!-- DESIGN -->

## How AI tools were used

<!-- AI -->
