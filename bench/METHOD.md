# How the benchmark numbers are made

Every number about hangproof's accuracy in the README comes from bench/numbers.json, and that file
comes from one command. This page says what that command does, what each number means, which
parts are noise, and where hangproof (and the baselines) fail.

## Reproduce

From a clean checkout, with Python 3.11 or newer, pip, Node.js 22 or newer, npm and network
access (for the two baseline installs):

    bash bench/run.sh

run.sh installs regexploit 1.0.0 (pip, into bench/_work/python) and recheck 4.6.2 (npm, into
bench/_work), then runs python3 -m bench.bench over both datasets and writes bench/numbers.json.
hangproof itself is imported from the checkout and needs nothing installed. The development set
alone takes about 19 minutes on 4 vCPU (most of it timing attacks in child processes). Useful options:
--datasets dev (leave the held-out set alone while developing), --only ID ..., --workers N.

Without pip or npm, a smaller check reproduces hangproof's own per-row results:

    python3 -m bench.spot_check              # 20 random development advisory rows, seeded
    python3 -m bench.spot_check --heldout    # plus all 40 held-out advisory rows

It re-runs hangproof (static verdict and verdict with proof) on the sampled published-vulnerable
rows and compares both with the rows in bench/numbers.json. A proof that flips on a row whose
attack was timed near the 1 s line at the cap is reported as run-to-run noise; any other
difference is reported as real. On the 2026-12-20 numbers, the default sample took 35 s on a
4-core Intel Mac (CPython 3.12.8) and matched on 20 of 20 rows.

The citations are checked by a second command, which fetches every source page and needs network:

    python3 -m bench.verify_sources     # writes bench/sources_check.json

The unit tests for the datasets and the harness run offline with the rest of the suite
(python3 -m unittest discover -s tests): tests/test_data.py checks the schema of both datasets,
that they share no regex, id or advisory, and that each row's "compiles" field matches the running
Python; tests/test_bench.py checks the harness, the metrics, the bootstrap and the baselines'
adapters on hand-made inputs.

## The datasets

**data/regexes.json, the development set.** Each row is one regex with its provenance:

| field | meaning |
|---|---|
| label | "vulnerable" or "safe", as published (see label_source) |
| label_source | "advisory" (the regex a ReDoS advisory or its fix names as vulnerable), "advisory-fix" (the regex that fix put in its place), "project-source" (a regex from a widely used project with no ReDoS advisory) |
| pattern | the string the program hands to the regex engine (source-language escapes resolved) |
| pattern_original, translation | only where the pattern had to be rewritten for Python (JavaScript (?<name> to (?P<name>) |
| flags | Python flag letters i, m, s, x, a |
| mode | search, match or fullmatch: the Python call with the semantics of the real call site; mode_evidence names that call site |
| lang, package | the language and package the regex came from |
| advisory_url, ref, source_url | the advisory, its CVE/GHSA ids, and the commit or tag-pinned file the regex was copied from |
| literal | the regex text exactly as it appears at source_url (several pieces when the code builds it from several literals) |
| compiles | whether CPython's re accepts the pattern with those flags |

How it was collected: the vulnerable rows come from reviewed GitHub advisories with CWE-1333
(ReDoS) in the pip and npm ecosystems, plus CVE fixes in CPython and the 2019 Cloudflare outage
post; for each advisory the regex was taken from the fix commit's diff, and, where the fix
replaced it, the replacement was added as an "advisory-fix" row. The project-source rows come from
CPython 3.12.8, Django 5.1.4, requests, urllib3, werkzeug, jinja2, packaging, pip, setuptools,
black, markdown and babel at pinned release tags. They were not filtered by how risky they look:
dropping the ones that look super-linear would make every tool's precision look better than it is.

Nothing is typed in by hand. bench/verify_sources.py fetched every source_url and found every
"literal" verbatim in it (bench/sources_check.json). Where the pattern differs from the literal
(escapes resolved, pieces joined, JS named groups translated) the row's note says how.

**Size.** 423 development regexes: 197 vulnerable as published (177 advisories; 67 from Python
projects, 127 from JavaScript, 3 other), 92 published fixes, and 134 regexes from 14 Python
projects. 413 compile in CPython's re; the 10 that do not use JavaScript-only syntax (\p{...},
\u{...}, [^], variable-width lookbehind) and are listed in numbers.json. The compile results are
the same on CPython 3.11, 3.12 and 3.13. Call modes: 314 search, 104 match, 5 fullmatch.

**data/heldout.json, the held-out set.** Written by a different builder from 2024-2026 advisories
and other projects, labelled from the sources before any tool ran on it. It was committed at
05:46 UTC on 19 December 2026 (commit e3905fd), before hangproof's engine was first committed at
06:52 UTC (e1baeb0). Its schema is lighter (no call mode; flags only in prose in each note), so
bench/datasets.py maps it explicitly: flags from a table of the spellings the notes use, call mode
"search" for every row (the worst case of the three calls), and rows whose note describes a bytes
pattern are run as str patterns and listed under flags_not_expressed in numbers.json.

The held-out rows record only the regex the engine sees, not the text as written, so
bench/verify_sources.py checks them in steps and counts each step on its own: verbatim, then
unescaped (HTML entities and syntax-highlighting tags removed from advisory pages, or the regex
written as a non-raw string literal with doubled backslashes), then joined (both sides reduced
to a skeleton without the seams of adjacent string pieces: quotes, +, whitespace, r/b prefixes,
\t \n \r escapes, trailing comments, diff markers).

<!-- generated: sources (python3 -m bench.readme_numbers --write) -->
Committed check (2026-12-19T09:06:05Z): of 80 held-out rows, 71 verbatim, 5 after unescaping, 4 only after joining (listed in bench/sources_check.json), 0 not found; and 423 of 423 development rows with every literal verbatim.
<!-- end generated: sources -->

The held-out set has been scored again each time the bench was re-run on a newer hangproof:
static recall 0.850 in the first run, then 0.925, 0.900, 0.925 and, in the latest run, 0.950,
against recheck's 0.825 every time. Only the first, 0.850 (run finished 08:37 UTC on 19
December), is a clean held-out score. Each later version was built by a team that had
seen the earlier aggregate held-out results, so those scores are not independent of the set; read
them as development numbers. What the repository can prove is narrower: no held-out regex (of
12 characters or more) and no held-out id appears anywhere in hangproof's source or its tests
(tests/test_data.py, HeldOutNotInCodeTest). bench/numbers.json holds the latest run.

## Two kinds of truth

1. **Advisory label**: vulnerable or safe as published. This is what an advisory database says,
   not what happens in Python: a JavaScript advisory's regex may be harmless in CPython's engine
   (different semantics, e.g. \d, $, or sre's own rewrites), and a published fix, or a regex with
   no advisory, may still hang.
2. **Measured label**: the regex hangs if some attack string of at most 100,000 characters makes
   CPython's re take at least 1 second, under the row's call mode, measured by the bench. The
   attack can come from any tool (hangproof or a baseline). This label is a lower bound: "no
   measured hang" means no tool's attack hung, not that the regex is safe.

## What the bench does with each regex

1. Rows whose pattern does not compile in Python are counted and listed, then left out of every
   rate (they cannot hang in Python).
2. Each tool gives a verdict, reduced to flagged / clear / abstain. Abstain means the tool gave no
   answer: an unsupported construct, a parse error, or its own time limit (60 s for a static
   analysis). hangproof's SAFE is clear, CAN_HANG and HANGS_PROVEN are flagged, UNSUPPORTED and
   INVALID abstain.
3. Every attack a tool offers (up to 3 per tool) is grown and timed by bench/measure.py, the same
   way for every tool: the pump count doubles (1, 2, 4, ...) and the last try is the longest attack
   that fits in 100,000 characters; each try runs re.compile(pattern, flags).<mode>(text) in a
   fresh interpreter (python3 -I) with only the call timed; a try that reaches 1 s is repeated and
   the faster of the two kept; a try still running after 5 s is killed and counted as a hang (5 s of
   wall time is five times the budget). A tool's own claims are never counted, only these runs.
4. hangproof also runs once more with its own proof (check(prove=True)), and every HANGS_PROVEN
   it claims is compared with the bench's measurement of its pumps.

## The numbers in bench/numbers.json

Per dataset and per tool:

- static_vs_advisory: true/false positives and negatives of the static verdict against the
  advisory label. recall = TP / all advisory-vulnerable rows (an abstention on a vulnerable row
  counts as a miss); precision = TP / flagged rows. Also split by source language.
- static_vs_measured: the same counts against the measured label.
- proven: rows where the tool's own attack, measured by the bench, hung; on_advisory_vulnerable
  divided by the vulnerable rows is the proven recall.
- witness_validity: of the rows where the tool offered an attack, the share whose attack hung.
- median_attack_chars: median length of the hanging attacks (shorter is a stronger witness).
- seconds_per_regex: time of the tool's static analysis (median, 95th percentile, total). For
  recheck this is wall time inside one node process running checks in parallel on all cores.
- hangproof_claims: hangproof's own verdicts with its proof run, and how many HANGS_PROVEN claims
  the bench confirmed (unconfirmed_ids lists the rest).
- recall_difference_static / recall_difference_proven: hangproof's recall minus the best
  baseline's (best chosen on the whole set), over the advisory-vulnerable rows, with a 95%
  interval from a paired bootstrap: 10,000 resamples of the rows with replacement (seed 20261219),
  percentile method. Pairing keeps both tools on the same resampled rows.

## How to read the numbers

python3 -m bench.readme_numbers prints every number the README quotes, read from the committed
bench/numbers.json; nothing in it re-measures.

- **recall**: of the regexes published as vulnerable, the share the tool flags. An abstention
  counts as a miss.
- **precision**: of the regexes the tool flags, the share published as vulnerable. Against the
  development set this is a pessimistic number. "Safe as published" covers two kinds of row,
  published fixes and project regexes with no advisory, and neither kind is proved safe. In the
  committed run, 23 of the 88 published fixes and 26 of the 134 project regexes that compile
  still made CPython's re run for at least 1 s on some tool's attack. A tool that flags those is
  right about Python, yet each one counts as a false positive here.
- **proven**: published-vulnerable regexes on which the tool's own attack, grown and timed by the
  bench, made re run for at least 1 s. **proven recall** is that count divided by all
  published-vulnerable regexes. It is the strictest number: a static flag earns nothing here
  without a measured hang.
- **valid**: of the regexes where the tool offered an attack, the share whose attack hung. This
  is witness validity: how often the tool's evidence holds up.
- **measured hang**: the second ground truth. A regex counts as hanging when any tool's attack
  of at most 100,000 characters made CPython's re run for at least 1 s under the row's call mode.
  This is a lower bound, because "no measured hang" only means no tool found one.
  static_vs_measured scores each tool against this truth; clear_but_measured_hang lists the
  regexes a tool called clear that some attack did hang.
- **recall difference**: hangproof minus the best baseline, with a 95% paired-bootstrap interval.
  An interval that contains 0 is not evidence of a difference.
- **median chars / median s**: the median length of the hanging attacks (shorter is a stronger
  witness), and the median time of the static analysis.

## The baselines

- **regexploit** 1.0.0 (Doyensec, pip). Parses with CPython's sre_parse, so it reads Python
  semantics. A ReDoS is reported when "starriness" exceeds 2, the threshold its own command line
  uses. Its witness is the one its Redos.example() prints: prefix + repeated character * n + killer.
- **recheck** 4.6.2 (npm). Checks JavaScript semantics, with its own timeout (10 s) and a fixed
  fuzzing seed (0). It gets the regex as JavaScript would see it: the original source for rows that
  came from JavaScript, otherwise the Python pattern with (?P<name>, (?P=name), \A and \Z rewritten
  to their exact JavaScript spellings; re.match becomes the sticky flag y and re.fullmatch a sticky
  ^(?:...)$; VERBOSE whitespace and comments are stripped the way sre_parse skips them. Its attack
  (pumps with prefix, pump and bias, then a suffix) is regrown in Python like every other attack;
  numbers.json lists any attack whose rebuild at recheck's own size differs from recheck's string.
- **safe-regex** 2.1.1's rule, reimplemented in bench/baselines/safe_regex.py on CPython's parse
  tree: vulnerable when the star height (nesting of quantifiers, every ?, *, + and {m,n} counting)
  exceeds 1 or when there are more than 25 quantifiers
  (https://unpkg.com/safe-regex@2.1.1/lib/heuristic-analyzer.js). It gives no attack, so it has no
  proven count.

## What is noise

- **Timing near the 1 s line.** Every hang is a wall-clock measurement on a shared machine (the
  E2B sandbox, 4 vCPU, with 3 workers timing in parallel). A run that reaches 1 s is repeated and
  the faster run kept, and a run killed at 5 s is five times over the line. To see how much this
  moves, we compared the two development runs of 2026-12-19 on the attacks that were identical in
  both (the baselines' attacks): 259 of 259 (44 regexploit, 215 recheck) gave the same hang /
  no-hang outcome. Of the 258 baseline attacks that hung, 83 were killed at 5 s and 97 confirmed
  between 1 and 2 s; none of the 17 that did not hang got above 0.5 s on any try. So outcomes sit
  well clear of the line except for the 1-2 s group, where a slower or faster machine could flip
  a few.
- **The exact times and attack lengths** depend on the machine. The pump count doubles, so an
  attack length can be up to twice the shortest one that would reach 1 s; medians compare tools
  measured the same way, not absolute minimums.
- **recheck's verdicts** can depend on its 10 s wall-clock timeout when its checker falls back to
  fuzzing on a loaded machine; its seed is fixed, so on the same machine the run repeats.
- **The bootstrap intervals** describe which regexes happened to be in the set, not timing
  noise; a difference whose interval contains 0 is not shown.
- **Labels are noisy too.** Advisory labels come from JavaScript and Python advisories alike, and
  this bench times everything in CPython: a JavaScript ReDoS can be harmless in sre (and the other
  way round), and many published fixes and many unflagged project regexes still hang in Python
  (numbers.json counts them under measured_hang and redacted, and names none of them). That is
  why both truths are reported.

<!-- generated: noise (python3 -m bench.readme_numbers --write) -->
- **Run-to-run noise in the headline counts.** An independent rerun of an earlier version differed
  from our run by one row in each of four counts: hangproof's and recheck's proven hangs on
  the development set, one recheck static verdict, and one confirmed HANGS claim. That is the
  size the timing noise predicts. An outcome can only flip when an attack was timed at the
  last size the 100,000-character cap allows and landed within a factor of two of the 1 s
  line: 1-2 s if it hung, 0.5-1 s if it did not (an earlier size that falls short is simply
  grown again). In the committed run, 5 of hangproof's and 5 of recheck's attacks on the
  191 published-vulnerable development rows are in that band, and 5 and 2 on the 40
  held-out ones (python3 -m bench.readme_numbers prints these counts). recheck's static
  verdict can also change when its 10 s timeout fires under load. Differences of a row or
  two between runs are noise, not a change in the tool.
<!-- end generated: noise -->

## Where Python and JavaScript disagree (bench/python_only.py)

recheck is the strongest baseline, but it analyses JavaScript's regex semantics by design.
bench/python_only.py collects constructs where CPython's re and JavaScript differ in a way that
decides whether a regex can backtrack catastrophically. Each one cites the CPython source or
documentation for the behaviour (and the ECMAScript specification for the JavaScript side).
Each runs through the bench's own per-regex pipeline: every tool's verdict, every tool's attack
grown and timed in CPython under the case's call mode, and the measured label.

    BENCH_MODULE=bench.python_only bash bench/run.sh    # writes bench/python_only.json
    python3 -m bench.python_only --table                # the table below, from that file

The constructs:
- **Single-character alternatives** are merged into one class by sre_parse, so (\d|\w)+ runs
  as [\d\w]+. Cases: (\d|\w)+, (?:a|[a-c])+, and (a|A)+ under IGNORECASE.
- **The scoped flag (?i:...)**, Python syntax that recheck's JavaScript parser predates, around
  the same merge.
- **Case folding under IGNORECASE**: the Kelvin sign, the long s and the dotted capital I. CPython
  folds them to k, s and i, so two arms that JavaScript's /i (without u) keeps apart overlap.
- **Possessive quantifiers and atomic groups** (Python 3.11+), which JavaScript lacks. One case
  shows they remove nested backtracking; another shows they do not remove re.search's restarts.
- **A common prefix factored out of a branch**: (a|a)* runs as (a(?:|))*, and stays exponential.
  This is the case a tool must handle to read sre's tree correctly.
- **The call**: the same \s+$ under re.search (quadratic) and re.match (linear).

Branch order is not a case: both engines are leftmost-first backtrackers and try arms in the
same order.

The second part of the file lists the published-vulnerable rows of both datasets on which
recheck's answer, or hangproof's, is wrong for CPython. Wrong means one of:
- flagged, but no tool's attack hangs the regex;
- called clear, though another tool's attack hangs it;
- no verdict on a regex that hangs;
- its own attack does not hang a regex that another tool's attack hangs.

The file counts both directions: rows where hangproof is right and recheck wrong, and rows where
recheck is right and hangproof wrong. Safe-labelled rows never appear (see "Responsible
disclosure").

<!-- generated: python-only (python3 -m bench.readme_numbers --write) -->
| construct | pattern | flags | call | hangs CPython | hangproof | recheck | regexploit |
|---|---|---|---|---|---|---|---|
| single-character alternatives | `^(\d\|\w)+$` | - | re.match | no | clear | flagged; attack no hang (0.0065 s at 100000 chars) | clear |
| single-character alternatives | `^(?:a\|[a-c])+$` | - | re.match | no | clear | flagged; attack no hang (0.0007 s at 100000 chars) | clear |
| single-character alternatives under IGNORECASE | `^(a\|A)+$` | i | re.match | no | clear | flagged; attack no hang (0.0071 s at 100000 chars) | clear |
| scoped inline flag | `^(?i:a\|A)+$` | - | re.match | no | clear | abstain | clear |
| case folding of the Kelvin sign | `^(?:\u212ab\|kb)+$` | i | re.match | yes | flagged; attack hangs (5.0 s at 67 chars) | clear | clear |
| case folding of the long s | `^(?:\u017ft\|st)+$` | i | re.match | yes | flagged; attack hangs (5.0 s at 67 chars) | clear | clear |
| case folding of the dotted capital I | `^(?:\u0130x\|ix)+$` | i | re.match | yes | flagged; attack hangs (5.0 s at 67 chars) | clear | clear |
| possessive quantifier (Python 3.11+) | `^(a++)+$` | - | re.match | no | clear | abstain | abstain |
| atomic group (Python 3.11+) | `^(?>a+)+$` | - | re.match | no | clear | abstain | abstain |
| possessive quantifier under re.search | `\s++$` | - | re.search | yes | flagged; attack hangs (1.3127 s at 32769 chars) | abstain | abstain |
| common prefix factored out of a branch | `^(a\|a)*$` | - | re.match | yes | flagged; attack hangs (5.0 s at 34 chars) | flagged; attack hangs (5.0 s at 33 chars) | clear |
| the call: re.search | `\s+$` | - | re.search | yes | flagged; attack hangs (1.0564 s at 16385 chars) | flagged; attack hangs (1.0434 s at 16386 chars) | clear |
| the call: re.match | `\s+$` | - | re.match | no | clear | clear | clear |
<!-- end generated: python-only -->

## Responsible disclosure

Some regexes that are not published vulnerabilities still make CPython's re run for 1 s or more
on a bench attack: published fixes that did not remove the problem in Python, and regexes in
current releases of popular projects. They may be unreported problems, so the public files must
not let a reader tell which ones they are, by name or by elimination. The datasets themselves
are public and list every row, so leaving out only the hanging rows would name them by their
absence. The rule is therefore stricter. No row labelled safe as published, hanging or not,
appears in the per-regex records of bench/numbers.json, and none of their ids appears in its
summaries or on this page. They count only in aggregates: recall, precision, measured hangs,
and how many hang per label source.

bench/bench.py writes the complete results to bench/_work/full.json (gitignored, never
committed) and the public file through bench/redact.py; python3 -m bench.redact regenerates the
public file from the full one. Published-vulnerable rows, whose advisories are public, keep
their ids and attack strings. The patch study below follows the same rule: it lists every case
and says nothing, per case or as a count, about whether a published patch can itself be made to
hang. tests/test_data.py (PublicNumbersTest) fails if a safe-labelled id appears in numbers.json
or on this page, if the patch study omits a case, or if it carries such a verdict or count.

## Published patches against hangproof's fixes (bench/patch_vs_fix.py)

The question no other ReDoS tool asks: when maintainers patched a published ReDoS, did the patch
keep the regex's behaviour? And how does hangproof's own fix of
the same regex compare?

    python3 -m bench.patch_vs_fix        # writes bench/patch_vs_fix.json

The cases are the 31 real-release cases of bench/scan_known.json. 17 of them have a fix commit
that replaced the regex with another one (the "-fixed" row of data/regexes.json). For the
other 14, the dataset records no replacement regex: some fixes swapped the regex for code or
an input check, and for the rest the patched regex was not collected. Each regex runs with its
own flags under the original's call mode.

1. **Same results?** Each pair is compared on the same strings: hangproof.generate's seeded
   samples of the original, the patch and hangproof's fix, plus the original's attack at small
   sizes. The comparison checks match or no match, and the span. The seed differs from the one
   hangproof's fixer uses, so its own fixes are checked on strings its verifier never saw.
2. **Fast on the attack?** The attack that hung the original is replayed against the patch at
   the length that hung it, timed by the bench as everywhere else. This part is kept out of the
   public files, per case and as a count: a published patch that is slow on its own advisory's
   attack would be an unreported problem, and any public trace of it would point at the case.
   It is in the gitignored bench/_work/patch_vs_fix_full.json.
3. **Hangproof's fix:** found or not, verified by hangproof or not, the same comparison as in
   item 1, how fast it runs the original's attack, and what hangproof's re-analysis still finds in
   the rewrite (its residual).

The study measures each patch against the original's published attack only. Whether a patch can
be made to hang by some other input is a different question, and this page does not answer it,
per case or in total (see "Responsible disclosure"). The table lists all 17 cases.

Committed run (bench/patch_vs_fix.json):

<!-- generated: patch-study (python3 -m bench.readme_numbers --write) -->
| | count |
|---|---|
| cases with a published regex patch | 17 |
| published patch changes what is matched (match or span) on some test string | 14 (82%) |
| hangproof fix found / verified by hangproof | 12 / 7 |
| hangproof verified fix that changes results on the bench's own strings | 0 |
| hangproof fix (verified or not) that changes results on the bench's strings | 0 |
| hangproof fix fast on the original's attack | 12 of 12 |

| case | mode | attack chars | patch differs from original (strings), example: original → patch | hangproof's fix |
|---|---|---|---|---|
| configobj-cve-2023-26112 | match | 32770 | 203/2947, e.g. "(()": [0,3] → null | verified; differs 0/2947; 0.33 ms; residual: safe |
| nltk-cardinal-number-cve-2021-3842 | match | 16386 | 842/2418, e.g. "0\t0": [0,3] → null | none found |
| nltk-comparative-keyword-cve-2021-3828 | search | 99999 | 20/2402, e.g. "(\n)": null → [0,3] | none found |
| transformers-nougat-cve-2024-12720 | search | 27 | 1180/2868, e.g. "# .": null → [0,3] | verified; differs 0/2868; <0.01 ms; residual: safe |
| pymdown-fig-num-cve-2025-68142 | match | 73 | 1493/2775, e.g. "1\f2": [0,3] → null | unverified; differs 0/2775; <0.01 ms; residual: polynomial, degree 2 |
| eth-account-type-regex-cve-2022-1930 | match | 91 | 0/2865 | verified; differs 0/2865; 0.01 ms; residual: safe |
| markdown2-emacs-vars-cve-2021-26813 | search | 1541 | 124/2676, e.g. "-*--*--*-": [0,6] → [0,9] | unverified; differs 0/2676; <0.01 ms; residual: polynomial, degree 2 |
| mechanize-basic-auth-realm-cve-2021-32837 | search | 44 | 1711/2987, e.g. "\u000bm \trEALm=": null → [0,10] | unverified; differs 0/2987; 0.18 ms; residual: polynomial, degree 3 |
| cleo-table-cell-tag-cve-2022-42966 | match | 95 | 893/2499, e.g. "<>\u0000</>": [0,6] → null | none found |
| flask-restx-email-regex-cve-2021-32838 | match | 53 | 241/2983, e.g. "!@!.": [0,4] → null | unverified; differs 0/2983; 0.01 ms; residual: polynomial, degree 2 |
| wheel-filename-regex-cve-2022-40898 | match | 194 | 693/2998, e.g. "--_ -K-0g-i.whl": [0,15] → null | unverified; differs 0/2998; 0.10 ms; residual: polynomial, degree 2 |
| mako-lexer-tag-start-cve-2022-40023 | match | 89 | 108/2468, e.g. "<%0_ ,　\n>": null → [0,9] | none found |
| bleach-sanitize-css-gauntlet-cve-2020-6817 | match | 90 | 341/2673, e.g. "\"": [0,1] → null | verified; differs 0/2673; 0.01 ms; residual: exponential |
| pygments-archetype-float-cve-2021-27291 | search | 25 | 0/2743 | verified; differs 0/2743; <0.01 ms; residual: safe |
| wagtail-cve-2024-39317 | search | 16385 | 0/2420 | verified; differs 0/2420; 0.53 ms; residual: safe |
| python-semver-last-number-cve-2026-140095 | search | 16385 | 2702/2890, e.g. "\u00000": [0,2] → [1,2] | verified; differs 0/2890; 0.64 ms; residual: safe |
| embedchain-json-url-cve-2024-23732 | match | 2058 | 1533/2491, e.g. "https://8/.json": null → [0,15] | none found |
<!-- end generated: patch-study -->

How to read it:
- A patch that changes results is not necessarily wrong. Several patches change behaviour on
  purpose: nltk's cardinal-number fix escapes a dot that was meant to be literal, and
  embedchain's URL fix rewrites the host part, so it accepts some URLs the original rejected.
  The table shows what changed so a reviewer can decide. A user who upgrades gets the new
  behaviour along with the speed.
- hangproof calls a rewrite verified only when it means the same on its own samples and no
  longer hangs. The unverified rewrites in the table give the same results as the original on
  the bench's strings but still hang (their residual), so hangproof shows them as partial
  rewrites, never as fixes.
- A residual of "polynomial, degree 2" means the rewrite defuses the measured attack but
  hangproof still finds a slower, quadratic one. That residual is reported, never hidden.
- The study runs the tool as it is at the time of the run, so the committed file is regenerated
  with the final bench.

## Where hangproof fails

<!-- generated: where-fails (python3 -m bench.readme_numbers --write) -->
These come from the committed bench/numbers.json (run finished 2026-12-21T05:43:49Z, both datasets).
Each count can be rebuilt from that file: per tool, clear_but_measured_hang (plus its _withheld
count); static_vs_measured (fp: flagged, but no tool's attack hung it); the abstentions; and
hangproof_claims. Published-vulnerable regexes are named; safe-labelled rows enter only as counts,
and their details are in the gitignored bench/_work/full.json.

**Development set (413 regexes that compile):**

- **Said clear, but another tool's attack hangs CPython: 0.**
- **Flagged, but its own attack is too weak: 0** (some tool's attack hung the regex, hangproof's own
  did not).
- **Flagged, and no tool's attack of at most 100,000 characters reaches 1 s: 14.** Published as
  vulnerable: vue-cli-plugin-pwa-link-icon-cve-2025-5897. The other 13 are labelled safe and not
  named. These stay CAN_HANG and never become HANGS_PROVEN.
- **Published as vulnerable, called clear, and no tool's attack hangs: 6**
  (color-string-hsl-cve-2021-29060, django-emailvalidator-domain-cve-2023-36053,
  django-urlvalidator-many-labels-cve-2023-36053, es5-ext-function-to-string-tokens-cve-2024-27088,
  mcp-sdk-uri-template-cve-2026-0621, terminal-kit-markup-width-cve-2021-4306). For these the
  advisory label (vulnerable) and the measured label (no hang) disagree.
- **Abstains: 1.** It is labelled safe and not named. An abstention (a backreference, or the
  analysis budget) counts as a miss in recall, never as safe.
- **Its own proof claims:** 233 of 233 HANGS_PROVEN claims confirmed by the bench.

The analysis budget counts units of work (states explored, characters simulated), not seconds, so
every call stops at the same point on any machine. A separate 10-second safety net, which counts CPU
time, remains; when it fires, the verdict says so ("analysis stopped by the time safety net")
instead of "analysis budget exceeded".

**Held-out set (80 regexes, aggregate counts only):**

| failure | count |
|---|---|
| said clear, but another tool's attack hangs | 0 |
| flagged, but its own attack too weak | 1 |
| flagged, no tool's attack hangs | 2 |
| published vulnerable, called clear, no tool's attack hangs | 2 |
| abstained | 0 |
| HANGS_PROVEN claims confirmed by the bench | 35 of 35 |
<!-- end generated: where-fails -->

The baselines fail in their own ways:

- **regexploit** only models one repeated character class with starriness above 2, so it misses
  most quadratic regexes.
- **recheck** analyses JavaScript semantics, so some of its attacks miss in Python (sre's
  rewrites, the \d and $ differences). It is still the strongest baseline.
- **safe-regex's** star-height rule has no notion of overlap. It misses quadratic regexes and flags
  nested-but-unambiguous ones.

## Where the datasets are weak

- 186 of the 423 development regexes came from JavaScript projects and are timed in CPython, so
  their advisory label speaks about another engine; numbers.json splits recall by source language.
- Rows taken from a bytes pattern in the source are run as str patterns (their row says so).
- The held-out set records no call site, so all its rows run as re.search, the worst case.
- Some advisories do not name the exact regex; the row's note says how it was picked from the fix.
- "safe" means "no advisory" or "the published fix", not "proved safe": the measured label shows
  how many of them hang.

## Scanning real releases (bench/scan_known.py)

The numbers above test the analysis on regexes handed to it. This one tests the scanner: does
`python3 -m hangproof scan` find an advisory's regex in the real package, at the right place?

    python3 -m bench.scan_known        # needs network to pypi.org; writes bench/scan_known.json

For 31 advisory rows of the datasets whose package is on PyPI, it downloads (sha256-checked
against PyPI) the newest release the GitHub advisory calls vulnerable and the advisory's first
patched release, unpacks both outside the checkout (nothing is installed, imported or run), and
runs the scan CLI on each whole tree. Ground truth comes from the dataset, not from the scanner:
the row's literal text is searched for in the unpacked files (all its pieces, in order, outside
comments). A row counts as found only when a scan site's regex starts on that very file and line
and contains the advisory regex. For each found regex, hangproof's full check then measures the
hang (1 s budget, as the CLI) and looks for a verified fix. In the patched release it records
whether any scan site still holds the advisory regex. Two releases are pinned by hand, with the
reason in the case table: transformers 4.52.0 and wheel 0.38.0 already carry the change.

<!-- generated: scan-known (python3 -m bench.readme_numbers --write) -->
Committed run (bench/scan_known.json, CPython 3.12.3, proof budget 1 s):

| | count |
|---|---|
| advisory rows | 31 |
| advisory regex present in the vulnerable release's files | 31 |
| regex found at its file and line | 24 |
| ...whose real call mode is among the modes the scan inferred | 24 |
| ...flagged can-hang | 24 |
| ...proven by a measured run of 1 s or more | 24 |
| ...with a verified fix | 9 |
| patched releases where the advisory regex is gone | 30 |
<!-- end generated: scan-known -->

The 7 misses are all regexes that no `re` call takes as a literal: lexer and tagger token tables
(pygments, sqlparse, nltk's RegexpTagger and TweetTokenizer tuples), wrappers around `re`
(Django's `_lazy_re_compile`, Mako's `self.match`), and django-wiki's pattern handed to
Markdown's own Pattern class. The scanner does not follow values into other functions, by design;
those regexes are reachable with `hangproof check`. One found regex (GitPython co-authors) is a
longer regex that contains the advisory's quoted part; the output marks it. The one patched release
that still contains its regex (opentelemetry-api 1.45.1) is reported as such: the regex there is
unchanged and still flagged, and this bench does not check what the fix changed instead.

Other regexes the scan flags in these packages are counted per release (other_findings) and never
named. They are static findings, not measured and not reviewed by a person, so they are not claims
of new vulnerabilities.

## Differential fuzzing and mutation testing (bench/fuzz.py, bench/mutation.py)

The datasets above test hangproof on regexes people wrote. These two commands test it on inputs
nobody chose, and test the test suite itself.

    python3 -m bench.fuzz --patterns 5000 --workers 8     # writes bench/fuzz.json
    python3 -m bench.mutation --mutants 300 --workers 8   # writes bench/mutation.json

Both are seeded (20261219 by default), so a rerun on the same code generates the same patterns and
the same mutants. Timings differ between machines; the counts of findings should not.

**The fuzzer** generates random regexes over the letters a, b, c with every construct the analysis
has a rule for: classes (\w \W \d \s . [^a] [a-c]), alternation, capturing, non-capturing and atomic
groups, greedy, lazy and possessive quantifiers including {m,n}, anchors (^ $ \A \Z), \b and \B,
lookaheads and fixed-width lookbehinds, plus the backreferences and conditionals hangproof must
refuse. Two shapes that reviewers found false SAFEs in are generated on purpose: word lists (a guard
such as \b or (?<!\w), then (word separator) repeated, then a last word and a terminator, as in
\b(\w+\s+)*\w+\.) and nested small bounded repeats (as in (a{1,5}){1,5}b). Each pattern gets
random flags (none, IGNORECASE, MULTILINE, DOTALL, ASCII) and a random call
mode. Every claim hangproof makes about it is then checked by something hangproof does not control:

| claim | check | finding |
|---|---|---|
| any verdict | check(prove=False, fix=False) twice in one process and once in an interpreter with another PYTHONHASHSEED | crash, nondeterministic, nondeterministic_across_hash_seeds |
| any verdict | the static analysis takes at most its 10 s time safety net plus 2 s | over_time_limit |
| INVALID | re.compile itself rejects the pattern, and accepts every pattern not called INVALID | invalid_mismatch |
| SAFE | CPython's own parse tree has no backreference or conditional | unanalysed_called_safe |
| SAFE | 576 generic attacks (each of a b c A 0 space newline, each ordered pair of letters, and each word-and-separator unit "a " "a," "a-" "a:" "ab " "ab," "ab-" "ab:", repeated to 20,000 characters after a head of "", a, b or c and before a killer of "", !, newline, a, b, c or 0; plus a, 0, ab and "a " repeated to 100,000 characters, alone or before !, because nested bounded repeats such as (a{1,5}){1,5}b cost a large but fixed amount at every start and only pass 1 s on long inputs), each in a killable interpreter; a run of 1 s of CPU or more is confirmed by its CPU time in a fresh interpreter (the faster of two runs, or one run stopped at a 2 s CPU limit); CPU time, like the verdicts it checks, so that other programs on a busy machine cannot make a fast match look like a hang. The static SAFE (check(prove=False), the CLI's --no-prove) is the one attacked; a static miss is then checked with the default check, whose measured sweep runs before a SAFE stands, and only a SAFE that survives that is a broken promise | static_false_safe; false_safe_after_sweep |
| SAFE | the slowest attack, if it takes 0.05 s or more, is timed at half its length (faster of two runs each); a ratio of 3 or more is quadratic-or-worse growth that has not reached 1 s yet; checked with the default check the same way | static_superlinear_safe; superlinear_safe_after_sweep |
| a verified fix | rewrite and original compared on 50,000 fresh strings: every string over "ab" up to 10 characters, over "abc" up to 6 and over the 8-character alphabet up to 3; each pump's attack at 0-23 pumps with each killer; one or two random edits of walks of either pattern (hangproof.generate under a seed the fixer never uses); random strings. A different match, span or group span, or no answer from the rewrite within 0.5 s where the original answered, is a disagreement | false_fix_disagrees |
| a verified fix | each of the first 3 pumps' attack at 20,000 characters (four times the length the fixer measured) on the rewrite; 1 s or more, confirmed as above | false_fix_slow |
| a fix whose residual is "safe" | the generic attacks and the growth check above, on the rewrite | false_safe_in_fix, superlinear_safe_in_fix |

The interpreter that runs the attacks and comparisons is bench.fuzz.Matcher, not hangproof's own
ChildMatcher: an oracle that shared its timing code with the tool it checks would share its bugs.
tests/test_fuzz_quick.py first proves each oracle fires on a case with a known answer (a nested
quantifier hang, a quadratic lazy scan, a non-equivalent atomic rewrite, a runaway match killed),
then runs a seeded slice of 60 patterns (plus every invalid one among the first 150) in the
normal suite, in about 14 s on 2 vCPU.

Limits: the generic attacks are a fixed family. A SAFE pattern whose hang needs a prefix outside it
(two or more specific characters before the pump, say) is not attacked hard enough, so "no false
safe" means none in this family, not none at all. The fresh sample is large but finite: a
rewrite that differs only on strings longer than any walk can still pass. Strings on which the
original itself took over 0.5 s cannot be compared and are counted as undecided.

**Mutation testing** asks whether the fast tests would notice if hangproof's code were wrong. A
mutant is hangproof with one deliberate change made on its syntax tree: a comparison flipped (< to
<=, == to !=, in to not in, is to is not), an integer constant moved by one, "and" swapped with "or",
an if/while condition negated or a not removed, a return value replaced by None, or a statement inside
a function replaced by pass. The sample is drawn uniformly from every possible mutant in
hangproof/*.py and hangproof/fix/**/*.py. Each mutant runs in its own copy of the checkout (the
source files of the checkout are never written) against the quick tier (`python3 -m unittest
tests.quick`: the whole suite minus the slow tests listed in tests/quick.py, each of which spends a
second or more timing a real hang or waiting out a deadline). A mutant is killed when any test fails
or the run passes three times the unmutated run's time.

Before any mutant runs, the unmutated copies run the same tests twice: once alone, so that a test
already failing on the current code is left out and listed (tests.failing_unmutated) instead of
killing every mutant, and once in every copy at the same time, so that a test that only fails under
load is left out and listed too (tests.unstable_under_load) instead of killing mutants by noise; if
the loaded run still fails after three such rounds, no mutant runs at all. Bytecode caching is off, because a mutant of
the same size written in the same second would otherwise run as the cached original.

A surviving mutant is either a bug the fast tests would miss or an equivalent change, one no input
can tell from the original. The equivalent ones are listed in bench/mutation.py's EQUIVALENT table,
each with its argument (for example, `items[0]` changed to `items[-1]` right after a check that
the list has one item); mutation.json reports them apart ("equivalent", with the reason) and gives
score_without_equivalent beside the raw score. A test checks that every entry of the table still
matches a mutant of its line. A changed limit, such as MAX_LINK_CANDIDATES from 8 to 9, is not
equivalent (some pattern could need the ninth candidate) and stays a survivor. mutation.json lists
every survivor with its file, line, change and the original line, and tests/test_mutation_gaps.py
holds a test for each survivor of earlier samples that pointed at untested behaviour.

**Reading the committed files.** bench/fuzz.json gives, for the committed run, the number of
patterns, the verdicts they got, every finding kind with its count (0 is the expected value of each),
and up to twenty counterexamples per kind with pattern, flags, mode and the measurement. Every
counterexample the fuzz has found so far is also a test in tests/test_fuzz_quick.py
(FoundByFuzzingTest), with its measured times in the test's comment; those tests fail until the
analysis or the fixer is corrected, so a fixed bug cannot come back unnoticed. The kinds found so
far: an extra alternative that cannot start on the pump character hiding a quadratic search scan
([ab]|[a-c]*?b); a later alternative that matches hiding the backtracking of an earlier one under
re.match (a(?:a+){2}b|a; sre tries alternatives in order); a lookahead or atomic group whose body
reads to the end of a run at every start position under re.search ((?>(?=[ab]*)\Aa)?+\b, and a
rewrite whose residual was reported "safe" for the same reason); and one verified rewrite that made
a repeat inside a lookahead atomic and so changed the match. bench/mutation.json gives the mutants
run, killed, survived and timed out, the score overall, per module and per kind of change, the
tests used (and any left out because they already failed), and every survivor.
