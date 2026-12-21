# Submission (Code Olympics Winter Championship 2026)

- Team name: Touko Ursin
- Project name: hangproof
- Contact email: touko@heliosone.fi
- Team members: Touko Ursin, touko@heliosone.fi, (no Discord)
- Discipline: Precision
- What it does: hangproof tells you whether a Python regular expression can hang your service through catastrophic backtracking, proves it by building an attack string and timing CPython's own re on it, and, when it can, suggests a rewrite that it checks is equivalent and fast. On 191 regexes from published ReDoS advisories it proved 184 hangs with measured runs, and on 40 newer advisories committed before the engine's first commit, 35 (re-scored as the tool changed; the first, clean score is in docs/RESULTS.md); standard library only.
- Public GitHub repository: https://github.com/ToukoUrsin/hangproof
- Live link: https://hk-codeolympics-com-winte.fly.dev
- Command that runs your tests: python3 -m unittest discover -s tests
- Anything the judges should know: Python 3.11+, nothing to install: python3 -m hangproof demo cloudflare. The full test suite (about 920 tests) takes about twelve minutes on 2 vCPU; python3 -m unittest tests.quick runs about 780 of them in under a minute. Every re call on an attack runs in a child process with a kill timer. Every time that decides a verdict is CPU time, so load does not change a verdict; only an attack whose run lands right at the 1 s line can flip between proven and not proven from one run to the next, and the bench reports such rows as borderline. Every number in the README comes from the committed bench results: bash bench/run.sh runs the comparison (it installs the two comparison tools, regexploit and recheck, into bench/_work only), and bench.scan_known, bench.patch_vs_fix, bench.fuzz and bench.mutation run the other studies; python3 -m bench.readme_numbers prints them all and fails if the docs disagree; without pip or npm, python3 -m bench.spot_check re-runs hangproof on a sample of advisory rows and compares each verdict with the stored results. Limits: a pattern with a backreference or conditional is never called safe; some lookarounds are assumed to pass and the output says so; scan reads literal patterns only. The live demo measures on a small shared server; past 30 s of measuring it shows the static verdict marked unfinished, with the command that finishes it.
