#!/usr/bin/env bash
# Run the quick tier of one commit on several standalone Pythons on a machine
# reached over ssh, and write docs/PYTHON_VERSIONS.md from what they print.
#
#   bench/python_versions.sh COMMIT HOST [VERSION=INTERPRETER ...]
#
# COMMIT is any git revision; the files sent are exactly that commit's
# (git archive), not the working tree. Each VERSION=INTERPRETER pair names an
# interpreter on HOST; the default list is the python-build-standalone
# interpreters the evidence so far was made with. Nothing runs on this machine
# but git, ssh and the writing of the file.
set -euo pipefail

commit=$(git rev-parse --short "${1:?usage: $0 COMMIT HOST [VERSION=INTERPRETER ...]}")
host=${2:?usage: $0 COMMIT HOST [VERSION=INTERPRETER ...]}
shift 2
if [ "$#" -eq 0 ]; then
    set -- 3.11='~/hk-py-3.11/python/bin/python3' 3.12='~/hk-py/python/bin/python3' \
           3.13='~/hk-py-3.13/python/bin/python3' 3.14='~/hk-py-3.14/python/bin/python3' \
           3.15='~/hk-py-3.15/python/bin/python3'
fi
remote="hangproof-versions-$commit"
out="$(git rev-parse --show-toplevel)/docs/PYTHON_VERSIONS.md"

git archive "$commit" | ssh "$host" "rm -rf $remote && mkdir -p $remote && tar xf - -C $remote"
machine=$(ssh "$host" 'uname -srm')
started=$(date -u '+%Y-%m-%d %H:%M UTC')

rows=""
for pair in "$@"; do
    interpreter=${pair#*=}
    # One line each: the exact version, the import check, then unittest's own summary.
    report=$(ssh "$host" "cd $remote && load=\$(uptime | sed 's/.*averages*: *//') &&
        $interpreter -c 'import platform; print(platform.python_version())' &&
        ($interpreter -c 'import hangproof' >/dev/null 2>&1 && echo ok || echo FAILED) &&
        $interpreter -m unittest tests.quick > quick.log 2>&1;
        grep -E '^(Ran|OK|FAILED)' quick.log | tr '\n' ' ' && echo && echo \$load &&
        grep -E '^(FAIL|ERROR):' quick.log | sed -E 's/^[A-Z]+: [^ ]+ [(]([^)]+)[)].*/\1/' | sort -u | tr '\n' ' '; echo")
    version=$(sed -n 1p <<<"$report")
    import_check=$(sed -n 2p <<<"$report")
    result=$(sed -n 3p <<<"$report" | sed 's/ *$//')
    load=$(sed -n 4p <<<"$report")
    failing=$(sed -n 5p <<<"$report" | sed 's/ *$//')
    rows+="| $version | $import_check | $result | ${failing:-none} | $load |"$'\n'
done
ssh "$host" "rm -rf $remote"

cat > "$out" <<EOF
# Python versions hangproof has been tested on

hangproof reads CPython's private regex parser (\`re._parser\`), so every Python
version it claims has to be one the tests have passed on. \`hangproof/sre_shape.py\`
checks the parser's shape at import and refuses to run, naming the Python
version, if it differs.

Written by \`bench/python_versions.sh $commit HOST\` on $started, from a \`git archive\` of
commit $commit (exactly that commit, not a working tree). Machine: $machine,
shared with other jobs (load average when each run started in the last column).
The interpreters are python-build-standalone builds.

Per interpreter:

    python3 -c "import hangproof"     # the import check
    python3 -m unittest tests.quick   # the quick tier

| Python | import check | quick tier | failing tests | load average |
|---|---|---|---|---|
$rows
The quick tier is the full suite without the tests listed in \`tests/quick.py\`
(those that prove real hangs by timing CPython's \`re\`, wait out deadlines, or
load the machine on purpose). The full suite has been run on CPython 3.12
on Linux; on the other versions, and on macOS, only the quick tier has.
EOF
echo "wrote $out for $commit"
