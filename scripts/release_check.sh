#!/usr/bin/env bash
# Reproducible release checks. Usage: scripts/release_check.sh [python ...]
# Defaults to `python3`. For each interpreter: byte-compile, run the full
# suite 3 consecutive times, then run CLI smoke tests with JSON validation.
set -u
cd "$(dirname "$0")/.."
export PYTHONPATH=src
unset XXAGI_TRUSTED_PLUGINS
[ $# -eq 0 ] && set -- python3
status=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf 'latency 12 ms\nthroughput 300 rps\nlatency 18 ms\n' > "$work/notes.txt"

for py in "$@"; do
  echo "=== $("$py" -c 'import platform; print(platform.python_implementation(), platform.python_version())') ($py)"
  if "$py" -m compileall -q src tests >/dev/null; then echo "compileall: ok"; else echo "compileall: FAILED"; status=1; fi
  for run in 1 2 3; do
    out=$("$py" -m unittest discover -s tests 2>&1)
    rc=$?
    echo "run $run: $(echo "$out" | grep -E '^Ran ') -> $(echo "$out" | tail -1) (exit $rc)"
    [ $rc -eq 0 ] || { status=1; echo "$out" | tail -30; }
  done
  smoke() {  # expected-exit description command...
    local want=$1 desc=$2; shift 2
    "$@" >"$work/out" 2>"$work/err"; local got=$?
    if [ "$got" -eq "$want" ]; then echo "smoke ok:   $desc (exit $got)"
    else echo "smoke FAIL: $desc (exit $got, want $want)"; cat "$work/err"; status=1; fi
  }
  json_ok() { "$py" -c 'import json,sys; json.load(sys.stdin, parse_constant=lambda c: sys.exit("bad constant "+c))' < "$work/out"; }
  smoke 0 "version"                  "$py" -m xxagi --version
  smoke 0 "agents"                   "$py" -m xxagi agents
  smoke 0 "plugins"                  "$py" -m xxagi plugins
  smoke 0 "run researcher --json"    "$py" -m xxagi run researcher latency --root "$work" --json
  json_ok && echo "smoke ok:   researcher JSON valid" || { echo "smoke FAIL: researcher JSON"; status=1; }
  smoke 0 "pipe researcher,analyst --json" "$py" -m xxagi pipe researcher,analyst latency --root "$work" --json
  json_ok && echo "smoke ok:   pipe JSON valid" || { echo "smoke FAIL: pipe JSON"; status=1; }
  smoke 0 "analyst from stdin"       sh -c "echo 'a 1 2 3' | '$py' -m xxagi run analyst"
  smoke 1 "no result"                "$py" -m xxagi run researcher absentterm --root "$work"
  smoke 2 "limit=0 rejected"         "$py" -m xxagi run researcher x --root "$work" -o limit=0
  smoke 2 "top=-1 rejected"          sh -c "echo a | '$py' -m xxagi run analyst -o top=-1 --json"
  json_ok && echo "smoke ok:   error JSON valid" || { echo "smoke FAIL: error JSON"; status=1; }
done
echo "=== overall: $([ $status -eq 0 ] && echo PASS || echo FAIL)"
exit $status
