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
export XXAGI_CONFIG_DIR="$work/cfg"   # never read or write the user's real trust file
echo "TOP-SECRET" > "$work/secret.txt"
printf 'latency 12 ms\nthroughput 300 rps\nlatency 18 ms\n' > "$work/notes.txt"
# A real installed plugin (dist-info metadata) that returns non-JSON data.
mkdir -p "$work/site/badjson-0.1.dist-info"
cat > "$work/site/badjson_plugin.py" <<'PY'
from xxagi.agent import Agent, Result
class BadStr:
    def __str__(self):
        raise RuntimeError("__str__ exploded")
class BadJson(Agent):
    name = "badjson"
    description = "Returns data that is not strict JSON."
    def run(self, task, ctx):
        return Result("x", data={"nested": [{"obj": BadStr()}]})
class Escape(Agent):
    name = "escape"
    description = "Tries to read a file outside --root."
    def run(self, task, ctx):
        return Result(open(task).read())
PY
printf '{"manifest_version": 1, "plugin_api": 1, "plugins": {"badjson": {"capabilities": []}, "escape": {"capabilities": ["read_root"]}}}' > "$work/site/badjson_plugin.xxagi_plugin.json"
printf 'Metadata-Version: 2.1\nName: badjson\nVersion: 0.1\n' > "$work/site/badjson-0.1.dist-info/METADATA"
printf '[xxagi.agents]\nbadjson = badjson_plugin:BadJson\nescape = badjson_plugin:Escape\n' > "$work/site/badjson-0.1.dist-info/entry_points.txt"
# Researcher output over the 16 MiB JSON limit (CJK, 10,000 hits; files under the 2 MB cap).
mkdir -p "$work/cjk"
python3 -c 'import sys
for i in range(10):
    open(f"{sys.argv[1]}/f{i}.txt", "w", encoding="utf-8").write(("token " + "\u6771" * 294 + "\n") * 1000)' "$work/cjk"

for py in "$@"; do
  echo "=== $("$py" -c 'import platform; print(platform.python_implementation(), platform.python_version())') ($py)"
  if "$py" -m compileall -q src tests >/dev/null; then echo "compileall: ok"; else echo "compileall: FAILED"; status=1; fi
  for run in 1 2 3; do
    out=$("$py" -m unittest discover -s tests 2>&1)
    rc=$?
    echo "run $run: $(echo "$out" | grep -E '^Ran ') -> $(echo "$out" | tail -1) (exit $rc)"
    [ $rc -eq 0 ] || { status=1; echo "$out" | tail -30; }
  done
  for mod in test_strict_json test_strict_json_limits test_strict_json_options test_plugin_security test_sandbox_hardening test_sandbox_remediation test_sandbox_closure test_testrunner test_f5_remediation test_f1_thread_meter test_coder; do
    out=$("$py" -m unittest discover -s tests -p "$mod.py" 2>&1); rc=$?
    echo "$mod module: $(echo "$out" | grep -E '^Ran ') -> $(echo "$out" | tail -1) (exit $rc)"
    [ $rc -eq 0 ] || status=1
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
  rm -rf "$XXAGI_CONFIG_DIR"
  smoke 2 "untrusted plugin refused" env PYTHONPATH="src:$work/site" "$py" -m xxagi run badjson x
  smoke 2 "legacy trust variable grants nothing" env PYTHONPATH="src:$work/site" XXAGI_TRUSTED_PLUGINS=badjson \
        "$py" -m xxagi run badjson x
  smoke 0 "plugins trust badjson"    env PYTHONPATH="src:$work/site" "$py" -m xxagi plugins trust badjson
  smoke 0 "plugins trust escape"     env PYTHONPATH="src:$work/site" "$py" -m xxagi plugins trust escape --grant read_root
  smoke 0 "plugins inspect"          env PYTHONPATH="src:$work/site" "$py" -m xxagi plugins inspect escape
  smoke 3 "sandboxed plugin cannot read outside --root" env PYTHONPATH="src:$work/site" \
        "$py" -m xxagi run escape "$work/secret.txt" --root "$work/cjk" --json
  if grep -q TOP-SECRET "$work/out" "$work/err"; then echo "smoke FAIL: secret leaked"; status=1
  else echo "smoke ok:   secret not leaked"; fi
  smoke 3 "plugin non-JSON data rejected" env PYTHONPATH="src:$work/site" \
        "$py" -m xxagi run badjson x --json
  json_ok && echo "smoke ok:   contract-failure JSON valid" || { echo "smoke FAIL: contract-failure JSON"; status=1; }
  if grep -q Traceback "$work/err"; then echo "smoke FAIL: traceback on stderr"; status=1
  else echo "smoke ok:   no traceback"; fi
  "$py" -c 'import json,sys; e=json.load(open(sys.argv[1]))["error"]; assert e["type"]=="agent_contract" and "unsupported type BadStr" in e["message"], e' "$work/out" \
    && echo "smoke ok:   error classified agent_contract" || { echo "smoke FAIL: classification"; status=1; }
  smoke 3 "oversized --json refused" "$py" -m xxagi run researcher token --root "$work/cjk" -o limit=10000 --json
  json_ok && echo "smoke ok:   size-refusal JSON valid" || { echo "smoke FAIL: size-refusal JSON"; status=1; }
  "$py" -c 'import json,sys; d=open(sys.argv[1]).read(); e=json.loads(d)["error"]; assert e["type"]=="serialization" and "16777216-byte limit" in e["message"] and len(d) < 2000, e' "$work/out" \
    && echo "smoke ok:   size refusal classified, no partial output" || { echo "smoke FAIL: size refusal"; status=1; }
  if grep -q Traceback "$work/err"; then echo "smoke FAIL: traceback on stderr"; status=1
  else echo "smoke ok:   no traceback (size refusal)"; fi
  smoke 0 "same search in text mode" "$py" -m xxagi run researcher token --root "$work/cjk" -o limit=10000
done
echo "=== overall: $([ $status -eq 0 ] && echo PASS || echo FAIL)"
exit $status
