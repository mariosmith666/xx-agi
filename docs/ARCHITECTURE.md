# XX-AGI Architecture (Stage 0.2.2.1)

## Layout

```
src/xxagi/
  __init__.py        version
  __main__.py        `python -m xxagi`
  cli.py             argument parsing, input reading, pipeline loop, output, exit codes
  agent.py           contract: Agent, Result, Context, errors, validate_result()
  options.py         declared options (IntOption, ChoiceOption) and -o validation
  registry.py        built-ins + trusted plugins; entry-point compatibility (3.9–3.13)
  fs.py              bounded, symlink-aware discovery and safe file reads
  sanitize.py        escaping of untrusted text before printing
  strictjson.py      strict, size-bounded JSON validation and serialization (no default= hook)
  agents/
    __init__.py      BUILTIN_AGENTS
    researcher.py    keyword search over files under --root
    analyst.py       text and number statistics
tests/               238 unittest tests (standard library only)
scripts/release_check.sh
```

No runtime dependencies. Python 3.9+.

## Execution flow

```
xx run|pipe ...
  └─ cli.main
       ├─ registry.load_registry()      built-ins; plugin metadata (no import);
       │                                import only names in XXAGI_TRUSTED_PLUGINS
       ├─ resolve every agent name      unknown name → exit 2, nothing runs
       ├─ options.parse_pairs/resolve   every -o key must be declared by an agent
       │                                in the chain; values validated → exit 2
       ├─ registry.instantiate          constructor errors → exit 3 (agent_init)
       ├─ read input                    args, or stdin (bytes, UTF-8 with replacement), ≤ 10 MB
       └─ for each agent, sequentially:
            ctx.options = raw -o strings + this agent's validated options
            result = agent.run(task, ctx)
              AgentError            → exit 2
              other exception       → exit 3 (agent_exception)
            validate_result()       → exit 3 (agent_contract) on violation
            print result.warnings to stderr
            ok=False                → stop, exit 1
            empty output mid-chain  → stop, exit 1
            task = result.output
```

There's no parallelism, retrying, scheduling or persistent state.

## Agent contract

```python
class MyAgent(Agent):
    name = "myagent"            # ^[a-z][a-z0-9_-]{0,31}$
    description = "One line."   # str
    options = {"n": IntOption(default=5, minimum=1, maximum=100, doc="...")}

    def run(self, task: str, ctx: Context) -> Result:
        n = self.option(ctx, "n")          # validated, default applied
        return Result(output="...", data={...}, ok=True, warnings=[])
```

| Field | Type | Meaning |
|---|---|---|
| `Result.output` | `str` (≤ 10M chars, valid Unicode) | Human-readable output; the input to the next agent |
| `Result.data` | `dict`, strict JSON (see below) | Structured output for `--json` |
| `Result.ok` | `bool` | `False`: ran correctly but found nothing; stops the pipeline (exit 1) |
| `Result.warnings` | `list[str]` | Printed (escaped) to stderr as `xx: warning: <agent>: ...` |

`run()` must return an instance of `Result` itself, not a subclass. Every
field must have the exact built-in type listed above.

**Strict JSON** (`src/xxagi/strictjson.py`, since 0.2.1): `data` and
`warnings` may contain only exact `dict` (with `str` keys), `list`, `tuple`,
`str` (no lone surrogates), `int` (≤ 4096 bits), finite `float`, `bool` and
`None`. Nesting is limited to 64 levels and the total to 1,000,000 values,
with no reference cycles. Subclasses (`str` subclasses, `IntEnum`,
`OrderedDict`, ...) and every other type are rejected. Nothing is converted:
there's no `default=str`. Validation never calls a method or property of the
checked values, so agent code can't run, or crash the CLI, during validation
or serialization. A violation is an `agent_contract` failure naming the exact
location, e.g. `Result.data['a'][0]['b']: unsupported type set`.

**Size bound** (since 0.2.2): each of `data` and `warnings` must fit in
`strictjson.MAX_JSON_BYTES` (16 MiB), measured as compact UTF-8 JSON. Every
string and key is counted, at every nesting level, and shared references
count once per occurrence. The validator walks one value at a time from a
stack of iterators, so it uses memory proportional to nesting depth (≤ 64),
not to container size. It stops at the first limit crossed. Integer decimal
length is calculated exactly using bounded integer arithmetic, without
converting the integer to text. `dumps()` also validates its formatting
options before creating the encoder: indentation per nesting level is at most
8 spaces (integer form) or 8 JSON-whitespace characters (string form), separators must be a comma/colon followed by
at most 4 JSON-whitespace characters, `sort_keys` must be an exact bool, and
`max_bytes` must be a positive exact integer no greater than 16 MiB. Error
messages:

| Cause | Message (after `not strict JSON: `) |
|---|---|
| One string too large | `<path>: string exceeds the 16777216-byte UTF-8 limit` |
| One dict key too large | `<container path>: dict key exceeds the 16777216-byte UTF-8 limit` |
| Whole value too large | `Result.data: JSON size exceeds the 16777216-byte limit (reached at <path>)` |
| Too many values | `Result.data: more than 1000000 values` |

Errors: raise `AgentError` (or `ConfigError`) for bad input (exit 2). Any
other exception is reported as an agent failure (exit 3). `--debug` prints
the traceback.

Options: an agent gets validated values (defaults filled in) only for the
options it declares in `options`. Other `-o` keys in the same pipeline appear
in `ctx.options` as raw strings. An `-o` key that no agent in the chain
declares is rejected.
`Agent.option(ctx, key)` validates the value whether it came from the CLI
(string) or from a direct Python call (int or string).

## Built-in agents

| Agent | Input | Options | `data` keys |
|---|---|---|---|
| `researcher` | search terms, all required, case-insensitive (casefold) | `limit` int 1..10000 (50); `symlinks` `skip`\|`inside` (`skip`) | `hits[{path,line,text}]`, `files_scanned`, `truncated`, `size_capped`, `limit`, `skipped{reason:n}`, `errors[{path,error}]`, `errors_total` |
| `analyst` | any text | `top` int 0..1000 (10); 0 disables the term list | `lines`, `words`, `unique_terms`, `top_terms[[term,n]]`, `numbers{count,min,max,mean,median,stdev}`, plus `non_finite_skipped` and `numbers_truncated` when relevant |

`truncated` is `true` when the `limit` was reached, or when the Researcher
stopped at its data budget. More matches *may* exist. `size_capped` (since
0.2.2) is `true` only in the second case: hit data (paths and text) reached
¾ of the JSON limit (12 MiB), so `Result.data` always passes validation.
A warning is printed when that happens.

Analyst `numbers` are ASCII decimal literals (`-?[0-9]+(\.[0-9]+)?`) that
aren't part of a word or dotted version. A statistic that overflows the
float range is `null`, with a warning.

## Output

- Text mode: the last agent's `output` on stdout, with warnings and errors on stderr.
- `--json`, success: one step object `{agent, ok, output, data, warnings}`
  for `run`, or a list of them for `pipe`.
- `--json`, stopped with no result (exit 1): the steps that ran, in the
  success shape. The last step has `"ok": false`, or empty `output`.
- `--json`, error: `{"ok": false, "error": {"type", "agent", "message"}, "steps": [...]}`,
  where `type` is `usage`, `config`, `agent_init`, `agent_exception`,
  `agent_contract`, `serialization` or `os_error`, and `steps` holds the steps
  completed before the error.
- JSON is always fully serialized, and strictly re-validated, before anything
  is written. If an agent mutates already-validated data so that it's no
  longer strict JSON, the result is a `serialization` error (exit 3) and
  stdout holds only that error document.
- The whole document is limited to 16 MiB (0.2.2). It's checked first by
  compact size, then while serializing, where output stops as soon as it
  would pass the limit. Too large → `serialization` error (exit 3) with the
  message `JSON output rejected: $: … exceeds the 16777216-byte limit; reduce
  the output (e.g. a lower -o limit) or use text mode`.
- If the completed steps themselves are too large to include in an error
  document, `steps` is `[]` and `steps_omitted` gives the reason.
- Agent-supplied exception text is clipped to 2,000 characters.

Exit codes: `0` ok, `1` no result or empty intermediate output, `2` usage or
configuration error, `3` agent failure or OS error, `130` interrupted,
`141` output pipe closed by the reader.

## Changes from Stage 0.1 and why

| Change | Reason (finding) |
|---|---|
| `options.py`, `Agent.options`, `Agent.option()` | Options were unvalidated `int()` calls; typos were silently ignored (A, B) |
| `registry.py` split out of `agent.py`, default-deny trust | Any installed plugin was imported automatically, and one bad plugin broke every command (C) |
| `_entry_points()` shim | `entry_points(group=...)` raised `TypeError` on Python 3.9 (D) |
| `fs.py` with a custom walker | `os.walk` + `open()` followed file symlinks outside the root and blocked on FIFOs (E) |
| `validate_result()`, `AgentFailure`, JSON error object | Plugin exceptions and malformed results produced raw tracebacks (§3 pipeline) |
| `sanitize.py` | File contents and names could inject terminal escape sequences |
| `BUILTIN_AGENTS` tuple; `register()` only validates | Removes global mutable registration state, so plugins can't register over built-ins |

The CLI commands (`agents`, `run`, `pipe`), sequential piping, text and JSON
modes, stdin support and project layout are unchanged. The one new command
is `plugins`.
