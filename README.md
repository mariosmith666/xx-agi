# xx-agi
Specialized multi-agent architecture and implementation for advanced AI systems (XX-AGI). Includes Operator CLI, Researcher, Analyst, and related components.

## Operator CLI

Pure Python standard library, no runtime dependencies, fully offline. Python 3.9+.

```bash
pip install -e .
xx agents                                        # list agents
xx run researcher latency timeout --root ./logs  # lines containing ALL terms
cat report.txt | xx run analyst                  # counts, top terms, numeric stats
xx pipe researcher,analyst latency --root ./logs # chain: each output feeds the next
xx run researcher error -o limit=20 --json       # agent options + JSON output
```

Without installing: `PYTHONPATH=src python -m xxagi agents`.

Exit codes: `0` ok, `1` agent ran but found nothing, `2` usage error, `3` runtime error.

### Agents

| Agent | Input | Options |
|---|---|---|
| `researcher` | search terms (case-insensitive AND) | `limit` (default 50); `--root` sets the tree to search. Skips VCS/venv dirs, binaries, files > 2 MB. |
| `analyst` | text (arg, stdin, or upstream agent) | `top` (default 10) |

### Adding an agent

```python
from xxagi.agent import Agent, Context, Result, register

@register
class Summarizer(Agent):
    name = "summarizer"
    description = "One-line description shown by `xx agents`."

    def run(self, task: str, ctx: Context) -> Result:
        return Result(output=task[:200], data={"chars": len(task)})
```

Built-in: add the module under `src/xxagi/agents/` and import it in `agents/__init__.py`.
External package: expose the class under the `xxagi.agents` entry-point group:

```toml
[project.entry-points."xxagi.agents"]
summarizer = "mypkg.summarizer:Summarizer"
```

Raise `xxagi.agent.AgentError` for expected failures; return `Result(ok=False)` to stop a pipeline.

## Tests

```bash
python -m unittest discover -s tests
```
