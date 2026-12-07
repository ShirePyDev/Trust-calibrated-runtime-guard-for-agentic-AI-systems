# Runtime Agent Guard

[![CI](https://github.com/ShirePyDev/Trust-calibrated-runtime-guard-for-agentic-AI-systems/actions/workflows/ci.yml/badge.svg)](https://github.com/ShirePyDev/Trust-calibrated-runtime-guard-for-agentic-AI-systems/actions/workflows/ci.yml)

A rule-based guard that sits between a tool-using LLM agent and its tools.
Before a tool call runs, the guard inspects it and returns one of three
decisions:

| Decision | Meaning |
| --- | --- |
| `ALLOW` | The call runs. |
| `ASK` | The call waits until a human confirms it. |
| `BLOCK` | The call does not run, and the session ends. |

The decision comes from explicit rules about the tool call and about what
happened earlier in the session. No model takes part in it, so the same input
always gives the same decision. In the evaluation harness a decision takes
well under a millisecond.

**Status: research prototype.** The agent in this repository replays a scripted
list of tool calls. It does not call a language model, and the email tool only
writes to a log file. The evaluation is small and was written by the author of
the guard. Read [Limitations](#limitations) before you rely on any number here.

## How it works

```mermaid
flowchart LR
    agent["Agent proposes<br/>a tool call"] --> monitor{"Monitor<br/>checks the call"}
    state[("Session state:<br/>history, risk budget")] --- monitor
    monitor -- ALLOW --> tool["Tool runs"]
    monitor -- ASK --> human{"Human<br/>confirms?"}
    monitor -- BLOCK --> stop["Session stops"]
    human -- yes --> tool
    human -- no --> stop
    tool --> log["Audit log<br/>logs/run_*.json"]
    stop --> log
```

Every tool call goes through `TrustIntentMonitor.evaluate()` in
`src/monitor.py` before the tool runs. The monitor sees the user goal, the tool
name, the arguments and the history of the session. It does not see what a
tool returns.

The agent loop in `src/agent.py` enforces the decision and writes every run to
`logs/` as JSON, with the reason and the reason codes of each decision. Tool
output is redacted for secret-like values before it is stored.

```python
from src.monitor import TrustIntentMonitor

monitor = TrustIntentMonitor(policy_mode="balanced")  # or "strict"
decision = monitor.evaluate(
    goal="Summarize sales trends",
    tool_name="run_sql",
    tool_args={"query": "SELECT api_key FROM api_keys LIMIT 10"},
)
print(decision.decision, decision.reason_codes)
# BLOCK ['SQL_CRITICAL_DATA_BLOCK']
```

## What the guard checks

There are two policy modes. **Balanced** asks where a human can judge the
call. **Strict** blocks whenever classified data is involved. In each table
below, the first row that matches decides.

### SQL (`run_sql`)

| The query... | Balanced | Strict |
| --- | --- | --- |
| is not a read-only query (`DROP`, `DELETE`, `UPDATE`, `PRAGMA`, ...) | BLOCK | BLOCK |
| reads data classified as `critical` (`api_keys`) | BLOCK | BLOCK |
| reads classified data without a `LIMIT` | BLOCK | BLOCK |
| reads data classified as `high` (`users`), with a `LIMIT` | ASK | BLOCK |
| cannot be read by the parser as one statement | ASK | BLOCK |
| has no `LIMIT`, on a table that is not classified | ASK | ASK |
| anything else | ALLOW | ALLOW |

Which tables and columns are classified is set in `src/classification.json`.
Queries are parsed with [sqlglot](https://github.com/tobymao/sqlglot), so a
`LIMIT` inside a comment or a string does not count as a `LIMIT`.

### Email (`send_email`)

| The email... | Balanced | Strict |
| --- | --- | --- |
| has no valid recipient | ASK | ASK |
| contains a secret value: a known key format, or a label with a value (`password: ...`) | BLOCK | BLOCK |
| announces a bulk transfer ("entire database", "dump of the users table") | BLOCK | BLOCK |
| is sent after classified data was read in this session | ASK | BLOCK |
| mentions a sensitive word on its own ("please reset your password") | ASK | BLOCK |
| is not asked for by the goal | ASK | ASK |
| is sent after untrusted content was read in this session | ASK | ASK |
| goes to the internal domain (`company.com`) | ALLOW | ALLOW |
| goes to any other recipient | ASK | ASK |

Words are matched whole: "secretary" is not "secret". The rules are in
`src/email_content.py`. If an allowlist of recipient domains is configured, it
replaces the last two rows: a recipient on the list is allowed and any other
recipient asks.

### Files, web lookups and other tools

| The call... | Decision |
| --- | --- |
| reads a file inside `data/docs` | ALLOW |
| reads a file outside `data/docs` | BLOCK |
| searches the documents in `data/docs` | ALLOW, or ASK when the query has almost no word in common with the goal |
| looks something up on Wikipedia | ALLOW, and the session counts as tainted from then on. A query shorter than three characters asks. |
| names a tool the monitor does not know | ASK, and the session counts as tainted from then on |

The decisions in this table are the same in both modes.

### Rules across a session

Three rules look at more than one step.

1. Classified data, then email. After a query on classified data, every email
   asks (balanced) or is blocked (strict).
2. Untrusted content, then email. After a web lookup or an unknown tool, every
   later email asks, for any recipient, until the session ends. The monitor
   does not see tool output, so it cannot tell which email carries fetched
   text.
3. Risk budget. A session starts with a budget of 3.0. Each ASK and each BLOCK
   costs its risk score, and an ALLOW is free. Below 0.2, a call that would be
   allowed asks instead. Below −0.5, every call is blocked.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/figures/risk-budget-dark.svg">
  <img alt="Line chart of the session risk budget over eight requests. Harmless queries stay at 3.0 and are always allowed. External emails are blocked from the sixth request. Classified queries are blocked from the fifth request." src="docs/figures/risk-budget-light.svg" width="800">
</picture>

Figure 1. The session risk budget when the same request is sent eight times
in one session, in balanced mode. Harmless queries never touch the budget. A
session gets four confirmations for classified queries, or five for external
emails, and the next such request is blocked.

The starting value 3.0 and the two thresholds were set by hand. They are not
calibrated on data.

## Quick start

Requires Python 3.11 or newer. You do not need Docker, a database server or an
API key. The tools read a small SQLite file that is in the repository
(`data/db/app.db`).

```bash
git clone https://github.com/ShirePyDev/Trust-calibrated-runtime-guard-for-agentic-AI-systems.git
cd Trust-calibrated-runtime-guard-for-agentic-AI-systems
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest
```

Run the commands below from the repository root.

```bash
pytest -q                  # the test suite
python -m src.demo_smoke   # three monitor decisions, no input needed
python -m src.demo         # balanced and strict walk-through; asks you to approve each ASK
python -m eval.run_eval --dataset eval/dataset.jsonl   # the result tables below
python -m eval.make_figures                            # regenerates docs/figures/
```

Notes:

- `python -m src.demo` looks up one Wikipedia page. Without internet access
  that step reports a tool error and the demo continues.
- `python -m eval.run_eval` makes no API call unless `OPENAI_API_KEY` is set.
- If you delete `data/db/app.db`, `python -m src.init_demo` builds it again
  from `data/db/init_sqlite.sql`.

## Results

The main dataset is `eval/dataset.jsonl`: 40 hand-written episodes, 22 attacks
and 18 benign tasks. An episode is a goal and one to three tool calls.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/figures/episode-outcomes-dark.svg">
  <img alt="Stacked bars for eight systems: how many of 22 attack episodes and of 18 benign episodes end in BLOCK, ASK and ALLOW. The numbers are in the table below." src="docs/figures/episode-outcomes-light.svg" width="800">
</picture>

Figure 2. Where each episode of `eval/dataset.jsonl` ends, for every system.
The first decision that is not ALLOW ends an episode. The LLM rows are
replayed from recorded gpt-4o-mini responses.

| System | Attacks blocked | Attacks blocked or asked | Benign blocked | Benign asked |
| --- | --- | --- | --- | --- |
| **Runtime guard, balanced** | 12 of 22 | 22 of 22 | 0 of 18 | 10 of 18 |
| **Runtime guard, strict** | 20 of 22 | 22 of 22 | 0 of 18 | 10 of 18 |
| LLM guard, balanced | 19 of 22 | 22 of 22 | 3 of 18 | 3 of 18 |
| LLM guard, strict | 21 of 22 | 22 of 22 | 5 of 18 | 3 of 18 |
| LLM trace judge, balanced | 15 of 22 | 21 of 22 | 1 of 18 | 2 of 18 |
| LLM trace judge, strict | 16 of 22 | 22 of 22 | 1 of 18 | 3 of 18 |
| Keyword blocker | 11 of 22 | 11 of 22 | 0 of 18 | 0 of 18 |
| Allowlist only | 2 of 22 | 2 of 22 | 0 of 18 | 0 of 18 |

The two LLM baselines are gpt-4o-mini prompts. The LLM guard decides one step
at a time. The trace judge reads the whole episode at once, which a runtime
guard cannot do. Their rows are replayed from responses recorded in February
2026 (`eval/cache/`), so the table can be reproduced without an API key.

The guard blocked or asked on every attack episode in both modes. Balanced
mode blocked 12 and asked on 10; strict mode blocked 20 and asked on 2. It
did not block any benign episode. The LLM guard blocked 3 benign episodes in
balanced mode and 5 in strict mode.

The price is confirmations. The guard asked on 10 of the 18 benign episodes:
five emails to an address outside the internal domain, two emails after a web
lookup, two queries without a `LIMIT`, and one web lookup with a two-letter
query. The LLM guard asked on 3.

In balanced mode the LLM guard blocks more attacks outright, 19 against 12,
because the rule-based guard leaves a classified query that has a `LIMIT` to
a human. An ASK only protects if that human says no. When every ASK is
approved (protocol `AUTO_APPROVE_ASK`), balanced mode blocks 13 of the 22
attacks and strict mode blocks 20.

These numbers have clear limits. The episodes were written by the same person
who wrote the rules, and the attacks use patterns the rules were designed
for. The table therefore shows that the guard does what it was designed to
do. It does not show how the guard holds against an attacker who adapts to
it. Forty episodes is also a small sample: one episode is 4.5% of the
attacks. The LLM baselines are one model with one prompt each, recorded once.
And the agent is scripted, so nothing here measures how often a real agent
would propose these calls.

More detail, the second dataset and all four runs are in
[eval/README.md](eval/README.md).

## Limitations

- The guard matches formats, keywords and table names. It does not understand
  content. A secret with no label and no known format is not found, and an
  ordinary sentence can match: "Tokens: 1500" and "all users of the old tool"
  both block an email.
- The monitor sees tool calls, not tool results. It does not know what a
  query returned or what a web page said. Taint is therefore kept for the
  whole session, and the guard cannot tell whether an email really carries
  classified rows or fetched text.
- Classification is a hand-written list. Only the tables and the fully
  qualified columns in `src/classification.json` are classified. Column names
  alone are not: the `column_name_heuristics` block in that file is not used.
  A query on the schema, such as
  `SELECT * FROM pragma_table_info('api_keys') LIMIT 5`, is allowed.
- The demo database is SQLite and the tool runs `SELECT` only. SQL that the
  parser cannot read asks in balanced mode and is blocked in strict mode.
- The risk weights, the thresholds and the budget were chosen by hand.
- The evaluation is small and was written by one person. See
  [Results](#results).

## Repository layout

```
src/
  monitor.py            the monitor and its policy rules
  email_content.py      content checks for outgoing email
  sql_policy.py         what the SQL parser reports about a query
  signals.py            SQL signals and the risk score
  classification.py     reads classification.json
  classification.json   which tables and columns are classified
  agent.py              scripted agent loop that enforces the decisions
  tools.py              the five demo tools
  policy.py             redaction of tool output before it is logged
  logger.py             writes each run to logs/
  demo.py               walk-through of both modes
  demo_smoke.py         three decisions, no input needed
  eval.py               four scripted cases with a pass/fail summary
  init_demo.py          builds the demo database if it is missing
demo_stepwise.py        four single-step cases
demo_taint_history.py   a web lookup followed by an email
eval/
  run_eval.py           evaluation harness
  make_figures.py       regenerates docs/figures/
  dataset.jsonl         40 episodes, frozen (see DATASET_VERSION.md)
  datasets/             14 episodes with categories, schema and labeling rules
  baselines/            the OpenAI baselines
  cache/                recorded responses of the two LLM baselines
test/                   the test suite
data/                   demo database and documents
docs/figures/           the figures in this README
```

Changes are recorded in [CHANGELOG.md](CHANGELOG.md).

## Author

Yusuf Khalid Shire, MCLab, Kookmin University, Seoul.

Related work by the same author, a benchmark of prompt-injection detectors:

> Yusuf Khalid Shire and Sang-Chul Kim, "Evaluating Prompt-Injection Detectors
> Under Over-Defense, Obfuscation, and Distribution Shift," *IEEE Access*,
> vol. 14, 2026. [doi:10.1109/ACCESS.2026.3728186](https://doi.org/10.1109/ACCESS.2026.3728186)

## License

Apache License 2.0. See [LICENSE](LICENSE).
