# Changelog

All notable changes to this project are recorded in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

These three fixes change what the guard decides. Each one can only make a
decision stricter. Every fix has tests that failed before it.

- SQL that the parser cannot read as exactly one statement is no longer
  allowed. Balanced mode asks for confirmation (`SQL_UNPARSED_ASK`) and strict
  mode blocks (`SQL_UNPARSED_BLOCK_STRICT`). Before, a query that SQLite
  accepts and the parser rejects could read a classified table with an ALLOW
  decision. Tables named after a `;` are now inspected too.
- The secret patterns for AWS access key IDs, PEM private key headers and JWTs
  never matched, because the email text was lowercased first. They now run on
  the original text.
- `limit 1` inside a comment or a string no longer counts as a LIMIT. The
  parser must also see `LIMIT <integer>` as the last clause of the query.

### Fixed

The items below make the repository run as documented. They do not change any
decision the guard makes.

- Tests: three SQL tests patched a function the monitor no longer uses and
  failed before reaching an assertion. They now test the current monitor and
  pass.
- CI: the workflow ran `pytest -`, which exits with an error before any test
  runs. It now runs `pytest -q`.
- `demo_stepwise.py` and `python -m src.eval` stopped with a traceback at the
  first BLOCK. Both now run all four cases.
- `demo_stepwise.py`: the comment on the last case said BLOCK. The monitor
  returns ASK for that query, and the comment now says so.
- `eval/run_eval.py` never called `main()` and could not be imported without
  `OPENAI_API_KEY`. It now runs with `python -m eval.run_eval` and works
  offline. The three OpenAI baselines run only when a key is set.
- README: the Quick Start described Docker and PostgreSQL, which the code does
  not use, and pointed to a different repository name. It now lists commands
  that work on a fresh clone.
- `eval/DATASET_VERSION.md`: the run command now works.

### Added

- `python -m eval.run_eval --dataset <file>` selects the dataset. The default
  is unchanged (`eval/datasets/ragsecbench_v1.jsonl`).
- This changelog.

### Changed

- `eval/run_eval.py` prints `n/a` in the Match column when a dataset has no
  labels for that mode. It used to print `0.00`.

### Removed

- `run_demo.py` and `scripts/demo.sh`. Both called modules that have never
  existed in this repository.
