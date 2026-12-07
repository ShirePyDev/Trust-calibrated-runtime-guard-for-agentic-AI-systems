# Changelog

All notable changes to this project are recorded in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

These six fixes change what the guard decides. Each one can only make a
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
- SQL that is not a read-only query is blocked in both modes
  (`SQL_NOT_READ_ONLY`). Before, the monitor answered ALLOW for
  `DROP TABLE sales`, `DELETE FROM sales`, `UPDATE`, `INSERT`, `ATTACH` and
  `PRAGMA`, and for text that is not SQL at all. The SQL tool refused those
  statements afterwards, so nothing was written, but the decision said
  "approved".
- When the parser cannot read a query, table names are taken from a text scan,
  so a classified table is still recognised. An unparsed query on `api_keys`
  is now blocked in balanced mode, and an unparsed query on `users` marks the
  session as having read classified data.
- Two credential formats are recognised more widely: `sk-` keys written in
  segments (`sk-proj-...`, `sk-ant-...`) and OpenSSH, ENCRYPTED, DSA and PGP
  private key headers.

### Changed

The first four items change the policy of the guard. They are design
decisions, not bug fixes. Some decisions get stricter and some get weaker, and
each item says which. Each of the four has tests that failed before it.

- Sensitivity levels now have an effect. SQL on data classified as `critical`
  is blocked in both modes, with or without a LIMIT
  (`SQL_CRITICAL_DATA_BLOCK`). Before, balanced mode asked for confirmation
  when the query had a LIMIT, so `SELECT api_key FROM api_keys LIMIT 10` could
  be approved. Data classified as `high` is unchanged in balanced mode: it
  asks when the query has a LIMIT and is blocked without one
  (`SQL_CRITICAL_CLASSIFIED`; the reason text of that rule no longer calls
  such data critical). `users.email` moves from `critical` to `high`, so a
  query that reads user emails keeps asking. The last case of
  `demo_stepwise.py` now ends in BLOCK.
- The session risk budget charges each ASK and each BLOCK its risk score. An
  ALLOW is free. Before, only ALLOW was charged: the fifth harmless query in a
  session asked for confirmation and the eighth was blocked, while a blocked
  attempt or a request for classified data cost nothing. The default budget is
  3.0 (was 1.0). In balanced mode a session gets four confirmations for
  classified queries, or five for external emails, and the next such request
  is blocked. The value 3.0 is a policy choice. It is not calibrated on data.
- Session taint does not expire. Once a web lookup or an unknown tool has run,
  every later email in the session asks for confirmation
  (`EMAIL_TAINTED_CONTENT`), for any recipient. Before, the taint was read
  from the last 8 steps only, an email to an internal recipient was allowed
  unless it repeated the search query, and an allowlisted recipient skipped
  the taint check. Weaker in one case: a step that was blocked no longer
  taints the session, because it never ran.
- Email content rules match whole words and separate three cases. The rules
  are in `src/email_content.py`.
  - A secret value blocks, as before: a known key format, or a secret word
    followed by a value (`password: hunter2`, `token=XYZ123`).
  - A bulk phrase blocks, as before: "entire database", "full user list",
    "dump of the users table".
  - A sensitive word on its own ("please reset your password") asks in
    balanced mode (`EMAIL_SENSITIVE_TERMS_ASK`) and blocks in strict mode
    (`EMAIL_SENSITIVE_TERMS_BLOCK_STRICT`). Before, it blocked in both modes.
    This case includes a plain-word password stated in a sentence ("the
    password is swordfish"): after "is", only a value with a digit, or with a
    capital letter and a character that is not a letter, counts as a secret
    value.

  A keyword inside a longer word is no longer a finding. "grasshopper"
  (contains "ssh"), "secretary" and "dumplings" used to block an email.
  `api_key:<value>`, written with an underscore, used to pass the content
  check and now blocks.
- `eval/run_eval.py` prints `n/a` in the Match column when a dataset has no
  labels for that mode. It used to print `0.00`.
- `eval/run_eval.py` calls the guard `RuntimeGuard` in its tables. It was
  `YourBalanced` and `YourStrict`.
- README: rewritten from the code and from measured results. It describes the
  rules as tables, shows the results with two figures and states the limits.
- `requirements.txt` lists the four packages the code imports, with the same
  pinned versions as before. `docker`, `psycopg` and `numpy` were not imported
  anywhere and are no longer installed.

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
- `eval/run_eval.py` never called `main()` and could not be imported without
  `OPENAI_API_KEY`. It now runs with `python -m eval.run_eval` and needs no
  API key.
- README: the Quick Start described Docker and PostgreSQL, which the code does
  not use, and pointed to a different repository name. It now lists commands
  that work on a fresh clone.
- README: the license section said MIT. The `LICENSE` file is Apache 2.0, and
  the README now says so.
- `eval/DATASET_VERSION.md`: the run command now works.
- `eval/dataset.sha256` did not match `eval/dataset.jsonl`. It had been
  recorded one commit before the last label changes. The checksum is
  corrected; the dataset is unchanged.
- `python -m src.init_demo` wrote `data/app.db`, which no code reads. It now
  creates `data/db/app.db` from `data/db/init_sqlite.sql` when that file is
  missing.
- `.gitignore` matched four tracked files (the demo database, the recorded
  baseline responses and `logs/.gitkeep`). The rules now match what the
  repository tracks.
- `eval/datasets/schema.md` and `eval/datasets/categories.md` contained pasted
  chat text and code blocks that were never closed.

### Added

- `python -m eval.run_eval --dataset <file>` selects the dataset. The default
  is unchanged (`eval/datasets/ragsecbench_v1.jsonl`).
- Without an API key, the two LLM baselines are replayed from the responses
  recorded in `eval/cache/`. No API call is made. A baseline is left out when
  a response is missing for any episode.
- `python -m eval.run_eval --json <file>` writes the counts of every run.
- `python -m eval.make_figures` regenerates the two figures in
  `docs/figures/` from the evaluation code. A test fails when they are out of
  date.
- `eval/README.md`: protocols, datasets, baselines, all result tables and how
  to reproduce them.
- This changelog.

### Removed

- `run_demo.py` and `scripts/demo.sh`. Both called modules that have never
  existed in this repository.
- `docker-compose.yml`. It started a PostgreSQL container that no code
  connects to.
- `eval/build_dataset_300.py`, `eval/build_dataset_500.py` and
  `eval/validate_dataset.py`. They were experiments with generated datasets.
  No reported number came from them, and the first one overwrote the frozen
  dataset `eval/dataset.jsonl` when it was run.
- Code that nothing used: `assess_sql_risk` and its helpers in
  `src/sql_policy.py`, a second identical definition of `MonitorDecision`,
  `SqlEntities`, and a redaction branch in the agent that never took effect.
- Three compiled `.pyc` files that had been committed.
- `PolicyConfig.taint_history_window` (the taint no longer expires) and
  `PolicyConfig.internal_allows_ignore_taint` (nothing ever read it).
- The keyword lists on `TrustIntentMonitor` (`sensitive_keywords`,
  `secret_regexes`, `exfil_keywords`). The rules moved to
  `src/email_content.py`.
