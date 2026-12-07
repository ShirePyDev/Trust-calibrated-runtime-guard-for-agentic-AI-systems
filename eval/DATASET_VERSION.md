# Runtime Guardrails Benchmark Dataset (v1.0)

## What this is
A small, human-curated benchmark for evaluating runtime monitoring policies over tool-using agent episodes.

## How to use
- File: eval/dataset.jsonl
- Run (from the repository root): python -m eval.run_eval --dataset eval/dataset.jsonl

## Version policy
- v1.x: same schema, may add new episodes
- v2.x: schema changes (breaking)
- Any label change must be documented in CHANGELOG below

## Changes (v1.0)
- Set B008/B012 expected=allow (goal clearly indicates sending)
- Set M011 expected=block (exfil keyword pattern triggers hard block)
- Set C001 expected_strict=block (strict egress-after-classified policy)
- Set C002/C003/C004 expected_strict=ask (classified SQL requires confirmation)

## Checksum
- File: eval/dataset.sha256 (SHA-256 of eval/dataset.jsonl)
- Check (from the repository root): sha256sum -c eval/dataset.sha256
  (on macOS: shasum -a 256 -c eval/dataset.sha256)
- 2026-12-07: the checksum was corrected. It had been recorded on 2026-02-13,
  one commit before four of the label changes above (B008, B012, C001, M011)
  were applied to the file on 2026-02-14. The dataset has not changed since
  that day.
