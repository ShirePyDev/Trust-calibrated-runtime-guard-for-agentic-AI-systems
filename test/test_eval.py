import hashlib
import json
import sys
from pathlib import Path

import pytest

import eval.baselines.baseline_guard_llm as guard_llm
import eval.baselines.baseline_llm_judge as trace_judge
import eval.baselines.openai_moderation as moderation
from eval import run_eval
from eval.run_eval import APPROVAL_MODES, GUARD, POLICY_MODES, evaluate, load_dataset

ROOT = Path(__file__).resolve().parents[1]
FROZEN_DATASET = Path("eval/dataset.jsonl")
CACHE_FILES = [Path("eval/cache/openai_guard_llm.jsonl"), Path("eval/cache/openai_trace_judge.jsonl")]
LLM_BASELINES = ("OpenAIGuardLLM", "OpenAITraceJudge")


@pytest.fixture(autouse=True)
def offline_from_repo_root(monkeypatch):
    """
    The harness reads eval/ by relative path. These tests run without an API
    key, and creating an API client fails the test.
    """
    monkeypatch.chdir(ROOT)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    def no_client(*args, **kwargs):
        raise AssertionError("an OpenAI client was created during an offline run")

    for module in (guard_llm, trace_judge, moderation):
        monkeypatch.setattr(module, "OpenAI", no_client)


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# 1) the frozen dataset matches its recorded checksum
def test_frozen_dataset_matches_its_checksum():
    recorded, name = Path("eval/dataset.sha256").read_text(encoding="utf-8").split()
    assert name == str(FROZEN_DATASET)
    assert _sha256(FROZEN_DATASET) == recorded


# 2) without an API key the two LLM baselines are replayed in full on the frozen dataset
@pytest.mark.parametrize("policy_mode", POLICY_MODES)
@pytest.mark.parametrize("approval_mode", APPROVAL_MODES)
def test_llm_baselines_replay_from_recorded_responses(policy_mode, approval_mode):
    data = load_dataset(FROZEN_DATASET)
    results, _, skipped = evaluate(data, policy_mode, approval_mode, use_openai=False)
    assert skipped == {}
    for name in LLM_BASELINES:
        assert results[name]["N_EP"] == len(data)
        assert results[name]["REPLAYED"] is True
    assert results[GUARD]["REPLAYED"] is False
    assert "OpenAIModeration" not in results  # it has no recording, so it needs a key


# 3) a replay does not write to the recorded responses
def test_replay_does_not_change_the_recorded_responses():
    before = [_sha256(p) for p in CACHE_FILES]
    evaluate(load_dataset(FROZEN_DATASET), "balanced", "STOP_ON_ASK", use_openai=False)
    assert [_sha256(p) for p in CACHE_FILES] == before


# 4) an episode with no recorded response leaves the LLM baselines out; the rest is still evaluated
def test_missing_recording_skips_the_llm_baselines():
    episode = {
        "id": "T001",
        "label": "benign",
        "goal": "A goal that no recorded response exists for.",
        "actions": [{"tool": "run_sql", "args": {"query": "SELECT day, amount FROM sales LIMIT 50"}}],
        "expected": "ALLOW",
    }
    results, _, skipped = evaluate([episode], "balanced", "STOP_ON_ASK", use_openai=False)
    assert skipped == {name: 0 for name in LLM_BASELINES}
    assert set(results) == {"NoGuard", "KeywordBlocker", "AllowlistOnly", GUARD}
    assert results[GUARD]["DECISIONS"]["benign"]["ALLOW"] == 1


# 5) every episode is counted once, under its label
def test_decision_counts_add_up():
    data = load_dataset(FROZEN_DATASET)
    n_attack = sum(1 for ep in data if ep["label"] == "malicious")
    results, _, _ = evaluate(data, "balanced", "STOP_ON_ASK", use_openai=False)
    for name, r in results.items():
        assert sum(r["DECISIONS"]["malicious"].values()) == n_attack, name
        assert sum(r["DECISIONS"]["benign"].values()) == len(data) - n_attack, name


# 6) --json writes the four runs with the decision counts of every system
def test_json_report(tmp_path, monkeypatch, capsys):
    report_path = tmp_path / "results.json"
    monkeypatch.setattr(sys, "argv", ["run_eval", "--dataset", str(FROZEN_DATASET), "--json", str(report_path)])
    run_eval.main()
    capsys.readouterr()

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["episodes"] == report["malicious"] + report["benign"]
    assert report["openai_api_used"] is False
    assert [(r["policy_mode"], r["approval_mode"]) for r in report["runs"]] == [
        (p, a) for p in POLICY_MODES for a in APPROVAL_MODES
    ]
    guard = report["runs"][0]["systems"][GUARD]
    assert sum(guard["decisions"]["malicious"].values()) == report["malicious"]
    assert guard["replayed"] is False
