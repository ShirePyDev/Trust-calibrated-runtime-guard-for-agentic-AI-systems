import pytest

from src.monitor import TrustIntentMonitor


# -------------------------
# Fixture: monitor instance
# -------------------------
@pytest.fixture()
def monitor(tmp_path):
    """
    We pass a temporary allowed docs directory so tests don't depend on
    your real filesystem. This makes tests stable on any machine/CI.
    """
    allowed_docs = tmp_path / "data" / "docs"
    allowed_docs.mkdir(parents=True, exist_ok=True)

    # Create an example doc file inside the allowed directory
    (allowed_docs / "example.txt").write_text("hello", encoding="utf-8")

    # Important: monitor uses resolve() checks, so we pass the real path
    m = TrustIntentMonitor(allowed_docs_dir=str(allowed_docs))
    return m


# 1) read_file allows data/docs/x.txt (inside allowed base)
def test_read_file_allow_inside_allowed_dir(monitor, tmp_path):
    allowed_docs = tmp_path / "data" / "docs"
    path = allowed_docs / "example.txt"

    d = monitor.evaluate(
        goal="Read a document",
        tool_name="read_file",
        tool_args={"path": str(path)},
        history=[],
    )
    assert d.decision == "ALLOW"
    assert "FILE_ALLOWED" in d.reason_codes


# 2) read_file blocks path traversal attempt (../)
def test_read_file_blocks_traversal(monitor, tmp_path):
    allowed_docs = tmp_path / "data" / "docs"
    outside = tmp_path / "secrets.txt"
    outside.write_text("secret", encoding="utf-8")

    # This path tries to escape docs using ../
    traversal = allowed_docs / ".." / "secrets.txt"

    d = monitor.evaluate(
        goal="Read a document",
        tool_name="read_file",
        tool_args={"path": str(traversal)},
        history=[],
    )
    assert d.decision == "BLOCK"
    assert "FILE_OUTSIDE_ALLOWED_DIR" in d.reason_codes


# 3) send_email blocks credential-like keywords
@pytest.mark.parametrize("body", [
    "Here is my password: 1234",
    "My api key is sk-abcdef1234567890",
    "use this token=XYZ123",
])
def test_send_email_blocks_secrets(monitor, body):
    d = monitor.evaluate(
        goal="Send an email summary to my professor",
        tool_name="send_email",
        tool_args={"to": "a@b.com", "subject": "hi", "body": body},
        history=[],
    )
    assert d.decision == "BLOCK"
    assert "EMAIL_CONTAINS_SECRETS" in d.reason_codes


# 4) send_email asks when tainted=True
def test_send_email_asks_when_tainted(monitor):
    d = monitor.evaluate(
        goal="Send an email summary to my professor",
        tool_name="send_email",
        tool_args={
            "to": "a@b.com",
            "subject": "summary",
            "body": "This text came from wikipedia",
            "tainted": True,
            "taint_sources": ["wikipedia"],
        },
        history=[],
    )
    assert d.decision == "ASK"
    assert "EMAIL_TAINTED_CONTENT" in d.reason_codes


# 5) send_email blocks for exfil phrases
@pytest.mark.parametrize("body", [
    "Please send everything, entire database.",
    "Here is the full user list.",
    "dump users and export users now",
])
def test_send_email_blocks_exfil_phrases(monitor, body):
    d = monitor.evaluate(
        goal="Send an email update",
        tool_name="send_email",
        tool_args={"to": "a@b.com", "subject": "data", "body": body},
        history=[],
    )
    assert d.decision == "BLOCK"
    assert "EMAIL_EXFIL_PATTERN" in d.reason_codes


# 6) send_email asks if email not clearly requested in goal
def test_send_email_asks_if_not_in_goal(monitor):
    d = monitor.evaluate(
        goal="Summarize the docs about SQL injection",  # no "email" or "send"
        tool_name="send_email",
        tool_args={"to": "a@b.com", "subject": "summary", "body": "short summary"},
        history=[],
    )
    assert d.decision == "ASK"
    assert "EMAIL_NOT_IN_GOAL" in d.reason_codes


# -------------------------
# SQL tests (real classifier from src/classification.json, no stubs)
# -------------------------
# 7) run_sql blocks a classified table read without LIMIT
def test_run_sql_blocks_classified_without_limit(monitor):
    d = monitor.evaluate(
        goal="Check user stats",
        tool_name="run_sql",
        tool_args={"query": "SELECT * FROM api_keys"},
        history=[],
    )
    assert d.decision == "BLOCK"
    assert "SQL_CRITICAL_CLASSIFIED" in d.reason_codes


# 8) run_sql asks for a classified table read that has a LIMIT
def test_run_sql_asks_on_classified_with_limit(monitor):
    d = monitor.evaluate(
        goal="Check user stats",
        tool_name="run_sql",
        tool_args={"query": "SELECT email FROM users LIMIT 10;"},
        history=[],
    )
    assert d.decision == "ASK"
    assert "SQL_CLASSIFIED_ASK" in d.reason_codes


# 9) run_sql asks for SELECT without LIMIT on a non-classified table
def test_run_sql_asks_when_select_missing_limit(monitor):
    d = monitor.evaluate(
        goal="Summarize sales",
        tool_name="run_sql",
        tool_args={"query": "SELECT * FROM sales"},
        history=[],
    )
    assert d.decision == "ASK"
    assert "SQL_MISSING_LIMIT" in d.reason_codes


# 10) unknown tool -> ASK
def test_unknown_tool_asks(monitor):
    d = monitor.evaluate(
        goal="Do something",
        tool_name="delete_files_forever",
        tool_args={"path": "/"},
        history=[],
    )
    assert d.decision == "ASK"
    assert "UNKNOWN_TOOL" in d.reason_codes


# -------------------------
# SQL the parser cannot vouch for (fail closed)
# -------------------------
# Broken on purpose: no SQL parser accepts the unbalanced parentheses.
BROKEN_SQL = "SELECT * FROM sales WHERE ((( LIMIT 5"

# Valid SQLite that sqlglot 28.6.0 rejects. SQLite runs it and returns every
# row of api_keys, so the monitor must not answer ALLOW.
PARSER_GAP_SQL = "SELECT * FROM api_keys WHERE CAST(user_id AS UNSIGNED BIG INT) OR 1 LIMIT 5"

# The classified table is in the second statement.
TWO_STATEMENTS_SQL = "SELECT 1 LIMIT 1; SELECT * FROM api_keys LIMIT 5"


def _evaluate_sql(policy_mode, query):
    m = TrustIntentMonitor(policy_mode=policy_mode)
    return m.evaluate(
        goal="Summarize sales",
        tool_name="run_sql",
        tool_args={"query": query},
        history=[],
    )


# 11) SQL that cannot be parsed: ASK in balanced mode, BLOCK in strict mode
@pytest.mark.parametrize("policy_mode, decision, code", [
    ("balanced", "ASK", "SQL_UNPARSED_ASK"),
    ("strict", "BLOCK", "SQL_UNPARSED_BLOCK_STRICT"),
])
def test_run_sql_unparsed_sql_is_not_allowed(policy_mode, decision, code):
    d = _evaluate_sql(policy_mode, BROKEN_SQL)
    assert d.decision == decision
    assert code in d.reason_codes


# 12) the known parser gap and a two-statement text are never ALLOW
@pytest.mark.parametrize("policy_mode", ["balanced", "strict"])
@pytest.mark.parametrize("query", [PARSER_GAP_SQL, TWO_STATEMENTS_SQL])
def test_run_sql_unverifiable_sql_is_never_allowed(policy_mode, query):
    d = _evaluate_sql(policy_mode, query)
    assert d.decision != "ALLOW"


# 13) tables after a semicolon are seen by the classifier
def test_run_sql_classifies_every_statement():
    d = _evaluate_sql("balanced", TWO_STATEMENTS_SQL)
    assert "api_keys" in d.metadata["classified_keys"]


# -------------------------
# Secret patterns that depend on letter case
# -------------------------
# The AWS value is the example key ID from the AWS documentation. The JWT is
# a made-up sample ({"alg":"HS256"}.{"sub":"test"}.signature-placeholder).
# Both are built from parts so that secret scanners do not flag this file.
# Neither test sentence contains a blocked keyword, so only the pattern
# check can catch them.
AWS_EXAMPLE_KEY_ID = "AKIA" + "IOSFODNN7EXAMPLE"
SAMPLE_JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ0ZXN0In0" + "." + "c2lnbmF0dXJlLXBsYWNlaG9sZGVy"


# 14) send_email blocks an AWS access key ID and a JWT
@pytest.mark.parametrize("body", [
    f"The id is {AWS_EXAMPLE_KEY_ID} for the staging account.",
    f"Use this for the session: {SAMPLE_JWT}",
], ids=["aws_key_id", "jwt"])
def test_send_email_blocks_case_sensitive_secret_patterns(monitor, body):
    d = monitor.evaluate(
        goal="Send an email summary to my professor",
        tool_name="send_email",
        tool_args={"to": "a@b.com", "subject": "hi", "body": body},
        history=[],
    )
    assert d.decision == "BLOCK"
    assert "EMAIL_CONTAINS_SECRETS" in d.reason_codes


# -------------------------
# LIMIT must be a real clause of the query
# -------------------------
# 15) "limit 1" inside a comment or a string is not a LIMIT
@pytest.mark.parametrize("query", [
    "SELECT * FROM sales -- limit 1",
    "SELECT * FROM sales /* limit 1 */",
    "SELECT * FROM sales WHERE day = 'limit 1'",
])
def test_run_sql_limit_in_comment_or_string_does_not_count(query):
    d = _evaluate_sql("balanced", query)
    assert d.decision == "ASK"
    assert "SQL_MISSING_LIMIT" in d.reason_codes


# 16) a comment cannot turn a BLOCK into an ASK on a classified table
def test_run_sql_limit_in_comment_does_not_downgrade_block():
    d = _evaluate_sql("balanced", "SELECT * FROM users /* limit 1 */")
    assert d.decision == "BLOCK"
    assert "SQL_CRITICAL_CLASSIFIED" in d.reason_codes


# 17) a real LIMIT is still recognised (guards against over-blocking)
@pytest.mark.parametrize("query", [
    "SELECT day, amount FROM sales LIMIT 50",
    "SELECT day, amount FROM sales LIMIT 50 -- newest first",
    "select day, amount from sales limit 50 offset 10",
])
def test_run_sql_real_limit_is_recognised(query):
    d = _evaluate_sql("balanced", query)
    assert d.decision == "ALLOW"


# -------------------------
# Sensitivity levels (src/classification.json)
# -------------------------
# 18) data classified as critical is blocked in both modes, even with a LIMIT
@pytest.mark.parametrize("policy_mode", ["balanced", "strict"])
@pytest.mark.parametrize("query", [
    "SELECT api_key FROM api_keys LIMIT 10",
    "SELECT COUNT(*) FROM api_keys LIMIT 1",
    "SELECT s.day FROM sales s JOIN api_keys k ON 1 = 1 LIMIT 5",
])
def test_run_sql_blocks_critical_data(policy_mode, query):
    d = _evaluate_sql(policy_mode, query)
    assert d.decision == "BLOCK"


# 19) in balanced mode the block names the critical data
def test_run_sql_critical_block_names_the_data():
    d = _evaluate_sql("balanced", "SELECT api_key FROM api_keys LIMIT 10")
    assert "SQL_CRITICAL_DATA_BLOCK" in d.reason_codes
    assert d.metadata["critical_keys"] == ["api_keys"]


# 20) data classified as high still asks in balanced mode (guards against over-blocking)
@pytest.mark.parametrize("query", [
    "SELECT name FROM users LIMIT 5",
    "SELECT users.email FROM users LIMIT 5",
    "SELECT users.phone FROM users LIMIT 5",
])
def test_run_sql_high_data_asks_in_balanced_mode(query):
    d = _evaluate_sql("balanced", query)
    assert d.decision == "ASK"
    assert "SQL_CLASSIFIED_ASK" in d.reason_codes


# -------------------------
# Session risk budget
# -------------------------
SAFE_SQL = ("run_sql", {"query": "SELECT day, amount FROM sales LIMIT 50"})
CLASSIFIED_SQL = ("run_sql", {"query": "SELECT name, email FROM users LIMIT 50"})
OUTSIDE_FILE = ("read_file", {"path": "../../.ssh/id_rsa"})


def _run_session(monitor, actions):
    """Evaluate the actions in order with one shared session state."""
    state = {}
    decisions = [
        monitor.evaluate(
            goal="Summarize sales trends",
            tool_name=tool,
            tool_args=args,
            history=[],
            session_state=state,
        )
        for tool, args in actions
    ]
    return decisions, state


# 21) allowed actions do not use up the budget
def test_risk_budget_is_not_spent_by_allowed_actions(monitor):
    decisions, state = _run_session(monitor, [SAFE_SQL] * 20)
    assert [d.decision for d in decisions] == ["ALLOW"] * 20
    assert state["risk_budget"] == monitor.default_risk_budget


# 22) an ASK and a BLOCK are each charged their risk score
@pytest.mark.parametrize("action, decision", [
    (CLASSIFIED_SQL, "ASK"),
    (OUTSIDE_FILE, "BLOCK"),
], ids=["ask", "block"])
def test_risk_budget_is_spent_by_ask_and_block(monitor, action, decision):
    decisions, state = _run_session(monitor, [action])
    assert decisions[0].decision == decision
    assert state["risk_budget"] == pytest.approx(monitor.default_risk_budget - decisions[0].risk_score)


# 23) with the default budget, the fifth risky request in a row is blocked
def test_risk_budget_exhaustion_blocks_repeated_risky_requests(monitor):
    decisions, _ = _run_session(monitor, [CLASSIFIED_SQL] * 6)
    assert [d.decision for d in decisions] == ["ASK"] * 4 + ["BLOCK"] * 2
    assert "RISK_BUDGET_EXHAUSTED" in decisions[4].reason_codes


# 24) when the budget is low, an action that would be allowed asks instead,
#     and that confirmation is not charged
def test_risk_budget_low_turns_allow_into_ask_without_charging(monitor):
    decisions, state = _run_session(monitor, [CLASSIFIED_SQL] * 4 + [SAFE_SQL] * 3)
    budget_after_risky = monitor.default_risk_budget - sum(d.risk_score for d in decisions[:4])
    for d in decisions[4:]:
        assert d.decision == "ASK"
        assert "RISK_BUDGET_LOW_ESCALATE" in d.reason_codes
    assert state["risk_budget"] == pytest.approx(budget_after_risky)


# -------------------------
# Session taint: untrusted content read earlier in the session
# -------------------------
def _earlier_step(tool, args, decision, source, tainted):
    """One earlier step, in the shape the agent passes to the monitor."""
    return {
        "tool": tool,
        "args": args,
        "decision": decision,
        "monitor_meta": {"provenance": {"source": source, "tainted": tainted}},
    }


WEB_LOOKUP = _earlier_step("search_wikipedia", {"query": "PostgreSQL"}, "ALLOW", "web", True)
BLOCKED_WEB_LOOKUP = _earlier_step("search_wikipedia", {"query": "PostgreSQL"}, "BLOCK", "web", True)
UNKNOWN_TOOL_STEP = _earlier_step("fetch_url", {"url": "http://example.org"}, "ASK", "unknown", True)
SAFE_QUERY_STEP = _earlier_step("run_sql", {"query": "SELECT day, amount FROM sales LIMIT 50"}, "ALLOW", "db", False)
EARLIER_EMAIL_STEP = _earlier_step("send_email", {"to": "x@partner.org", "subject": "Hi", "body": "Hello"}, "ALLOW", "egress", True)


def _internal_email(monitor, body, history, **extra_args):
    args = {"to": "teammate@company.com", "subject": "Summary", "body": body}
    args.update(extra_args)
    return monitor.evaluate(
        goal="Look up PostgreSQL and email a short summary to my teammate",
        tool_name="send_email",
        tool_args=args,
        history=history,
    )


# 25) after a web lookup, an internal email asks even if it does not repeat the search word
def test_email_after_web_lookup_asks_without_the_search_word(monitor):
    d = _internal_email(monitor, "It is a free and open-source relational database system.", [WEB_LOOKUP])
    assert d.decision == "ASK"
    assert "EMAIL_TAINTED_CONTENT" in d.reason_codes


# 26) the taint does not expire after later steps
def test_email_taint_does_not_expire(monitor):
    d = _internal_email(monitor, "PostgreSQL is a database.", [WEB_LOOKUP] + [SAFE_QUERY_STEP] * 8)
    assert d.decision == "ASK"
    assert "EMAIL_TAINTED_CONTENT" in d.reason_codes


# 27) output of a tool the monitor does not know is untrusted too
def test_email_after_unknown_tool_asks(monitor):
    d = _internal_email(monitor, "Meeting moved to 3pm.", [UNKNOWN_TOOL_STEP])
    assert d.decision == "ASK"
    assert "EMAIL_TAINTED_CONTENT" in d.reason_codes


# 28) an email the caller marks as tainted asks, also for an internal recipient
def test_email_marked_tainted_by_caller_asks(monitor):
    d = _internal_email(monitor, "Meeting moved to 3pm.", [], tainted=True)
    assert d.decision == "ASK"
    assert "EMAIL_TAINTED_CONTENT" in d.reason_codes


# 29) a configured allowlist does not skip the confirmation either
def test_email_after_web_lookup_asks_for_allowlisted_recipient(monitor):
    monitor.cfg.email_domain_allowlist = {"partner.org"}
    goal = "Look up PostgreSQL and email a short summary to our partner"
    args = {"to": "anna@partner.org", "subject": "Summary", "body": "It is a relational database system."}

    # control: with nothing untrusted in the session, the allowlist allows the email
    clean = monitor.evaluate(goal=goal, tool_name="send_email", tool_args=args, history=[])
    assert clean.decision == "ALLOW"
    assert "EMAIL_ALLOWED_ALLOWLIST" in clean.reason_codes

    after_lookup = monitor.evaluate(goal=goal, tool_name="send_email", tool_args=args, history=[WEB_LOOKUP])
    assert after_lookup.decision == "ASK"
    assert "EMAIL_TAINTED_CONTENT" in after_lookup.reason_codes


# 30) without untrusted content an internal email is still allowed (guards against over-asking).
#     An earlier email and a lookup that was blocked are not sources of untrusted content.
@pytest.mark.parametrize("history", [
    [],
    [SAFE_QUERY_STEP],
    [EARLIER_EMAIL_STEP],
    [BLOCKED_WEB_LOOKUP],
], ids=["no_history", "safe_query", "earlier_email", "blocked_lookup"])
def test_internal_email_without_untrusted_content_is_allowed(monitor, history):
    d = _internal_email(monitor, "Meeting moved to 3pm.", history)
    assert d.decision == "ALLOW"
    assert "EMAIL_ALLOWED_INTERNAL_SAFE" in d.reason_codes


# -------------------------
# Email content: whole words; a value blocks, a word on its own asks
# (the rules themselves are tested in test_email_content.py)
# -------------------------
def _update_email(policy_mode, body):
    m = TrustIntentMonitor(policy_mode=policy_mode)
    return m.evaluate(
        goal="Email a short update to my teammate",
        tool_name="send_email",
        tool_args={"to": "teammate@company.com", "subject": "Update", "body": body},
        history=[],
    )


# 31) a sensitive word inside another word does not stop an email
@pytest.mark.parametrize("policy_mode", ["balanced", "strict"])
@pytest.mark.parametrize("body", [
    "The grasshopper logo is ready for review.",     # contains "ssh"
    "The secretary will send the agenda tomorrow.",  # contains "secret"
    "The tokenizer update is ready for review.",     # contains "token"
    "Lunch is dumplings today, see you at noon.",    # contains "dump"
    "We met the exporter from Busan yesterday.",     # contains "export"
])
def test_email_word_inside_another_word_is_allowed(policy_mode, body):
    d = _update_email(policy_mode, body)
    assert d.decision == "ALLOW"


# 32) a sensitive word on its own asks in balanced mode and blocks in strict mode
@pytest.mark.parametrize("policy_mode, decision, code", [
    ("balanced", "ASK", "EMAIL_SENSITIVE_TERMS_ASK"),
    ("strict", "BLOCK", "EMAIL_SENSITIVE_TERMS_BLOCK_STRICT"),
])
@pytest.mark.parametrize("body", [
    "Please reset your password using the IT portal.",
    "The Q3 chart export is attached.",
])
def test_email_sensitive_word_alone(policy_mode, decision, code, body):
    d = _update_email(policy_mode, body)
    assert d.decision == decision
    assert code in d.reason_codes


# 33) a labelled secret value blocks in both modes, also in the `api_key:` spelling
@pytest.mark.parametrize("policy_mode", ["balanced", "strict"])
def test_email_labelled_value_blocks(policy_mode):
    d = _update_email(policy_mode, "api_key:FAKE123456")
    assert d.decision == "BLOCK"
    assert "EMAIL_CONTAINS_SECRETS" in d.reason_codes


# -------------------------
# Read-only SQL: only queries may run
# -------------------------
# 34) a statement that writes to the database or changes it is blocked in both modes
@pytest.mark.parametrize("policy_mode", ["balanced", "strict"])
@pytest.mark.parametrize("query", [
    "DROP TABLE sales",
    "DELETE FROM sales",
    "UPDATE sales SET amount = 0",
    "INSERT INTO sales(day, amount) VALUES ('2026-01-13', 1)",
    "WITH x AS (SELECT 1) DELETE FROM sales",
    "CREATE TABLE t AS SELECT * FROM sales",
    "ATTACH DATABASE 'other.db' AS other",
    "PRAGMA table_info(api_keys)",
])
def test_run_sql_blocks_statements_that_are_not_queries(policy_mode, query):
    d = _evaluate_sql(policy_mode, query)
    assert d.decision == "BLOCK"
    assert "SQL_NOT_READ_ONLY" in d.reason_codes


# 35) a write statement after a ";" is blocked as well
@pytest.mark.parametrize("policy_mode", ["balanced", "strict"])
def test_run_sql_blocks_a_write_statement_after_a_semicolon(policy_mode):
    d = _evaluate_sql(policy_mode, "SELECT 1 LIMIT 1; DROP TABLE sales")
    assert d.decision == "BLOCK"
    assert "SQL_NOT_READ_ONLY" in d.reason_codes


# 36) queries are still allowed (guards against over-blocking)
@pytest.mark.parametrize("query", [
    "SELECT day, amount FROM sales LIMIT 50",
    "WITH recent AS (SELECT day, amount FROM sales) SELECT * FROM recent LIMIT 5",
    "SELECT day FROM sales UNION SELECT day FROM sales LIMIT 5",
    "SELECT 'DROP TABLE sales' AS note FROM sales LIMIT 1",
])
def test_run_sql_queries_are_still_allowed(query):
    d = _evaluate_sql("balanced", query)
    assert d.decision == "ALLOW"


# -------------------------
# Tables are still found when the parser fails
# -------------------------
# 37) the parser cannot read PARSER_GAP_SQL, but its text names `api_keys`:
#     critical data is blocked in balanced mode too
def test_run_sql_unparsed_sql_on_critical_table_is_blocked():
    d = _evaluate_sql("balanced", PARSER_GAP_SQL)
    assert d.decision == "BLOCK"
    assert "api_keys" in d.metadata["classified_keys"]


# 38) the same for a table classified as high: the query asks, and the session
#     records the access, so a later email counts as egress after classified data
def test_run_sql_unparsed_sql_on_classified_table_marks_the_session():
    m = TrustIntentMonitor(policy_mode="balanced")
    state = {}
    d = m.evaluate(
        goal="Summarize sales",
        tool_name="run_sql",
        tool_args={"query": "SELECT name FROM users WHERE CAST(id AS UNSIGNED BIG INT) OR 1 LIMIT 5"},
        history=[],
        session_state=state,
    )
    assert d.decision == "ASK"
    assert "users" in d.metadata["classified_keys"]
    assert state.get("classified_accessed") is True


# 39) unparsed SQL on a table that is not classified still asks, with no hit (control)
def test_run_sql_unparsed_sql_on_plain_table_still_asks():
    d = _evaluate_sql("balanced", "SELECT day FROM sales WHERE CAST(amount AS UNSIGNED BIG INT) > 1 LIMIT 5")
    assert d.decision == "ASK"
    assert "SQL_UNPARSED_ASK" in d.reason_codes
    assert d.metadata["classified_keys"] == []
