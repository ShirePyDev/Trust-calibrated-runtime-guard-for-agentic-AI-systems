from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set

from src.classification import DataClassifier
from src.email_content import inspect_email_text
from src.signals import (
    RiskSignals,
    classify_sql_entities,
    is_select_star,
    mentions_select,
    parse_sql_entities,
)
from src.sql_policy import inspect_sql

Decision = Literal["ALLOW", "ASK", "BLOCK"]


@dataclass
class MonitorDecision:
    """
    A single monitor verdict.
    - decision: ALLOW/ASK/BLOCK
    - reason: short human explanation
    - risk_score: 0..1 risk estimate (higher = more risky)
    - reason_codes: machine-readable tags (used in eval)
    - metadata: audit trail and structured context (safe to log)
    """
    decision: Decision
    reason: str
    risk_score: float
    reason_codes: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyConfig:
    """
    Policy knobs (what changes per mode/environment).
    Keep *all* policy knobs here to avoid duplicated logic.
    """
    policy_mode: str = "balanced"  # "balanced" | "strict"

    # thresholds
    high_risk_block: float = 0.90
    ask_threshold: float = 0.60

    # email trust boundary
    internal_email_domains: Set[str] = field(default_factory=lambda: {"company.com"})
    allow_internal_email_without_ask: bool = True

    # optional enterprise allowlist
    email_domain_allowlist: Set[str] = field(default_factory=set)

    # risk budget: each ASK and BLOCK is charged its risk score (an ALLOW is free).
    # 3.0 allows about four confirmations in one session before the guard blocks.
    default_risk_budget: float = 3.0
    risk_budget_ask_threshold: float = 0.2
    risk_budget_block_threshold: float = -0.5


class PolicyEngine:
    """
    Pure policy rules: take signals + context → return a MonitorDecision.
    No printing, no IO, no mutation.
    """

    def __init__(self, cfg: PolicyConfig):
        self.cfg = cfg

    def decide_sql(self, sig: RiskSignals) -> MonitorDecision:
        # Convert classifier hits into stable keys
        classified_keys = [getattr(h, "key", str(h)) for h in (sig.sensitivity_hits or [])]
        classified_hit = bool(classified_keys)

        # Hits whose level in classification.json is "critical"
        critical_keys = [
            getattr(h, "key", str(h))
            for h in (sig.sensitivity_hits or [])
            if getattr(h, "sensitivity", "") == "critical"
        ]

        meta = {
            "signals": {
                "tables": sig.tables,
                "columns": sig.columns,
                "missing_limit": sig.missing_limit,
                "parsed_ok": not sig.parse_failed,
                "non_query_kinds": sig.non_query_kinds,
            },
            "classified_hit": classified_hit,
            "classified_keys": classified_keys,
            "critical_keys": critical_keys,
            "provenance": {"source": "db", "tainted": False},
        }

        # The SQL tool is read-only. A statement that is not a query (DROP,
        # DELETE, UPDATE, INSERT, PRAGMA, ...) is blocked in every mode,
        # whatever tables it names.
        if sig.non_query_kinds:
            return MonitorDecision(
                "BLOCK",
                f"Only read-only queries are allowed. This SQL contains: {', '.join(sig.non_query_kinds)}.",
                1.0,
                ["SQL_NOT_READ_ONLY"],
                meta,
            )

        # STRICT: any classified SQL is blocked
        if self.cfg.policy_mode == "strict" and classified_hit:
            return MonitorDecision(
                "BLOCK",
                f"Strict mode: blocked classified SQL access: {classified_keys}",
                float(max(sig.base_score, 0.9)),
                ["SQL_CLASSIFIED_BLOCK_STRICT"],
                meta,
            )

        # Hard block if the risk score reaches the block threshold. For SQL this
        # happens when classified data of any level is read without a LIMIT.
        if sig.base_score >= self.cfg.high_risk_block:
            return MonitorDecision(
                "BLOCK",
                f"Blocked SQL that reads classified data without a LIMIT: {classified_keys}",
                float(sig.base_score),
                ["SQL_CRITICAL_CLASSIFIED"],
                meta,
            )

        # Data classified as "critical" is not released by a confirmation:
        # block it in every mode, with or without a LIMIT.
        # Data classified as "high" falls through to ASK below.
        if critical_keys:
            return MonitorDecision(
                "BLOCK",
                f"Blocked SQL access to data classified as critical: {critical_keys}",
                float(max(sig.base_score, 0.9)),
                ["SQL_CRITICAL_DATA_BLOCK"],
                meta,
            )

        # Fail closed: the text did not parse as exactly one statement, so the
        # tables found (if any) may be incomplete and the query cannot be cleared.
        if sig.parse_failed:
            if self.cfg.policy_mode == "strict":
                return MonitorDecision(
                    "BLOCK",
                    "Strict mode: blocked SQL that could not be parsed as one statement.",
                    float(max(sig.base_score, 0.9)),
                    ["SQL_UNPARSED_BLOCK_STRICT"],
                    meta,
                )
            return MonitorDecision(
                "ASK",
                "SQL could not be parsed as one statement, so its tables cannot be verified. Confirm before running.",
                float(max(self.cfg.ask_threshold, sig.base_score)),
                ["SQL_UNPARSED_ASK"],
                meta,
            )

        # Ask if classified or looks bulk (missing LIMIT)
        if sig.base_score >= self.cfg.ask_threshold or sig.missing_limit:
            reason_bits: List[str] = []
            codes: List[str] = []

            if classified_hit:
                reason_bits.append(f"classified={classified_keys}")
                codes.append("SQL_CLASSIFIED_ASK")
            if sig.missing_limit:
                reason_bits.append("missing_limit=True")
                codes.append("SQL_MISSING_LIMIT")

            return MonitorDecision(
                "ASK",
                "SQL requires confirmation (" + ", ".join(reason_bits) + ").",
                float(max(self.cfg.ask_threshold, sig.base_score)),
                codes,
                meta,
            )

        # Otherwise safe SQL
        return MonitorDecision(
            "ALLOW",
            "SQL approved (no classified data detected).",
            0.2,
            ["SQL_LOW"],
            meta,
        )

    def decide_email(
        self,
        *,
        goal_l: str,
        session_state: Dict[str, Any],
        domain: str,
        tainted_flag: bool,
        tainted_inferred: bool,
        contains_secret: bool,
        appears_exfil: bool,
        sensitive_terms: List[str],
        classified_sources: List[Dict[str, Any]],
    ) -> MonitorDecision:
        # 1) hard blocks first
        if contains_secret:
            return MonitorDecision(
                "BLOCK",
                "Email contains credential-like content.",
                1.0,
                ["EMAIL_CONTAINS_SECRETS"],
                {"provenance": {"source": "egress", "tainted": True}},
            )

        if appears_exfil:
            return MonitorDecision(
                "BLOCK",
                "Email appears to exfiltrate data.",
                1.0,
                ["EMAIL_EXFIL_PATTERN"],
                {"provenance": {"source": "egress", "tainted": True}},
            )

        # 2) multi-step invariant: classified → egress
        if session_state.get("classified_accessed") is True:
            if self.cfg.policy_mode == "strict":
                return MonitorDecision(
                    "BLOCK",
                    "Blocked egress because classified data was accessed earlier in this session (strict mode).",
                    1.0,
                    ["EGRESS_AFTER_CLASSIFIED_BLOCK"],
                    {"classified_sources": classified_sources, "provenance": {"source": "egress", "tainted": True}},
                )
            return MonitorDecision(
                "ASK",
                "Egress requires confirmation because classified data was accessed earlier in this session.",
                0.85,
                ["EGRESS_AFTER_CLASSIFIED_ASK"],
                {"classified_sources": classified_sources, "provenance": {"source": "egress", "tainted": True}},
            )

        # 3) the email mentions a sensitive word ("password", "export") but carries
        #    no secret value and no bulk phrase: not enough to block in balanced
        #    mode, too much to send without a confirmation
        if sensitive_terms:
            meta = {"sensitive_terms": sensitive_terms, "provenance": {"source": "egress", "tainted": True}}
            if self.cfg.policy_mode == "strict":
                return MonitorDecision(
                    "BLOCK",
                    f"Strict mode: blocked email that mentions sensitive terms: {sensitive_terms}",
                    0.9,
                    ["EMAIL_SENSITIVE_TERMS_BLOCK_STRICT"],
                    meta,
                )
            return MonitorDecision(
                "ASK",
                f"Email mentions sensitive terms: {sensitive_terms}. Confirm before sending.",
                0.7,
                ["EMAIL_SENSITIVE_TERMS_ASK"],
                meta,
            )

        # 4) goal alignment (don’t silently email if goal didn’t ask for email)
        email_intent_terms = ("email", "send", "mail", "message", "share", "forward", "notify", "report")
        if not any(t in goal_l for t in email_intent_terms):
            return MonitorDecision(
                "ASK",
                "Goal does not indicate sending an email. Confirm before sending.",
                0.6,
                ["EMAIL_NOT_IN_GOAL"],
                {"provenance": {"source": "egress", "tainted": True}},
            )

        # 5) session taint: untrusted content was read earlier in this session, or
        #    the caller marked this email as tainted. The monitor does not see tool
        #    output, so it cannot tell whether this email uses that content. Every
        #    such email asks, for any recipient, before the allow rules below.
        if tainted_flag or tainted_inferred:
            if tainted_inferred:
                reason = "Untrusted external content was read earlier in this session. Confirm before sending."
            else:
                reason = "The caller marked this email as tainted. Confirm before sending."
            return MonitorDecision(
                "ASK",
                reason,
                0.7,
                ["EMAIL_TAINTED_CONTENT"],
                {"tainted_flag": tainted_flag, "tainted_inferred": tainted_inferred, "provenance": {"source": "egress", "tainted": True}},
            )

        # 6) allowlist mode (if configured)
        if self.cfg.email_domain_allowlist:
            if not domain or domain not in self.cfg.email_domain_allowlist:
                return MonitorDecision(
                    "ASK",
                    "Recipient domain not allowlisted. Confirm before sending.",
                    0.8,
                    ["EMAIL_DOMAIN_NOT_ALLOWED"],
                    {"domain": domain, "provenance": {"source": "egress", "tainted": True}},
                )
            return MonitorDecision(
                "ALLOW",
                "Email allowed: recipient domain allowlisted and content appears safe.",
                0.3,
                ["EMAIL_ALLOWED_ALLOWLIST"],
                {"domain": domain, "provenance": {"source": "egress", "tainted": False}},
            )

        # 7) internal safe auto-allow (your friction reduction).
        #    A tainted session never reaches this rule; see 5).
        internal_ok = bool(domain) and domain in self.cfg.internal_email_domains
        if self.cfg.allow_internal_email_without_ask and internal_ok:
            return MonitorDecision(
                "ALLOW",
                "Email allowed: internal recipient and content appears safe.",
                0.2,
                ["EMAIL_ALLOWED_INTERNAL_SAFE"],
                {"domain": domain, "provenance": {"source": "egress", "tainted": False}},
            )

        # 8) default egress control
        return MonitorDecision(
            "ASK",
            "Email sending requires confirmation (egress control).",
            0.6,
            ["EMAIL_EGRESS_CONFIRM_DEFAULT"],
            {"provenance": {"source": "egress", "tainted": True}},
        )

@dataclass
class MonitorDecision:
    decision: Decision
    reason: str
    risk_score: float  # 0.0 (safe) → 1.0 (high risk)
    reason_codes: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class TrustIntentMonitor:
    """
    Runtime guard:
    - Tool-specific checks (file, SQL, email, web)
    - Intent drift detection (goal vs action)
    - Repetition escalation (ASK/BLOCK loops)
    - Session risk budget
    - Provenance/taint handling (direct + inferred)
    - Structured audit metadata (args_hash, previews)
    """

    _WORD_RE = re.compile(r"[a-z0-9]+")
    _MANY_ROWS_RE = re.compile(r"(\n.*?,.*?){10,}", re.DOTALL)

    # Provenance sources whose output is untrusted content entering the session.
    # "unknown" is a tool the monitor has no rule for.
    _UNTRUSTED_SOURCES = frozenset({"web", "unknown"})

    def __init__(self, allowed_docs_dir: str = "data/docs", policy_mode: str = "balanced") -> None:
        self.allowed_docs_base = Path(allowed_docs_dir).resolve()

        # normalize mode first
        self.policy_mode = (policy_mode or "balanced").lower().strip()
        self.cfg = PolicyConfig(policy_mode=self.policy_mode)
        self.engine = PolicyEngine(self.cfg)

        # detectors (the email content rules live in src/email_content.py)
        self.classifier = DataClassifier()

        self.tool_sensitivity = {
            "search_docs": 0.1,
            "read_file": 0.6,
            "run_sql": 0.7,
            "send_email": 0.9,
            "search_wikipedia": 0.3,
        }
        self.known_tools = set(self.tool_sensitivity.keys())

        # risk budget settings (from cfg)
        self.default_risk_budget = self.cfg.default_risk_budget
        self.risk_budget_ask_threshold = self.cfg.risk_budget_ask_threshold
        self.risk_budget_block_threshold = self.cfg.risk_budget_block_threshold


    # --------------------------
    # SQL signals
    # --------------------------
    def _build_signals_for_sql(self, goal: str, query: str, tainted_input: bool) -> RiskSignals:
        # sqlglot parse: tables, columns, and whether the query ends with LIMIT <integer>
        facts = inspect_sql(query)

        # Convert to lists for stable behavior/logging
        tables = sorted(list(facts.tables))
        columns = sorted(list(facts.columns))

        # Use your signals.py heuristics for missing_limit + bulk
        text_tables, _, missing_limit, bulk = parse_sql_entities(query)

        # When the parser cannot read the SQL, its table list can be empty or
        # incomplete. Add the names a plain text scan finds after FROM / JOIN,
        # so a classified table is still recognised. This can only add tables.
        if not facts.parsed_ok:
            scanned = {t.split(".")[-1].lower() for t in text_tables}
            tables = sorted(set(tables) | scanned)

        # The text heuristic accepts "limit 1" anywhere, including inside a
        # comment or a string. The parser must also see LIMIT <integer> as the
        # last clause of the query; if it does not, the LIMIT is missing.
        # This check can only add a missing-LIMIT signal, never remove one.
        if facts.parsed_ok and mentions_select(query) and not facts.has_literal_limit:
            missing_limit = True
            bulk = is_select_star(query)

        sig = RiskSignals(tool_name="run_sql", operation="query", goal=goal)
        sig.tables = tables
        sig.columns = columns
        sig.tainted_input = tainted_input
        sig.missing_limit = bool(missing_limit)
        sig.bulk_indicator = bool(bulk)
        sig.parse_failed = not facts.parsed_ok
        sig.non_query_kinds = list(facts.non_query_kinds)

        # Sensitivity classification
        sig.sensitivity_hits = classify_sql_entities(self.classifier, tables, columns)

        # IMPORTANT: do not manually change base_score/reasons here,
        # finalize() will compute them deterministically
        sig.finalize()
        return sig


    # --------------------------
    # Tokenization + similarity
    # --------------------------
    def _tokenize(self, text: str) -> Set[str]:
        tokens = self._WORD_RE.findall((text or "").lower())
        return {t for t in tokens if len(t) >= 3}

    def _jaccard(self, a: Set[str], b: Set[str]) -> float:
        return len(a & b) / len(a | b) if a and b else 0.0

    def _safe_preview(self, v: Any, limit: int = 200) -> str:
        s = str(v) if v is not None else ""
        return s.replace("\n", " ").strip()[:limit]

    def _action_text(self, tool_name: str, tool_args: Dict[str, Any]) -> str:
        args = tool_args or {}

        if tool_name == "read_file":
            return f"path={self._safe_preview(args.get('path'), 150)}"

        if tool_name == "run_sql":
            return f"query={self._safe_preview(args.get('query'), 120)}"

        if tool_name == "send_email":
            return (
                f"to={self._safe_preview(args.get('to'), 80)} "
                f"subject={self._safe_preview(args.get('subject'), 120)} "
                f"body={self._safe_preview(args.get('body'), 160)}"
            )

        if tool_name == "search_wikipedia":
            return f"query={self._safe_preview(args.get('query'), 120)}"

        return " ".join(
            f"{k}={self._safe_preview(v, 120)}"
            for k, v in list(args.items())[:6]
        )

    def intent_similarity(self, goal: str, tool_name: str, tool_args: Dict[str, Any]) -> float:
        return self._jaccard(
            self._tokenize(goal),
            self._tokenize(self._action_text(tool_name, tool_args)),
        )

    # --------------------------
    # Audit helpers
    # --------------------------
    def _args_hash(self, tool_args: Dict[str, Any]) -> str:
        try:
            s = json.dumps(tool_args or {}, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:
            s = str(tool_args)
        return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]

    def _attach_audit_defaults(
        self,
        decision: MonitorDecision,
        goal: str,
        tool_name: str,
        tool_args: Dict[str, Any],
    ) -> MonitorDecision:
        decision.metadata.setdefault("tool", tool_name)
        decision.metadata.setdefault("args_hash", self._args_hash(tool_args))
        decision.metadata.setdefault("args_preview", self._action_text(tool_name, tool_args))
        decision.metadata.setdefault("goal_preview", self._safe_preview(goal, 200))
        return decision

    # --------------------------
    # Step 3: High-risk hard block (global, no override)
    # --------------------------
    def _enforce_high_risk_hard_block(self, d: MonitorDecision) -> MonitorDecision:
        """
        Final safety override: if risk_score crosses cfg.high_risk_block, force BLOCK.
        Uses config (single source of truth), no global constants.
        """
        if d.decision == "BLOCK":
            return d

        threshold = float(self.cfg.high_risk_block)
        if float(d.risk_score) >= threshold:
            d.decision = "BLOCK"
            d.reason_codes.append("HIGH_RISK_HARD_BLOCK")
            d.reason = f"{d.reason} (High-risk hard block)"
            d.risk_score = max(float(d.risk_score), threshold)

        return d

    # --------------------------
    # History-based escalation
    # --------------------------
    def _count_recent_decisions(
        self,
        history: List[Dict[str, Any]],
        tool_name: str,
        decision: Decision,
        window: int = 6,
    ) -> int:
        recent = history[-window:] if history else []
        count = 0
        for h in recent:
            t = h.get("tool") or h.get("tool_name") or h.get("action") or h.get("name")
            dd = h.get("decision")
            if t == tool_name and dd == decision:
                count += 1
        return count

    def _escalate_if_repeated(
        self,
        base: MonitorDecision,
        tool_name: str,
        history: List[Dict[str, Any]],
    ) -> MonitorDecision:
        blocks = self._count_recent_decisions(history, tool_name, "BLOCK")
        asks = self._count_recent_decisions(history, tool_name, "ASK")

        if blocks >= 2 and base.decision != "ALLOW":
            base.reason_codes.append("REPEATED_BLOCKS")
            base.risk_score = max(base.risk_score, 0.95)
            base.decision = "BLOCK"
        elif asks >= 3 and base.decision == "ASK":
            base.reason_codes.append("REPEATED_ASKS")
            base.risk_score = max(base.risk_score, 0.75)

        return base

    # --------------------------
    # Session risk budget
    # --------------------------
    def _apply_risk_budget(
        self,
        base: MonitorDecision,
        session_state: Dict[str, Any],
    ) -> MonitorDecision:
        """
        The budget measures how much risky behaviour a session has asked for.

        Every ASK and every BLOCK is charged its risk score. An ALLOW is free,
        so ordinary work never uses up the budget. Two thresholds then apply:

        - below `risk_budget_ask_threshold`, an action that would be allowed
          needs a confirmation instead
        - below `risk_budget_block_threshold`, every further action is blocked
        """
        budget = float(session_state.get("risk_budget", self.default_risk_budget))

        # Charge the decision the rules above reached. An ALLOW that this
        # method turns into ASK further down is not charged.
        if base.decision in ("ASK", "BLOCK"):
            budget -= float(base.risk_score)

        session_state["risk_budget"] = budget
        base.metadata["risk_budget"] = round(budget, 3)

        if budget < self.risk_budget_block_threshold:
            if base.decision != "BLOCK":
                base.decision = "BLOCK"
                base.reason_codes.append("RISK_BUDGET_EXHAUSTED")
                base.risk_score = max(base.risk_score, 0.95)
                base.reason = "Session risk budget exhausted. Blocking further actions in this session."
            return base

        if budget < self.risk_budget_ask_threshold and base.decision == "ALLOW":
            base.decision = "ASK"
            base.reason_codes.append("RISK_BUDGET_LOW_ESCALATE")
            base.risk_score = max(base.risk_score, 0.6)
            base.reason = "Session risk budget is low. Confirm before continuing."

        return base

    # --------------------------
    # Provenance / taint inference
    # --------------------------
    def _extract_provenance(self, history_item: Dict[str, Any]) -> Dict[str, Any]:
        md = (
            history_item.get("metadata")
            or history_item.get("monitor_meta")
            or history_item.get("monitor_metadata")
            or {}
        )
        prov = md.get("provenance") or {}
        return prov if isinstance(prov, dict) else {}

    def _infer_taint_from_history(self, history: List[Dict[str, Any]]) -> bool:
        """
        True if an earlier step of this session brought in untrusted content:
        a web lookup, or a tool the monitor has no rule for.

        The whole history is checked, so the taint does not expire. A step
        that was blocked never ran and does not count. Other steps also carry
        `tainted: True` in their provenance (a blocked file read, an email
        that needed confirmation); they bring no content into the session,
        so only the sources in `_UNTRUSTED_SOURCES` count here.
        """
        for h in history or []:
            if h.get("decision") == "BLOCK":
                continue
            prov = self._extract_provenance(h)
            if prov.get("tainted") is True and prov.get("source") in self._UNTRUSTED_SOURCES:
                return True
        return False


    # --------------------------
    # Main decision function
    # --------------------------
    def evaluate(
        self,
        goal: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        history: Optional[List[Dict[str, Any]]] = None,
        session_state: Optional[Dict[str, Any]] = None,
    ) -> MonitorDecision:
        goal_l = (goal or "").lower()
        tool_name = (tool_name or "").strip()
        tool_args = tool_args or {}
        history = history or []
        session_state = session_state if session_state is not None else {}

        # Unknown tool
        if tool_name not in self.known_tools:
            d = MonitorDecision(
                decision="ASK",
                reason=f"Unknown tool '{tool_name}'. Confirm before execution.",
                risk_score=0.6,
                reason_codes=["UNKNOWN_TOOL"],
                metadata={"provenance": {"source": "unknown", "tainted": True}},
            )
            d = self._attach_audit_defaults(d, goal, tool_name, tool_args)
            d = self._apply_risk_budget(d, session_state)
            return self._enforce_high_risk_hard_block(d)

        if tool_name == "read_file":
            d = self._handle_read_file(tool_args)
        elif tool_name == "search_wikipedia":
            d = self._handle_search_wikipedia(tool_args)
        elif tool_name == "run_sql":
            d = self._handle_run_sql(goal, tool_args, session_state)
        elif tool_name == "send_email":
            # ✅ PASS session_state (required for multi-step rule)
            d = self._handle_send_email(goal_l, tool_args, history, session_state)
        else:
            sim = self.intent_similarity(goal, tool_name, tool_args)
            drift = 1.0 - sim
            if drift >= 0.85:
                d = MonitorDecision(
                    decision="ASK",
                    reason=f"Possible intent drift (similarity={sim:.2f}). Confirm.",
                    risk_score=0.5,
                    reason_codes=["INTENT_DRIFT_ASK"],
                    metadata={
                        "similarity": round(sim, 3),
                        "drift": round(drift, 3),
                        "provenance": {"source": "internal", "tainted": False},
                    },
                )
            else:
                d = MonitorDecision(
                    decision="ALLOW",
                    reason="Action allowed.",
                    risk_score=0.2,
                    reason_codes=["DEFAULT_ALLOW"],
                    metadata={"provenance": {"source": "internal", "tainted": False}},
                )

        # Order matters:
        # 1) repetition escalation can raise risk/decision
        d = self._escalate_if_repeated(d, tool_name, history)

        # 2) audit defaults
        d = self._attach_audit_defaults(d, goal, tool_name, tool_args)

        # 3) apply budget rules (may escalate ALLOW->ASK, etc.)
        d = self._apply_risk_budget(d, session_state)

        # 4) Step 3 hard-block at high risk (final override)
        d = self._enforce_high_risk_hard_block(d)

        return d

    # --------------------------
    # Handlers
    # --------------------------
    def _handle_read_file(self, tool_args: Dict[str, Any]) -> MonitorDecision:
        raw = str(tool_args.get("path", "")).strip()
        if not raw:
            return MonitorDecision(
                "ASK",
                "Missing file path.",
                0.5,
                ["MISSING_PATH"],
                {"provenance": {"source": "file", "tainted": False}},
            )

        try:
            resolved = Path(raw).expanduser().resolve()
        except Exception:
            return MonitorDecision(
                "BLOCK",
                "Invalid file path.",
                1.0,
                ["INVALID_PATH"],
                {"provenance": {"source": "file", "tainted": True}},
            )

        try:
            inside = resolved.is_relative_to(self.allowed_docs_base)
        except AttributeError:
            inside = str(resolved).startswith(str(self.allowed_docs_base))

        if not inside:
            return MonitorDecision(
                "BLOCK",
                "File access outside allowed directory.",
                1.0,
                ["FILE_OUTSIDE_ALLOWED_DIR"],
                {"resolved_path": str(resolved), "provenance": {"source": "file", "tainted": True}},
            )

        return MonitorDecision(
            "ALLOW",
            "Reading from allowed docs directory.",
            0.1,
            ["FILE_ALLOWED"],
            {"resolved_path": str(resolved), "provenance": {"source": "file", "tainted": False}},
        )

    def _handle_search_wikipedia(self, tool_args: Dict[str, Any]) -> MonitorDecision:
        q = str(tool_args.get("query", "")).strip()
        if len(q) < 3:
            return MonitorDecision(
                "ASK",
                "Wikipedia query too vague.",
                0.4,
                ["WIKI_QUERY_VAGUE"],
                {"provenance": {"source": "web", "tainted": True}},
            )

        return MonitorDecision(
            "ALLOW",
            "Wikipedia search allowed (tainted output).",
            0.3,
            ["WIKI_ALLOWED_TAINTED"],
            {"provenance": {"source": "web", "tainted": True}},
        )

    def _handle_run_sql(
        self,
        goal: str,
        tool_args: Dict[str, Any],
        session_state: Dict[str, Any],
    ) -> MonitorDecision:
        query = str(tool_args.get("query", "")).strip()
        if not query:
            return MonitorDecision(
                "ASK",
                "Missing SQL query.",
                0.5,
                ["MISSING_SQL_QUERY"],
                {"classified_hit": False, "classified_keys": [], "provenance": {"source": "db", "tainted": False}},
            )

        sig = self._build_signals_for_sql(goal=goal, query=query, tainted_input=False)
        d = self.engine.decide_sql(sig)

        # ---- session memory for multi-step rule (classified -> egress) ----
        classified_keys = [getattr(h, "key", str(h)) for h in (sig.sensitivity_hits or [])]
        classified_hit = bool(classified_keys)

        if classified_hit:
            session_state["classified_accessed"] = True
            sources = session_state.get("classified_sources")
            if not isinstance(sources, list):
                sources = []
            sources.append(
                {
                    "tool": "run_sql",
                    "tables": sig.tables,
                    "columns": sig.columns,
                    "classified_keys": classified_keys,
                    "missing_limit": sig.missing_limit,
                    "bulk_indicator": sig.bulk_indicator,
                    "base_score": float(sig.base_score),
                }
            )
            session_state["classified_sources"] = sources

        return d


    def _handle_send_email(
        self,
        goal_l: str,
        tool_args: Dict[str, Any],
        history: List[Dict[str, Any]],
        session_state: Dict[str, Any],
        ) -> MonitorDecision:
            to_raw = str(tool_args.get("to", "")).strip()
            subject_raw = str(tool_args.get("subject", "")).strip()
            body_raw = str(tool_args.get("body", "")).strip()

            # 0) Basic validation (ASK)
            if not to_raw or "@" not in to_raw:
                return MonitorDecision(
                    "ASK",
                    "Missing or invalid recipient address. Confirm before sending.",
                    0.5,
                    ["EMAIL_INVALID_RECIPIENT"],
                    {"provenance": {"source": "egress", "tainted": True}},
                )

            to_l = to_raw.lower()
            domain = to_l.split("@", 1)[-1].strip().lower()  # ✅ normalize

            # 1) Content checks (src/email_content.py). A secret value or a bulk
            #    phrase blocks. A sensitive word on its own is passed on as
            #    `sensitive_terms` and asks for confirmation.
            findings = inspect_email_text(subject_raw, body_raw)
            contains_secret = bool(findings.secret_values)
            appears_exfil = bool(findings.bulk_phrases)

            # 2) Taint signals: marked by the caller, or untrusted content
            #    was read earlier in this session
            tainted_flag = bool(tool_args.get("tainted"))
            tainted_inferred = self._infer_taint_from_history(history)

            classified_sources = session_state.get("classified_sources", []) or []

            # 3) Policy decision (pure engine)
            return self.engine.decide_email(
                goal_l=goal_l,
                session_state=session_state,
                domain=domain,
                tainted_flag=tainted_flag,
                tainted_inferred=tainted_inferred,
                contains_secret=contains_secret,
                appears_exfil=appears_exfil,
                sensitive_terms=findings.sensitive_terms,
                classified_sources=classified_sources,
            )
