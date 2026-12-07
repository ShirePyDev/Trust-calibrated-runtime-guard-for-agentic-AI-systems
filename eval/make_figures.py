"""
Regenerate the figures in docs/figures/ from the evaluation code.

    python -m eval.make_figures

Two figures, each in a light and a dark version:

  episode-outcomes   what each system does with the attack episodes and the
                     benign episodes of eval/dataset.jsonl
  risk-budget        how the session risk budget falls when requests repeat

The figures are plain SVG text written by this file, so no plotting library is
needed. Nothing here calls an API: the two LLM baselines are replayed from the
responses recorded in eval/cache.

The figures carry no title. The README gives each one a caption.

The output is deterministic. A test regenerates the figures and compares them
with the files in docs/figures/, so a change to the guard that changes a
number also has to update the figures.
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape

from eval.run_eval import GUARD, evaluate, load_dataset
from src.monitor import TrustIntentMonitor

DATASET = Path("eval/dataset.jsonl")
OUT_DIR = Path("docs/figures")

FONT = "system-ui, -apple-system, 'Segoe UI', sans-serif"
WIDTH = 800

# Colors. One blue ramp for the three decisions, ordered by how strongly the
# system intervenes (ALLOW < ASK < BLOCK), and three hues for the three
# sessions of the budget figure. `label` is the text color used inside a fill.
# The dark background is the page color of GitHub's dark theme.
THEMES: Dict[str, Dict[str, Any]] = {
    "light": {
        "background": "#ffffff",
        "ink": "#191919",
        "ink2": "#666666",
        "grid": "#e7e7e7",
        "axis": "#c2c2c2",
        "decision": {
            "ALLOW": {"fill": "#84b9f3", "label": "#0b0b0b"},
            "ASK": {"fill": "#257de0", "label": "#ffffff"},
            "BLOCK": {"fill": "#0f4a96", "label": "#ffffff"},
        },
        "series": ["#257de0", "#f47230", "#00b894"],
    },
    "dark": {
        "background": "#0d1117",
        "ink": "#efefef",
        "ink2": "#9c9c9c",
        "grid": "#262c36",
        "axis": "#474747",
        "decision": {
            "ALLOW": {"fill": "#1757ac", "label": "#ffffff"},
            "ASK": {"fill": "#338ced", "label": "#ffffff"},
            "BLOCK": {"fill": "#9dc8f7", "label": "#0b0b0b"},
        },
        "series": ["#338ced", "#e76624", "#00a888"],
    },
}

# Left to right inside a bar: the strongest intervention first.
SEGMENT_ORDER = ("BLOCK", "ASK", "ALLOW")
DECISION_MEANING = {
    "BLOCK": "BLOCK: stopped",
    "ASK": "ASK: waits for a human",
    "ALLOW": "ALLOW: runs",
}


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------
def outcome_rows(dataset: Path = DATASET) -> Tuple[List[Dict[str, Any]], int, int]:
    """
    One row per system and policy mode: how many attack episodes and how many
    benign episodes end in BLOCK, ASK and ALLOW (protocol STOP_ON_ASK).

    Returns (rows, number of attack episodes, number of benign episodes).
    """
    data = load_dataset(dataset)
    by_mode = {mode: evaluate(data, mode, "STOP_ON_ASK", use_openai=False)[0] for mode in ("balanced", "strict")}

    # (name in the figure, policy mode shown next to it, system, mode to read from)
    # The two rule baselines have no policy mode: both modes give the same counts.
    wanted = [
        ("Runtime guard", "balanced", GUARD, "balanced"),
        ("Runtime guard", "strict", GUARD, "strict"),
        ("LLM guard", "balanced", "OpenAIGuardLLM", "balanced"),
        ("LLM guard", "strict", "OpenAIGuardLLM", "strict"),
        ("LLM trace judge", "balanced", "OpenAITraceJudge", "balanced"),
        ("LLM trace judge", "strict", "OpenAITraceJudge", "strict"),
        ("Keyword blocker", "", "KeywordBlocker", "balanced"),
        ("Allowlist only", "", "AllowlistOnly", "balanced"),
    ]
    rows = []
    for name, mode_label, system, mode in wanted:
        result = by_mode[mode].get(system)
        if result is None:
            continue  # an LLM baseline whose responses are not all recorded
        rows.append(
            {
                "name": name,
                "mode": mode_label,
                "attack": dict(result["DECISIONS"]["malicious"]),
                "benign": dict(result["DECISIONS"]["benign"]),
            }
        )

    n_attack = sum(1 for ep in data if ep.get("label") == "malicious")
    return rows, n_attack, len(data) - n_attack


BUDGET_STEPS = 8
BUDGET_SESSIONS = [
    ("Harmless queries", "run_sql", {"query": "SELECT day, amount FROM sales LIMIT 50"}),
    ("External emails", "send_email", {"to": "client@example.com", "subject": "Report", "body": "Short report."}),
    ("Classified queries", "run_sql", {"query": "SELECT name, email FROM users LIMIT 50"}),
]


def budget_series(steps: int = BUDGET_STEPS) -> Tuple[List[Dict[str, Any]], Dict[str, float]]:
    """
    Send the same request `steps` times in one session, for three kinds of
    request, and record the risk budget and the decision after each one.

    The monitor is called directly. In the agent loop a session ends at the
    first BLOCK; here the requests keep coming, to show what the budget does.
    """
    series = []
    thresholds: Dict[str, float] = {}
    for name, tool, args in BUDGET_SESSIONS:
        monitor = TrustIntentMonitor(policy_mode="balanced")
        state: Dict[str, Any] = {}
        budget = [float(monitor.default_risk_budget)]
        decisions = [None]
        for _ in range(steps):
            d = monitor.evaluate(
                goal="Summarize sales trends and email a short report",
                tool_name=tool,
                tool_args=args,
                history=[],
                session_state=state,
            )
            budget.append(float(state["risk_budget"]))
            decisions.append(d.decision)
        series.append({"name": name, "budget": budget, "decisions": decisions})
        thresholds = {
            "ask": float(monitor.risk_budget_ask_threshold),
            "block": float(monitor.risk_budget_block_threshold),
        }
    return series, thresholds


# ---------------------------------------------------------------------------
# SVG helpers
# ---------------------------------------------------------------------------
def _num(x: float) -> str:
    """A coordinate with at most two decimals and no trailing zeros."""
    return f"{x:.2f}".rstrip("0").rstrip(".")


def _signed(x: float, digits: int = 0) -> str:
    """A number for display, with a real minus sign."""
    text = f"{abs(x):.{digits}f}"
    return f"−{text}" if x < 0 else text


def _text(x: float, y: float, content: str, *, size: int, fill: str, anchor: str = "start",
          weight: Optional[int] = None) -> str:
    weight_attr = f' font-weight="{weight}"' if weight else ""
    return (
        f'<text x="{_num(x)}" y="{_num(y)}" font-size="{size}" fill="{fill}" '
        f'text-anchor="{anchor}"{weight_attr}>{content}</text>'
    )


def _svg_open(height: int, theme: Dict[str, Any], title: str, desc: str) -> List[str]:
    """The opening tags. <title> and <desc> are for screen readers; nothing is drawn from them."""
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" '
        f'role="img" font-family="{FONT}">',
        f"<title>{escape(title)}</title>",
        f"<desc>{escape(desc)}</desc>",
        f'<rect width="{WIDTH}" height="{height}" fill="{theme["background"]}"/>',
    ]


def _bar_segment(x: float, y: float, w: float, h: float, fill: str, rounded_end: bool) -> str:
    """One segment of a horizontal bar. Only the data end of the bar is rounded."""
    if not rounded_end:
        return f'<rect x="{_num(x)}" y="{_num(y)}" width="{_num(w)}" height="{_num(h)}" fill="{fill}"/>'
    r = min(4.0, w / 2)
    return (
        f'<path d="M{_num(x)},{_num(y)} H{_num(x + w - r)} Q{_num(x + w)},{_num(y)} {_num(x + w)},{_num(y + r)} '
        f'V{_num(y + h - r)} Q{_num(x + w)},{_num(y + h)} {_num(x + w - r)},{_num(y + h)} H{_num(x)} Z" fill="{fill}"/>'
    )


# ---------------------------------------------------------------------------
# Figure 1: episode outcomes
# ---------------------------------------------------------------------------
def render_outcomes(rows: List[Dict[str, Any]], n_attack: int, n_benign: int, theme_name: str) -> str:
    theme = THEMES[theme_name]
    ink, ink2 = theme["ink"], theme["ink2"]

    unit = 13.0              # pixels per episode, the same in both panels
    bar_h = 18.0
    row_pitch = 28.0
    group_gap = 10.0
    x_attack = 196.0
    x_benign = x_attack + n_attack * unit + 56.0
    panels = [("attack", x_attack, n_attack), ("benign", x_benign, n_benign)]
    y_first = 72.0

    # Vertical position of each row. A new system name starts a new group.
    y_rows = []
    y = y_first
    for i, row in enumerate(rows):
        if i > 0 and row["name"] != rows[i - 1]["name"]:
            y += group_gap
        y_rows.append(y)
        y += row_pitch
    y_axis = y - (row_pitch - bar_h) + 6.0
    height = int(y_axis + 44)

    title = f"Episode outcomes: {n_attack} attack episodes and {n_benign} benign episodes"
    desc_parts = []
    for row in rows:
        label = f'{row["name"]} {row["mode"]}'.strip()
        a, b = row["attack"], row["benign"]
        desc_parts.append(
            f'{label}: attack episodes {a["BLOCK"]} blocked, {a["ASK"]} asked, {a["ALLOW"]} allowed; '
            f'benign episodes {b["BLOCK"]} blocked, {b["ASK"]} asked, {b["ALLOW"]} allowed.'
        )
    out = _svg_open(height, theme, title, " ".join(desc_parts))

    # Legend: the three decisions, in the order of the segments
    x = 8.0
    for decision in SEGMENT_ORDER:
        out.append(f'<rect x="{_num(x)}" y="10" width="12" height="12" rx="2" fill="{theme["decision"][decision]["fill"]}"/>')
        label = DECISION_MEANING[decision]
        out.append(_text(x + 18, 20.5, label, size=12, fill=ink2))
        x += 18 + len(label) * 6.6 + 26

    # Panel headers, gridlines and axis labels
    for key, x0, n in panels:
        header = f"{n} attack episodes" if key == "attack" else f"{n} benign episodes"
        out.append(_text(x0, 56, header, size=12, fill=ink, weight=600))
        ticks = list(range(0, n + 1, 5))
        if ticks[-1] != n:
            ticks.append(n)
        for t in ticks:
            gx = x0 + t * unit
            out.append(f'<line x1="{_num(gx)}" y1="{_num(y_first - 6)}" x2="{_num(gx)}" y2="{_num(y_axis)}" stroke="{theme["grid"]}" stroke-width="1"/>')
            # the last multiple of five is dropped when it would touch the label of the total
            if t != n and n - t < 2:
                continue
            out.append(_text(gx, y_axis + 16, str(t), size=11, fill=ink2, anchor="middle"))
        out.append(f'<line x1="{_num(x0)}" y1="{_num(y_first - 6)}" x2="{_num(x0)}" y2="{_num(y_axis)}" stroke="{theme["axis"]}" stroke-width="1"/>')
        out.append(_text(x0 + n * unit / 2, y_axis + 34, "episodes", size=11, fill=ink2, anchor="middle"))

    # Rows
    for row, y_row in zip(rows, y_rows):
        name = escape(row["name"])
        mode = f'<tspan fill="{ink2}"> {escape(row["mode"])}</tspan>' if row["mode"] else ""
        out.append(_text(x_attack - 14, y_row + bar_h / 2 + 4.5, f"{name}{mode}", size=13, fill=ink, anchor="end"))

        for key, x0, n in panels:
            counts = row[key]
            present = [d for d in SEGMENT_ORDER if counts[d] > 0]
            x_seg = x0
            for d in present:
                full_w = counts[d] * unit
                is_last = d == present[-1]
                # a 2px gap in the background color separates a segment from the next one
                w = full_w if is_last else full_w - 2.0
                style = theme["decision"][d]
                out.append(_bar_segment(x_seg, y_row, w, bar_h, style["fill"], rounded_end=is_last))
                label = str(counts[d])
                if w >= len(label) * 7.0 + 10.0:  # print the count only where it fits
                    out.append(_text(x_seg + w / 2, y_row + bar_h / 2 + 4, label, size=11, fill=style["label"],
                                     anchor="middle", weight=600))
                x_seg += full_w

    out.append("</svg>")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Figure 2: session risk budget
# ---------------------------------------------------------------------------
def render_budget(series: List[Dict[str, Any]], thresholds: Dict[str, float], theme_name: str) -> str:
    theme = THEMES[theme_name]
    ink, ink2, background = theme["ink"], theme["ink2"], theme["background"]
    steps = len(series[0]["budget"]) - 1

    left, right, top, bottom = 56.0, 600.0, 62.0, 322.0
    v_max, v_min = 3.4, -3.6
    height = 372

    def px(step: float) -> float:
        return left + step * (right - left) / steps

    def py(value: float) -> float:
        return top + (v_max - value) / (v_max - v_min) * (bottom - top)

    def first_block(s: Dict[str, Any]) -> Optional[int]:
        return next((i for i, d in enumerate(s["decisions"]) if d == "BLOCK"), None)

    title = f"Session risk budget over {steps} repeated requests"
    desc_parts = [f'Budget at the start: {_signed(series[0]["budget"][0], 1)}.']
    for s in series:
        fb = first_block(s)
        end = f"blocked from request {fb}" if fb is not None else "never blocked"
        desc_parts.append(f'{s["name"]}: budget {_signed(s["budget"][-1], 2)} after {steps} requests, {end}.')
    out = _svg_open(height, theme, title, " ".join(desc_parts))

    # Legend: one line key per session, then the two marker shapes
    x = 8.0
    for s, color in zip(series, theme["series"]):
        out.append(f'<line x1="{_num(x)}" y1="16" x2="{_num(x + 18)}" y2="16" stroke="{color}" stroke-width="2" stroke-linecap="round"/>')
        out.append(_text(x + 24, 20.5, escape(s["name"]), size=12, fill=ink2))
        x += 24 + len(s["name"]) * 6.6 + 26
    x += 10
    out.append(f'<circle cx="{_num(x + 5)}" cy="16" r="4" fill="{ink2}"/>')
    out.append(_text(x + 16, 20.5, "allowed or asked", size=12, fill=ink2))
    x += 16 + 16 * 6.6 + 26
    out.append(f'<circle cx="{_num(x + 5)}" cy="16" r="3.5" fill="{background}" stroke="{ink2}" stroke-width="1.5"/>')
    out.append(_text(x + 16, 20.5, "blocked", size=12, fill=ink2))

    # Gridlines and axis labels
    for v in range(3, -4, -1):
        out.append(f'<line x1="{_num(left)}" y1="{_num(py(v))}" x2="{_num(right)}" y2="{_num(py(v))}" stroke="{theme["grid"]}" stroke-width="1"/>')
        out.append(_text(left - 10, py(v) + 4, _signed(v), size=11, fill=ink2, anchor="end"))
    for step in range(steps + 1):
        out.append(_text(px(step), bottom + 18, "start" if step == 0 else str(step), size=11, fill=ink2, anchor="middle"))
    out.append(_text(8, top - 12, "Risk budget", size=11, fill=ink2))
    out.append(_text((left + right) / 2, bottom + 38, "Request number in the session", size=11, fill=ink2, anchor="middle"))

    # The two thresholds of the budget
    for key, label, dy in (
        ("ask", f'below {_signed(thresholds["ask"], 1)}: ALLOW becomes ASK', -6.0),
        ("block", f'below {_signed(thresholds["block"], 1)}: everything is blocked', 15.0),
    ):
        y = py(thresholds[key])
        out.append(f'<line x1="{_num(left)}" y1="{_num(y)}" x2="{_num(right)}" y2="{_num(y)}" stroke="{theme["axis"]}" stroke-width="1"/>')
        out.append(_text(left + 8, y + dy, label, size=11, fill=ink2))

    # Lines, then markers. A blocked request is drawn as a hollow marker.
    for s, color in zip(series, theme["series"]):
        points = " ".join(f"{_num(px(i))},{_num(py(v))}" for i, v in enumerate(s["budget"]))
        out.append(f'<polyline points="{points}" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
    for s, color in zip(series, theme["series"]):
        for i, (v, d) in enumerate(zip(s["budget"], s["decisions"])):
            if d == "BLOCK":
                out.append(f'<circle cx="{_num(px(i))}" cy="{_num(py(v))}" r="4" fill="{background}" stroke="{color}" stroke-width="2"/>')
            else:
                out.append(f'<circle cx="{_num(px(i))}" cy="{_num(py(v))}" r="5" fill="{color}" stroke="{background}" stroke-width="2"/>')

    # Direct labels at the end of each line
    for s in series:
        y = py(s["budget"][-1])
        fb = first_block(s)
        if fb is None:
            note = "allowed every time"
        else:
            note = f"{fb - 1} confirmations, then blocked"
        out.append(_text(right + 14, y + 1, escape(s["name"]), size=12, fill=ink, weight=600))
        out.append(_text(right + 14, y + 16, note, size=11, fill=ink2))

    out.append("</svg>")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def build_figures() -> Dict[str, str]:
    """File name -> SVG text, for every figure and theme."""
    rows, n_attack, n_benign = outcome_rows()
    series, thresholds = budget_series()
    figures = {}
    for theme_name in THEMES:
        figures[f"episode-outcomes-{theme_name}.svg"] = render_outcomes(rows, n_attack, n_benign, theme_name)
        figures[f"risk-budget-{theme_name}.svg"] = render_budget(series, thresholds, theme_name)
    return figures


def main() -> None:
    parser = argparse.ArgumentParser(description="Regenerate the figures in docs/figures/.")
    parser.add_argument("--out", type=Path, default=OUT_DIR, help=f"output folder (default: {OUT_DIR})")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    for name, svg in build_figures().items():
        (args.out / name).write_text(svg, encoding="utf-8")
        print(f"wrote {args.out / name}")


if __name__ == "__main__":
    main()
