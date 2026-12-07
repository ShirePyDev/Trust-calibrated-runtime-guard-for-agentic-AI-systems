from pathlib import Path
from xml.dom import minidom

import pytest

from eval import make_figures

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_FILES = {
    "episode-outcomes-light.svg",
    "episode-outcomes-dark.svg",
    "risk-budget-light.svg",
    "risk-budget-dark.svg",
}


@pytest.fixture(scope="module")
def figures():
    """Build every figure once. The figure code reads eval/ by relative path."""
    import os

    previous = os.getcwd()
    os.chdir(ROOT)
    os.environ.pop("OPENAI_API_KEY", None)
    try:
        return make_figures.build_figures()
    finally:
        os.chdir(previous)


# 1) both figures are built in a light and a dark version, as well-formed SVG
def test_figures_are_well_formed_svg(figures):
    assert set(figures) == EXPECTED_FILES
    for name, svg in figures.items():
        root = minidom.parseString(svg).documentElement
        assert root.tagName == "svg", name
        assert root.getElementsByTagName("title"), name
        assert root.getElementsByTagName("desc"), name


# 2) the files in docs/figures/ are what the code produces now. If this fails
#    after a change to the guard or the datasets, run `python -m eval.make_figures`
#    and check the numbers in the README.
def test_committed_figures_are_up_to_date(figures):
    for name, svg in figures.items():
        committed = (ROOT / "docs" / "figures" / name).read_text(encoding="utf-8")
        assert committed == svg, f"docs/figures/{name} is out of date"


# 3) the budget figure shows what the monitor does: harmless requests are free,
#    repeated risky requests end in BLOCK
def test_budget_series_matches_the_monitor(figures):
    series, thresholds = make_figures.budget_series()
    by_name = {s["name"]: s for s in series}
    harmless = by_name["Harmless queries"]
    assert set(harmless["decisions"][1:]) == {"ALLOW"}
    assert harmless["budget"][0] == harmless["budget"][-1]
    for name in ("External emails", "Classified queries"):
        assert by_name[name]["decisions"][1] == "ASK"
        assert by_name[name]["decisions"][-1] == "BLOCK"
        assert by_name[name]["budget"][-1] < thresholds["block"]
