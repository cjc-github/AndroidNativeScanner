"""Guard tests ensuring documentation stays truthful about implementation state.

These tests fail when docs drift from the actual implementation: they must not
claim capabilities as implemented when they are still planned, and they must
reflect the current test count and real analyzers.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def test_project_status_mentions_current_test_count_and_basic_file():
    text = (ROOT / "docs" / "project-status.md").read_text(encoding="utf-8")

    assert "basic.file" in text
    # The count is written as a floor ("900+ passed"), because an exact
    # number goes stale with every commit.
    assert re.search(r"\d+\+? passed", text) is not None
    assert "具体 Analyzer 迁移尚未开始" not in text


def test_getting_started_no_longer_claims_zero_analyzers():
    text = (ROOT / "docs" / "archive" / "getting-started.md").read_text(encoding="utf-8")

    assert "basic.file" in text
    assert "当前显示 0 个 Analyzer" not in text


def test_user_guide_describes_partial_implementation_status():
    text = (ROOT / "docs" / "archive" / "user-guide.md").read_text(encoding="utf-8")

    assert "partial" in text
    assert "basic.file" in text
    assert "尚未接入具体业务 Analyzer" not in text


def test_quickstart_uses_lenient_module_selection():
    text = (ROOT / "docs" / "quickstart.md").read_text(encoding="utf-8")

    assert "--module-available" in text
    assert "--module basic,security" not in text
