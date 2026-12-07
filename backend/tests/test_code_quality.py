
from __future__ import annotations

from app.analyzers.python_analyzer import PythonAnalyzer


def test_quality_score_is_perfect_for_simple_clean_code() -> None:
    source = """
def add(first, second):
    return first + second
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is True
    assert result.quality_score == 100.0
    assert result.maintainability_score == 100.0
    assert result.quality_grade == "A"
    assert result.quality_issues == []


def test_analyzer_detects_high_complexity_function() -> None:
    source = """
def classify(value):
    if value > 10:
        if value > 20:
            if value > 30:
                return "large"
            return "medium"
        return "small"
    if value < 0:
        return "negative"
    if value == 0:
        return "zero"
    return "normal"
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is True
    assert result.functions[0].complexity >= 6
    assert any(
        issue.rule_id == "QUALITY001"
        for issue in result.quality_issues
    )


def test_analyzer_detects_long_function() -> None:
    body = "\n".join(
        f"    value_{index} = {index}" for index in range(55)
    )
    source = f"def long_function():\n{body}\n    return value_54\n"

    result = PythonAnalyzer().analyze_source(source)

    assert result.functions[0].lines_of_code > 50
    assert any(
        issue.rule_id == "QUALITY002"
        for issue in result.quality_issues
    )


def test_analyzer_detects_excessive_parameters() -> None:
    source = """
def process(a, b, c, d, e, f, g, h):
    return a
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.functions[0].parameter_count == 8
    assert any(
        issue.rule_id == "QUALITY003"
        for issue in result.quality_issues
    )


def test_analyzer_detects_deep_control_flow_nesting() -> None:
    source = """
def deeply_nested(a, b, c, d, e):
    if a:
        for item in b:
            while c:
                if d:
                    with e:
                        return True
    return False
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.functions[0].control_nesting_depth >= 5
    assert any(
        issue.rule_id == "QUALITY004"
        for issue in result.quality_issues
    )


def test_analyzer_detects_unused_imports() -> None:
    source = """
import os
import json as json_module
from pathlib import Path


def read_file(path: Path):
    return path.read_text()
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is True
    assert result.imports[0].unused_names == ["os"]
    assert result.imports[1].unused_names == ["json_module"]
    assert result.imports[2].unused_names == []
    assert sum(
        issue.rule_id == "QUALITY005"
        for issue in result.quality_issues
    ) == 2


def test_future_annotations_import_is_not_flagged_as_unused() -> None:
    source = """
from __future__ import annotations

def describe(value: MissingType) -> MissingType:
    return value
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is True
    future_import = next(
        item for item in result.imports
        if item.module == "__future__"
    )
    assert future_import.imported_names == ["annotations"]
    assert future_import.unused_names == []
    assert not any(
        issue.rule_id == "QUALITY005"
        and issue.symbol == "annotations"
        for issue in result.quality_issues
    )


def test_analyzer_respects_public_exports_in_all() -> None:
    source = """
import json

__all__ = ["json"]
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.imports[0].unused_names == []
    assert not any(
        issue.rule_id == "QUALITY005"
        for issue in result.quality_issues
    )


def test_quality_recommendations_are_actionable_and_unique() -> None:
    source = """
def process(a, b, c, d, e, f):
    if a:
        if b:
            if c:
                if d:
                    return e
    return f
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.quality_issues
    assert result.recommendations
    assert len(result.recommendations) == len(set(result.recommendations))
    assert all(
        issue.recommendation.strip()
        for issue in result.quality_issues
    )


def test_quality_data_is_json_compatible() -> None:
    source = """
import os


def calculate(a, b):
    return a + b
"""

    report = PythonAnalyzer().analyze_source(
        source,
        "sample.py",
    ).to_dict()

    assert report["file_path"] == "sample.py"
    assert report["metrics"]["quality_score"] < 100
    assert report["metrics"]["quality_grade"] in {
        "A",
        "B",
        "C",
        "D",
        "F",
    }
    assert report["quality_issues"][0]["rule_id"] == "QUALITY005"
    assert isinstance(report["recommendations"], list)


def test_nested_functions_are_analyzed_independently() -> None:
    source = """
def outer():
    def inner():
        if True:
            return 1
        return 0

    return inner()
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.total_functions == 2
    outer, inner = result.functions

    assert outer.name == "outer"
    assert inner.name == "inner"
    assert inner.qualified_name == "outer.inner"
    assert outer.complexity == 1
    assert inner.complexity == 2
