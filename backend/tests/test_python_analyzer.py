from pathlib import Path

from backend.app.analyzers.python_analyzer import PythonAnalyzer


def test_analyzer_detects_functions_and_classes() -> None:
    source = """
class UserService:
    def get_user(self, user_id):
        return user_id

def calculate_total(price, quantity):
    return price * quantity
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is True
    assert result.total_classes == 1
    assert result.total_functions == 2
    assert result.classes[0].name == "UserService"
    assert result.classes[0].method_count == 1
    assert result.functions[0].name == "get_user"
    assert result.functions[1].name == "calculate_total"


def test_analyzer_calculates_function_complexity() -> None:
    source = """
def evaluate(value):
    if value > 10:
        return True
    elif value < 0:
        return False
    else:
        return None
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is True
    assert result.functions[0].complexity == 3
    assert result.functions[0].return_count == 3
    assert result.maximum_complexity == 3


def test_analyzer_counts_parameters() -> None:
    source = """
def example(a, b, /, c, *args, d, e=1, **kwargs):
    return a
"""

    result = PythonAnalyzer().analyze_source(source)
    function = result.functions[0]

    assert function.parameter_count == 7
    assert function.positional_only_parameters == 2
    assert function.keyword_only_parameters == 2
    assert function.has_varargs is True
    assert function.has_kwargs is True


def test_analyzer_detects_async_functions() -> None:
    source = """
async def fetch_data(url):
    return url
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is True
    assert result.functions[0].is_async is True


def test_analyzer_detects_imports() -> None:
    source = """
import os
import json as js
from pathlib import Path
from .helpers import process
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.total_imports == 4
    assert result.imports[0].module == "os"
    assert result.imports[1].imported_names == ["js"]
    assert result.imports[2].module == "pathlib"
    assert result.imports[3].is_relative is True


def test_analyzer_detects_invalid_python_syntax() -> None:
    source = """
def broken_function(
    print("missing closing parenthesis")
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.success is False
    assert result.syntax_error is not None
    assert result.total_functions == 0


def test_analyzer_calculates_line_metrics() -> None:
    source = """# This is a comment

def hello():
    # Another comment
    print("hello")
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.total_lines == 5
    assert result.blank_lines == 1
    assert result.comment_lines == 2
    assert result.code_lines == 2


def test_analyzer_identifies_dataclasses() -> None:
    source = """
from dataclasses import dataclass

@dataclass
class Finding:
    name: str
    severity: str
"""

    result = PythonAnalyzer().analyze_source(source)

    assert result.total_classes == 1
    assert result.classes[0].is_dataclass is True


def test_analyzer_returns_json_compatible_dictionary() -> None:
    source = """
def add(a, b):
    return a + b
"""

    result = PythonAnalyzer().analyze_source(
        source,
        "example.py",
    )
    report = result.to_dict()

    assert report["file_path"] == "example.py"
    assert report["success"] is True
    assert report["metrics"]["total_functions"] == 1
    assert report["functions"][0]["name"] == "add"


def test_analyzer_reads_python_file(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.py"
    file_path.write_text(
        "def greet():\n    return 'hello'\n",
        encoding="utf-8",
    )

    result = PythonAnalyzer().analyze_file(file_path)

    assert result.success is True
    assert result.total_functions == 1
    assert result.functions[0].name == "greet"


def test_analyzer_handles_missing_file(tmp_path: Path) -> None:
    result = PythonAnalyzer().analyze_file(tmp_path / "missing.py")

    assert result.success is False
    assert len(result.errors) == 1
