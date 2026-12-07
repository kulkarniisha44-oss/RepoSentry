from backend.app.analyzers.security_analyzer import SecurityAnalyzer


def get_rule_ids(source: str) -> set[str]:
    result = SecurityAnalyzer().analyze_source(source)
    assert result.success is True
    return {finding.rule_id for finding in result.findings}


def test_detects_eval_and_exec():
    source = """
user_input = input("Enter code: ")
eval(user_input)
exec(user_input)
"""
    assert get_rule_ids(source) == {"SEC001"}


def test_detects_subprocess_shell_true():
    source = """
import subprocess
subprocess.run("echo hello", shell=True)
"""
    assert "SEC002" in get_rule_ids(source)


def test_does_not_flag_subprocess_shell_false():
    source = """
import subprocess
subprocess.run(["echo", "hello"], shell=False)
"""
    assert "SEC002" not in get_rule_ids(source)


def test_detects_pickle_deserialization():
    source = """
import pickle
data = pickle.loads(payload)
"""
    assert "SEC003" in get_rule_ids(source)


def test_detects_unsafe_yaml_load():
    source = """
import yaml
data = yaml.load(payload)
"""
    assert "SEC004" in get_rule_ids(source)


def test_does_not_flag_yaml_safe_loader():
    source = """
import yaml
data = yaml.load(payload, Loader=yaml.SafeLoader)
"""
    assert "SEC004" not in get_rule_ids(source)


def test_detects_weak_hash_functions():
    source = """
import hashlib
digest = hashlib.md5(data)
other = hashlib.sha1(data)
"""
    assert "SEC005" in get_rule_ids(source)


def test_detects_possible_hardcoded_credentials():
    source = """
API_KEY = "sk_live_4f8a92c1d7e6b5a3"
"""
    assert "SEC006" in get_rule_ids(source)


def test_ignores_environment_based_credentials():
    source = """
import os
API_KEY = os.getenv("API_KEY")
"""
    assert "SEC006" not in get_rule_ids(source)


def test_ignores_placeholder_credentials():
    source = """
API_KEY = "your_api_key"
PASSWORD = "changeme"
"""
    assert "SEC006" not in get_rule_ids(source)


def test_detects_potential_sql_injection():
    source = """
query = f"SELECT * FROM users WHERE name = '{user_input}'"
cursor.execute(query)
"""
    assert "SEC007" in get_rule_ids(source)


def test_detects_direct_formatted_sql():
    source = """
cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
"""
    assert "SEC007" in get_rule_ids(source)


def test_detects_concatenated_sql():
    source = """
query = "SELECT * FROM users WHERE name = '" + user_input + "'"
cursor.execute(query)
"""
    assert "SEC007" in get_rule_ids(source)


def test_does_not_flag_parameterized_sql():
    source = """
cursor.execute("SELECT * FROM users WHERE name = ?", (user_input,))
"""
    assert "SEC007" not in get_rule_ids(source)


def test_does_not_flag_safe_query_variable_reassignment():
    source = """
query = f"SELECT * FROM users WHERE name = '{user_input}'"
query = "SELECT * FROM users"
cursor.execute(query)
"""
    assert "SEC007" not in get_rule_ids(source)


def test_sql_tracking_does_not_leak_between_functions():
    source = """
def build_query(user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"

def execute_query(cursor):
    cursor.execute(query)
"""
    assert "SEC007" not in get_rule_ids(source)


def test_detects_sql_variable_inside_function():
    source = """
def execute_query(cursor, user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    cursor.execute(query)
"""
    assert "SEC007" in get_rule_ids(source)


def test_reports_file_and_line_evidence():
    source = """
import pickle
data = pickle.loads(payload)
"""
    result = SecurityAnalyzer().analyze_source(
        source,
        file_path="sample.py",
    )

    finding = next(item for item in result.findings if item.rule_id == "SEC003")

    assert finding.file_path == "sample.py"
    assert finding.line_number == 3
    assert finding.evidence
    assert finding.remediation
    assert finding.cwe == "CWE-502"


def test_severity_counts_and_dictionary_output():
    source = """
import subprocess
subprocess.run("echo test", shell=True)
import hashlib
hashlib.md5(b"data")
"""
    result = SecurityAnalyzer().analyze_source(source)

    assert result.total_findings == 2
    assert result.severity_counts()["HIGH"] == 1
    assert result.severity_counts()["MEDIUM"] == 1

    report = result.to_dict()
    assert report["total_findings"] == 2
    assert len(report["findings"]) == 2


def test_handles_invalid_python_syntax():
    result = SecurityAnalyzer().analyze_source("def broken(:\n    pass")

    assert result.success is False
    assert result.findings == []
    assert result.errors


def test_handles_empty_source():
    result = SecurityAnalyzer().analyze_source("")

    assert result.success is True
    assert result.total_findings == 0
    assert result.findings == []


def test_analyzes_python_file(tmp_path):
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import pickle\npickle.loads(data)\n",
        encoding="utf-8",
    )

    result = SecurityAnalyzer().analyze_file(sample)

    assert result.success is True
    assert "SEC003" in {item.rule_id for item in result.findings}


def test_handles_missing_file(tmp_path):
    result = SecurityAnalyzer().analyze_file(tmp_path / "missing.py")

    assert result.success is False
    assert result.errors
