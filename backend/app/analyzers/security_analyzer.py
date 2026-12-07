from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SecurityFinding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    category: str
    file_path: str
    line_number: int
    column: int
    evidence: str
    description: str
    remediation: str
    cwe: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityAnalysisResult:
    file_path: str
    success: bool
    findings: list[SecurityFinding]
    errors: list[str]

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    def severity_counts(self) -> dict[str, int]:
        counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
        }
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "success": self.success,
            "total_findings": self.total_findings,
            "severity_counts": self.severity_counts(),
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": list(self.errors),
        }


class _SecurityVisitor(ast.NodeVisitor):
    """Detect selected security-sensitive Python coding patterns."""

    def __init__(self, source: str, file_path: str) -> None:
        self.source_lines = source.splitlines()
        self.file_path = file_path
        self.findings: list[SecurityFinding] = []
        self._seen: set[tuple[str, int, int]] = set()

        self.import_aliases: dict[str, str] = {}
        self.from_imports: dict[str, str] = {}

        # Each scope tracks names assigned dynamic SQL expressions.
        # IMPORTANT: set() creates an empty set; {} would create a dictionary.
        self._sql_variable_scopes: list[set[str]] = [set()]

        self._collect_imports(source)

    def _collect_imports(self, source: str) -> None:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_name = alias.asname or alias.name.split(".")[0]
                    self.import_aliases[local_name] = alias.name

            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    self.from_imports[local_name] = f"{module}.{alias.name}"

    def _source_segment(self, node: ast.AST) -> str:
        try:
            segment = ast.get_source_segment(
                "\n".join(self.source_lines),
                node,
            )
            if segment:
                return segment.strip().replace("\n", " ")[:240]
        except (TypeError, ValueError):
            pass

        return "<source unavailable>"

    def _add_finding(
        self,
        node: ast.AST,
        *,
        rule_id: str,
        title: str,
        severity: str,
        confidence: str,
        category: str,
        description: str,
        remediation: str,
        cwe: str,
    ) -> None:
        line_number = getattr(node, "lineno", 1)
        column = getattr(node, "col_offset", 0)
        key = (rule_id, line_number, column)

        if key in self._seen:
            return

        self._seen.add(key)

        self.findings.append(
            SecurityFinding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                confidence=confidence,
                category=category,
                file_path=self.file_path,
                line_number=line_number,
                column=column,
                evidence=self._source_segment(node),
                description=description,
                remediation=remediation,
                cwe=cwe,
            )
        )

    @staticmethod
    def _call_name(node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return node.id

        if isinstance(node, ast.Attribute):
            parent = _SecurityVisitor._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr

        return ""

    def _resolved_call_name(self, node: ast.expr) -> str:
        name = self._call_name(node)
        parts = name.split(".")

        if not parts:
            return name

        if parts[0] in self.import_aliases:
            parts[0] = self.import_aliases[parts[0]]

        elif parts[0] in self.from_imports:
            imported = self.from_imports[parts[0]]
            return ".".join([imported, *parts[1:]])

        return ".".join(parts)

    @staticmethod
    def _keyword_value(node: ast.Call, keyword: str) -> ast.expr | None:
        for item in node.keywords:
            if item.arg == keyword:
                return item.value
        return None

    @staticmethod
    def _contains_sql_keyword(node: ast.AST) -> bool:
        sql_keywords = (
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "FROM",
            "WHERE",
        )

        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                upper_value = child.value.upper()
                if any(keyword in upper_value for keyword in sql_keywords):
                    return True

        return False

    @staticmethod
    def _is_environment_lookup(node: ast.AST) -> bool:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                name = _SecurityVisitor._call_name(child.func)
                if name in {
                    "os.getenv",
                    "os.environ.get",
                    "environ.get",
                }:
                    return True
        return False

    @staticmethod
    def _looks_like_placeholder(value: str) -> bool:
        normalized = value.strip().lower()

        placeholders = {
            "",
            "password",
            "your_password",
            "your-password",
            "changeme",
            "change_me",
            "replace_me",
            "your_api_key",
            "your_token",
            "example",
            "placeholder",
            "none",
            "null",
            "secret",
        }

        return (
            normalized in placeholders
            or normalized.startswith(("${", "your_", "your-"))
            or "example" in normalized
            or "placeholder" in normalized
        )

    @staticmethod
    def _is_dynamic_sql_expression(node: ast.expr) -> bool:
        return isinstance(node, (ast.JoinedStr, ast.BinOp)) and (
            _SecurityVisitor._contains_sql_keyword(node)
        )

    def _is_tracked_sql_variable(self, node: ast.expr) -> bool:
        if not isinstance(node, ast.Name):
            return False

        return any(node.id in scope for scope in reversed(self._sql_variable_scopes))

    def _is_dynamic_sql_argument(self, node: ast.expr) -> bool:
        return self._is_dynamic_sql_expression(node) or self._is_tracked_sql_variable(
            node
        )

    def _update_sql_variable(
        self,
        target: ast.expr,
        value: ast.expr,
    ) -> None:
        if not isinstance(target, ast.Name):
            return

        current_scope = self._sql_variable_scopes[-1]

        if self._is_dynamic_sql_expression(value):
            current_scope.add(target.id)
        else:
            current_scope.discard(target.id)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)

        for default in node.args.defaults:
            self.visit(default)

        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)

        if node.returns is not None:
            self.visit(node.returns)

        self._sql_variable_scopes.append(set())
        for statement in node.body:
            self.visit(statement)
        self._sql_variable_scopes.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)

        for default in node.args.defaults:
            self.visit(default)

        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)

        if node.returns is not None:
            self.visit(node.returns)

        self._sql_variable_scopes.append(set())
        for statement in node.body:
            self.visit(statement)
        self._sql_variable_scopes.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)

        for base in node.bases:
            self.visit(base)

        for keyword in node.keywords:
            self.visit(keyword.value)

        self._sql_variable_scopes.append(set())
        for statement in node.body:
            self.visit(statement)
        self._sql_variable_scopes.pop()

    def visit_Call(self, node: ast.Call) -> None:
        name = self._resolved_call_name(node.func)

        # SEC001: Dynamic execution.
        if name in {"eval", "builtins.eval", "exec", "builtins.exec"}:
            self._add_finding(
                node,
                rule_id="SEC001",
                title="Dangerous dynamic code execution",
                severity="HIGH",
                confidence="HIGH",
                category="Code Injection",
                description=(
                    "Dynamic evaluation executes source code at runtime. "
                    "If untrusted input reaches this call, an attacker may "
                    "execute arbitrary code."
                ),
                remediation=(
                    "Avoid eval() and exec(). Use explicit parsing, "
                    "allowlisted operations, or a safe data format instead."
                ),
                cwe="CWE-95",
            )

        # SEC002: Shell execution.
        if name in {
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_call",
            "subprocess.check_output",
        }:
            shell_value = self._keyword_value(node, "shell")

            if isinstance(shell_value, ast.Constant) and shell_value.value is True:
                self._add_finding(
                    node,
                    rule_id="SEC002",
                    title="Subprocess launched with shell=True",
                    severity="HIGH",
                    confidence="HIGH",
                    category="Command Injection",
                    description=(
                        "Enabling shell execution can expose command "
                        "construction to shell injection when untrusted "
                        "data is included."
                    ),
                    remediation=(
                        "Prefer shell=False and pass arguments as a list. "
                        "Validate and allowlist any externally supplied values."
                    ),
                    cwe="CWE-78",
                )

        # SEC003: Unsafe pickle deserialization.
        if name in {
            "pickle.load",
            "pickle.loads",
            "cPickle.load",
            "cPickle.loads",
            "_pickle.load",
            "_pickle.loads",
            "shelve.open",
        }:
            self._add_finding(
                node,
                rule_id="SEC003",
                title="Potentially unsafe deserialization",
                severity="HIGH",
                confidence="MEDIUM",
                category="Insecure Deserialization",
                description=(
                    "Deserializing untrusted pickle-based data can execute "
                    "attacker-controlled code during object reconstruction."
                ),
                remediation=(
                    "Never load pickle data from untrusted sources. "
                    "Use JSON or another format that does not execute "
                    "object reconstruction code."
                ),
                cwe="CWE-502",
            )

        # SEC004: YAML loading without an explicitly safe loader.
        if name in {"yaml.load", "ruamel.yaml.load"}:
            loader = self._keyword_value(node, "Loader")
            safe_loader = False

            if loader is not None:
                loader_name = self._resolved_call_name(loader)
                safe_loader = loader_name.endswith(("SafeLoader", "CSafeLoader"))

            if not safe_loader:
                self._add_finding(
                    node,
                    rule_id="SEC004",
                    title="Unsafe or unverified YAML deserialization",
                    severity="HIGH",
                    confidence="MEDIUM",
                    category="Insecure Deserialization",
                    description=(
                        "yaml.load() without a verified safe loader may "
                        "construct arbitrary Python objects from YAML input."
                    ),
                    remediation=(
                        "Use yaml.safe_load() or explicitly configure "
                        "yaml.SafeLoader. Validate the resulting data."
                    ),
                    cwe="CWE-502",
                )

        # SEC005: Weak cryptographic hash functions.
        if name.split(".")[-1].lower() in {"md5", "sha1"}:
            self._add_finding(
                node,
                rule_id="SEC005",
                title="Weak cryptographic hash algorithm",
                severity="MEDIUM",
                confidence="MEDIUM",
                category="Cryptography",
                description=(
                    "MD5 and SHA-1 have known collision weaknesses and "
                    "should not be used where collision resistance is required."
                ),
                remediation=(
                    "Use SHA-256 or SHA-3 for general cryptographic hashing. "
                    "For password storage, use a dedicated password hashing "
                    "algorithm such as Argon2id, scrypt, or bcrypt."
                ),
                cwe="CWE-328",
            )

        # SEC007: Dynamic SQL, including queries stored in local variables.
        if name.endswith((".execute", ".executemany")):
            for argument in node.args[:1]:
                if self._is_dynamic_sql_argument(argument):
                    self._add_finding(
                        node,
                        rule_id="SEC007",
                        title="Potential SQL injection",
                        severity="HIGH",
                        confidence="MEDIUM",
                        category="SQL Injection",
                        description=(
                            "The SQL execution call appears to use a query "
                            "built through string formatting or concatenation. "
                            "Untrusted values may alter the query structure. "
                            "Basic local variable tracking is supported."
                        ),
                        remediation=(
                            "Use parameterized SQL queries and bind values "
                            "separately. Avoid formatting user input directly "
                            "into SQL statements."
                        ),
                        cwe="CWE-89",
                    )
                    break

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_hardcoded_secret(node.value, node.targets, node)

        for target in node.targets:
            self._update_sql_variable(target, node.value)

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_hardcoded_secret(
                node.value,
                [node.target],
                node,
            )
            self._update_sql_variable(node.target, node.value)

        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            current_scope = self._sql_variable_scopes[-1]

            if node.target.id in current_scope or self._is_dynamic_sql_expression(
                node.value
            ):
                current_scope.add(node.target.id)
            else:
                current_scope.discard(node.target.id)

        self.generic_visit(node)

    def _check_hardcoded_secret(
        self,
        value_node: ast.expr,
        targets: list[ast.expr],
        finding_node: ast.AST,
    ) -> None:
        if not isinstance(value_node, ast.Constant):
            return

        if not isinstance(value_node.value, str):
            return

        value = value_node.value

        if len(value.strip()) < 8 or self._looks_like_placeholder(value):
            return

        if self._is_environment_lookup(value_node):
            return

        sensitive_names = (
            "password",
            "passwd",
            "secret",
            "token",
            "api_key",
            "apikey",
            "access_key",
            "private_key",
            "client_secret",
        )

        for target in targets:
            if not isinstance(target, ast.Name):
                continue

            variable_name = target.id.lower()

            if any(term in variable_name for term in sensitive_names):
                self._add_finding(
                    finding_node,
                    rule_id="SEC006",
                    title="Possible hardcoded credential",
                    severity="HIGH",
                    confidence="MEDIUM",
                    category="Secrets Management",
                    description=(
                        "A variable with a credential-related name is "
                        "assigned a literal string. This may expose a "
                        "secret through source control or application logs."
                    ),
                    remediation=(
                        "Load credentials from environment variables or "
                        "a dedicated secrets manager. Rotate any real "
                        "credential that has been committed."
                    ),
                    cwe="CWE-798",
                )
                break


class SecurityAnalyzer:
    """
    Performs deterministic static security checks on Python source.

    The analyzer parses source code without executing it. Findings are
    indicators that require contextual review, not proof of exploitability.
    """

    def analyze_source(
        self,
        source: str,
        file_path: str = "<memory>",
    ) -> SecurityAnalysisResult:
        try:
            tree = ast.parse(source, filename=file_path, type_comments=True)
        except SyntaxError as exc:
            return SecurityAnalysisResult(
                file_path=file_path,
                success=False,
                findings=[],
                errors=[f"Python syntax error at line {exc.lineno}: {exc.msg}"],
            )
        except (ValueError, TypeError, RecursionError) as exc:
            return SecurityAnalysisResult(
                file_path=file_path,
                success=False,
                findings=[],
                errors=[f"Python parsing failed: {exc.__class__.__name__}"],
            )

        visitor = _SecurityVisitor(source, file_path)
        visitor.visit(tree)

        findings = sorted(
            visitor.findings,
            key=lambda finding: (
                finding.line_number,
                finding.column,
                finding.rule_id,
            ),
        )

        return SecurityAnalysisResult(
            file_path=file_path,
            success=True,
            findings=findings,
            errors=[],
        )

    def analyze_file(
        self,
        file_path: str | Path,
    ) -> SecurityAnalysisResult:
        path = Path(file_path)

        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return SecurityAnalysisResult(
                file_path=str(path),
                success=False,
                findings=[],
                errors=["File is not valid UTF-8 text."],
            )
        except OSError as exc:
            return SecurityAnalysisResult(
                file_path=str(path),
                success=False,
                findings=[],
                errors=[f"Could not read file: {exc.__class__.__name__}"],
            )

        return self.analyze_source(source, str(path))
