
from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, ClassVar

# ---------------------------------------------------------------------------
# Analysis data models
# ---------------------------------------------------------------------------

@dataclass
class FunctionAnalysis:
    name: str
    qualified_name: str
    line_start: int
    line_end: int
    lines_of_code: int
    parameter_count: int
    positional_only_parameters: int
    keyword_only_parameters: int
    has_varargs: bool
    has_kwargs: bool
    return_count: int
    complexity: int
    nesting_depth: int
    is_async: bool
    control_nesting_depth: int = 0


@dataclass
class ClassAnalysis:
    name: str
    line_start: int
    line_end: int
    method_count: int
    base_classes: list[str]
    is_dataclass: bool


@dataclass
class ImportAnalysis:
    module: str
    imported_names: list[str]
    line_number: int
    is_relative: bool
    unused_names: list[str] = field(default_factory=list)


@dataclass
class QualityIssue:
    rule_id: str
    severity: str
    message: str
    file_path: str
    line_number: int
    symbol: str
    recommendation: str


@dataclass
class PythonAnalysisResult:
    file_path: str
    success: bool
    total_lines: int = 0
    code_lines: int = 0
    comment_lines: int = 0
    blank_lines: int = 0
    total_functions: int = 0
    total_classes: int = 0
    total_imports: int = 0
    average_complexity: float = 0.0
    maximum_complexity: int = 0
    functions: list[FunctionAnalysis] = field(default_factory=list)
    classes: list[ClassAnalysis] = field(default_factory=list)
    imports: list[ImportAnalysis] = field(default_factory=list)
    syntax_error: str | None = None
    errors: list[str] = field(default_factory=list)

    quality_score: float = 100.0
    maintainability_score: float = 100.0
    quality_grade: str = "A"
    quality_issues: list[QualityIssue] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "success": self.success,
            "metrics": {
                "total_lines": self.total_lines,
                "code_lines": self.code_lines,
                "comment_lines": self.comment_lines,
                "blank_lines": self.blank_lines,
                "total_functions": self.total_functions,
                "total_classes": self.total_classes,
                "total_imports": self.total_imports,
                "average_complexity": self.average_complexity,
                "maximum_complexity": self.maximum_complexity,
                "quality_score": self.quality_score,
                "maintainability_score": self.maintainability_score,
                "quality_grade": self.quality_grade,
                "quality_issue_count": len(self.quality_issues),
            },
            "functions": [
                asdict(function) for function in self.functions
            ],
            "classes": [
                asdict(class_info) for class_info in self.classes
            ],
            "imports": [
                asdict(import_info) for import_info in self.imports
            ],
            "quality_issues": [
                asdict(issue) for issue in self.quality_issues
            ],
            "recommendations": list(self.recommendations),
            "syntax_error": self.syntax_error,
            "errors": list(self.errors),
        }


# ---------------------------------------------------------------------------
# Complexity analysis
# ---------------------------------------------------------------------------

class _ComplexityVisitor(ast.NodeVisitor):
    """Counts decision points without entering nested scopes."""

    def __init__(self) -> None:
        self.complexity = 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def visit_If(self, node: ast.If) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        self.complexity += max(0, len(node.values) - 1)
        self.generic_visit(node)

    def visit_comprehension(self, node: ast.comprehension) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_Match(self, node: ast.Match) -> None:
        self.complexity += len(node.cases)
        self.generic_visit(node)


# ---------------------------------------------------------------------------
# Return analysis
# ---------------------------------------------------------------------------

class _ReturnVisitor(ast.NodeVisitor):
    """Counts returns without entering nested function scopes."""

    def __init__(self) -> None:
        self.count = 0

    def visit_Return(self, node: ast.Return) -> None:
        self.count += 1
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return


# ---------------------------------------------------------------------------
# Control-flow nesting analysis
# ---------------------------------------------------------------------------

class _ControlNestingVisitor(ast.NodeVisitor):
    """Measures maximum nested control-flow depth in one function."""

    def __init__(self) -> None:
        self.current_depth = 0
        self.maximum_depth = 0

    def _visit_control(self, node: ast.AST) -> None:
        self.current_depth += 1
        self.maximum_depth = max(
            self.maximum_depth,
            self.current_depth,
        )
        self.generic_visit(node)
        self.current_depth -= 1

    def visit_If(self, node: ast.If) -> None:
        self._visit_control(node)

    def visit_For(self, node: ast.For) -> None:
        self._visit_control(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._visit_control(node)

    def visit_While(self, node: ast.While) -> None:
        self._visit_control(node)

    def visit_With(self, node: ast.With) -> None:
        self._visit_control(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._visit_control(node)

    def visit_Try(self, node: ast.Try) -> None:
        self._visit_control(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self._visit_control(node)

    def visit_Match(self, node: ast.Match) -> None:
        self._visit_control(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return


# ---------------------------------------------------------------------------
# Import usage analysis
# ---------------------------------------------------------------------------

class _NameUsageVisitor(ast.NodeVisitor):
    """Collects referenced names and names exported through __all__."""

    def __init__(self) -> None:
        self.used_names: set[str] = set()
        self.exported_names: set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.used_names.add(node.id)

    def _read_exports(self, node: ast.AST) -> None:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for element in node.elts:
                if isinstance(element, ast.Constant) and isinstance(
                    element.value,
                    str,
                ):
                    self.exported_names.add(element.value)

    def visit_Assign(self, node: ast.Assign) -> None:
        if any(
            isinstance(target, ast.Name) and target.id == "__all__"
            for target in node.targets
        ):
            self._read_exports(node.value)

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if (
            isinstance(node.target, ast.Name)
            and node.target.id == "__all__"
            and node.value is not None
        ):
            self._read_exports(node.value)

        self.generic_visit(node)


# ---------------------------------------------------------------------------
# Code structure extraction
# ---------------------------------------------------------------------------

class _CodeStructureVisitor(ast.NodeVisitor):
    """Extracts functions, classes and imports from a Python syntax tree."""

    def __init__(self) -> None:
        self.functions: list[FunctionAnalysis] = []
        self.classes: list[ClassAnalysis] = []
        self.imports: list[ImportAnalysis] = []
        self.import_bindings: list[
            tuple[ImportAnalysis, list[str]]
        ] = []
        self.scope: list[str] = []

    @staticmethod
    def _end_line(node: ast.AST) -> int:
        return getattr(node, "end_lineno", node.lineno)

    @staticmethod
    def _argument_count(node: ast.arguments) -> int:
        return (
            len(node.posonlyargs)
            + len(node.args)
            + len(node.kwonlyargs)
            + int(node.vararg is not None)
            + int(node.kwarg is not None)
        )

    @staticmethod
    def _is_dataclass(node: ast.ClassDef) -> bool:
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name) and decorator.id == "dataclass":
                return True

            if isinstance(decorator, ast.Call):
                if (
                    isinstance(decorator.func, ast.Name)
                    and decorator.func.id == "dataclass"
                ):
                    return True

                if (
                    isinstance(decorator.func, ast.Attribute)
                    and decorator.func.attr == "dataclass"
                ):
                    return True

        return False

    @staticmethod
    def _base_name(node: ast.expr) -> str:
        try:
            return ast.unparse(node)
        except (ValueError, TypeError):
            return "<unknown>"

    def _analyze_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> FunctionAnalysis:
        complexity_visitor = _ComplexityVisitor()
        complexity_visitor.generic_visit(node)

        return_visitor = _ReturnVisitor()
        return_visitor.generic_visit(node)

        nesting_visitor = _ControlNestingVisitor()
        nesting_visitor.generic_visit(node)

        end_line = self._end_line(node)
        qualified_name = ".".join([*self.scope, node.name])

        return FunctionAnalysis(
            name=node.name,
            qualified_name=qualified_name,
            line_start=node.lineno,
            line_end=end_line,
            lines_of_code=end_line - node.lineno + 1,
            parameter_count=self._argument_count(node.args),
            positional_only_parameters=len(node.args.posonlyargs),
            keyword_only_parameters=len(node.args.kwonlyargs),
            has_varargs=node.args.vararg is not None,
            has_kwargs=node.args.kwarg is not None,
            return_count=return_visitor.count,
            complexity=complexity_visitor.complexity,
            nesting_depth=len(self.scope),
            is_async=isinstance(node, ast.AsyncFunctionDef),
            control_nesting_depth=nesting_visitor.maximum_depth,
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append(self._analyze_function(node))

        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_AsyncFunctionDef(
        self,
        node: ast.AsyncFunctionDef,
    ) -> None:
        self.functions.append(self._analyze_function(node))

        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        method_count = sum(
            isinstance(
                child,
                (ast.FunctionDef, ast.AsyncFunctionDef),
            )
            for child in node.body
        )

        self.classes.append(
            ClassAnalysis(
                name=node.name,
                line_start=node.lineno,
                line_end=self._end_line(node),
                method_count=method_count,
                base_classes=[
                    self._base_name(base) for base in node.bases
                ],
                is_dataclass=self._is_dataclass(node),
            )
        )

        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            info = ImportAnalysis(
                module=alias.name,
                imported_names=[alias.asname or alias.name],
                line_number=node.lineno,
                is_relative=False,
            )

            binding_name = (
                alias.asname
                if alias.asname
                else alias.name.split(".")[0]
            )

            self.imports.append(info)
            self.import_bindings.append((info, [binding_name]))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        displayed_names = [
            alias.asname or alias.name
            for alias in node.names
        ]

        binding_names = [
            alias.asname or alias.name
            for alias in node.names
            if alias.name != "*"
        ]

        # Future imports affect language semantics rather than providing
        # ordinary runtime names for application code to reference.
        if node.module == "__future__":
            binding_names = []

        info = ImportAnalysis(
            module=node.module or "",
            imported_names=displayed_names,
            line_number=node.lineno,
            is_relative=node.level > 0,
        )

        self.imports.append(info)
        self.import_bindings.append((info, binding_names))


# ---------------------------------------------------------------------------
# Quality analysis
# ---------------------------------------------------------------------------

class PythonAnalyzer:
    """
    Performs static structural and maintainability analysis.

    Source code is parsed but never executed. Quality rules are heuristic
    indicators intended to support code review, not formal correctness
    or security verdicts.
    """

    COMPLEXITY_THRESHOLD = 6
    LONG_FUNCTION_THRESHOLD = 50
    PARAMETER_THRESHOLD = 5
    NESTING_THRESHOLD = 4

    SEVERITY_PENALTIES: ClassVar[dict[str, float]] = {
        "CRITICAL": 20.0,
        "HIGH": 12.0,
        "MEDIUM": 6.0,
        "LOW": 2.0,
    }

    def _grade_for_score(self, score: float) -> str:
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 60:
            return "D"
        return "F"

    def _add_quality_issue(
        self,
        result: PythonAnalysisResult,
        rule_id: str,
        severity: str,
        message: str,
        line_number: int,
        symbol: str,
        recommendation: str,
    ) -> None:
        result.quality_issues.append(
            QualityIssue(
                rule_id=rule_id,
                severity=severity,
                message=message,
                file_path=result.file_path,
                line_number=line_number,
                symbol=symbol,
                recommendation=recommendation,
            )
        )

    def _analyze_quality(
        self,
        tree: ast.AST,
        result: PythonAnalysisResult,
        import_bindings: list[tuple[ImportAnalysis, list[str]]],
    ) -> None:
        # QUALITY001: High cyclomatic complexity.
        for function in result.functions:
            if function.complexity >= self.COMPLEXITY_THRESHOLD:
                self._add_quality_issue(
                    result=result,
                    rule_id="QUALITY001",
                    severity="HIGH",
                    message=(
                        f"Function '{function.qualified_name}' has "
                        f"complexity {function.complexity}."
                    ),
                    line_number=function.line_start,
                    symbol=function.qualified_name,
                    recommendation=(
                        "Split the function into smaller, focused "
                        "functions and simplify conditional branches."
                    ),
                )

        # QUALITY002: Excessively long functions.
        for function in result.functions:
            if function.lines_of_code > self.LONG_FUNCTION_THRESHOLD:
                self._add_quality_issue(
                    result=result,
                    rule_id="QUALITY002",
                    severity="MEDIUM",
                    message=(
                        f"Function '{function.qualified_name}' contains "
                        f"{function.lines_of_code} lines."
                    ),
                    line_number=function.line_start,
                    symbol=function.qualified_name,
                    recommendation=(
                        "Extract cohesive sections into helper functions "
                        "to improve readability and testability."
                    ),
                )

        # QUALITY003: Excessive function parameters.
        for function in result.functions:
            if function.parameter_count > self.PARAMETER_THRESHOLD:
                self._add_quality_issue(
                    result=result,
                    rule_id="QUALITY003",
                    severity="MEDIUM",
                    message=(
                        f"Function '{function.qualified_name}' has "
                        f"{function.parameter_count} parameters."
                    ),
                    line_number=function.line_start,
                    symbol=function.qualified_name,
                    recommendation=(
                        "Consider grouping related parameters into a "
                        "configuration object or a dataclass."
                    ),
                )

        # QUALITY004: Deeply nested control flow.
        for function in result.functions:
            if (
                function.control_nesting_depth
                >= self.NESTING_THRESHOLD
            ):
                self._add_quality_issue(
                    result=result,
                    rule_id="QUALITY004",
                    severity="MEDIUM",
                    message=(
                        f"Function '{function.qualified_name}' has "
                        f"control-flow nesting depth "
                        f"{function.control_nesting_depth}."
                    ),
                    line_number=function.line_start,
                    symbol=function.qualified_name,
                    recommendation=(
                        "Reduce nested control flow using guard clauses, "
                        "early returns, or smaller helper functions."
                    ),
                )

        # QUALITY005: Unused imports.
        usage_visitor = _NameUsageVisitor()
        usage_visitor.visit(tree)

        protected_names = (
            usage_visitor.used_names | usage_visitor.exported_names
        )

        for import_info, binding_names in import_bindings:
            unused_names = [
                name
                for name in binding_names
                if name not in protected_names
            ]

            import_info.unused_names = unused_names

            for name in unused_names:
                self._add_quality_issue(
                    result=result,
                    rule_id="QUALITY005",
                    severity="LOW",
                    message=(
                        f"Imported name '{name}' is not referenced."
                    ),
                    line_number=import_info.line_number,
                    symbol=name,
                    recommendation=(
                        f"Remove the unused import '{name}' or use it "
                        "if it is required."
                    ),
                )

        # Keep recommendations unique while preserving discovery order.
        result.recommendations = list(
            dict.fromkeys(
                issue.recommendation
                for issue in result.quality_issues
            )
        )

        total_penalty = sum(
            self.SEVERITY_PENALTIES.get(issue.severity, 0.0)
            for issue in result.quality_issues
        )

        result.quality_score = round(
            max(0.0, 100.0 - total_penalty),
            2,
        )

        result.maintainability_score = result.quality_score
        result.quality_grade = self._grade_for_score(
            result.quality_score
        )

    def analyze_source(
        self,
        source: str,
        file_path: str = "<memory>",
    ) -> PythonAnalysisResult:
        result = PythonAnalysisResult(
            file_path=file_path,
            success=False,
        )

        result.total_lines = len(source.splitlines())

        try:
            tree = ast.parse(
                source,
                filename=file_path,
                type_comments=True,
            )
        except SyntaxError as exc:
            result.syntax_error = f"Line {exc.lineno}: {exc.msg}"
            result.errors.append("Python syntax parsing failed.")
            return result
        except (ValueError, TypeError, RecursionError) as exc:
            result.errors.append(
                f"Python parsing failed: {exc.__class__.__name__}"
            )
            return result

        result.success = True

        lines = source.splitlines()

        result.blank_lines = sum(
            1 for line in lines if not line.strip()
        )
        result.comment_lines = sum(
            1
            for line in lines
            if line.lstrip().startswith("#")
        )
        result.code_lines = (
            result.total_lines
            - result.blank_lines
            - result.comment_lines
        )

        visitor = _CodeStructureVisitor()
        visitor.visit(tree)

        result.functions = visitor.functions
        result.classes = visitor.classes
        result.imports = visitor.imports

        result.total_functions = len(result.functions)
        result.total_classes = len(result.classes)
        result.total_imports = len(result.imports)

        if result.functions:
            complexities = [
                function.complexity
                for function in result.functions
            ]

            result.average_complexity = round(
                sum(complexities) / len(complexities),
                2,
            )
            result.maximum_complexity = max(complexities)

        self._analyze_quality(
            tree,
            result,
            visitor.import_bindings,
        )

        return result

    def analyze_file(
        self,
        file_path: str | Path,
    ) -> PythonAnalysisResult:
        path = Path(file_path)

        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return PythonAnalysisResult(
                file_path=str(path),
                success=False,
                errors=["File is not valid UTF-8 text."],
            )
        except OSError as exc:
            return PythonAnalysisResult(
                file_path=str(path),
                success=False,
                errors=[
                    f"Could not read file: {exc.__class__.__name__}"
                ],
            )

        return self.analyze_source(source, str(path))
