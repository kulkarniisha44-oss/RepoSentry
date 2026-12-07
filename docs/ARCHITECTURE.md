\# RepoSentry — System Architecture



\## 1. Overview



RepoSentry is a local-first repository analysis platform that combines repository inventory, Python code intelligence, heuristic security analysis, code-quality assessment, risk scoring, remediation guidance, and scan history.



The application uses a React and TypeScript frontend, a Python FastAPI backend, and SQLite for local persistence.



Repository source code is analyzed statically. RepoSentry does not execute analyzed repository code or transmit source files to remote analysis services.



\## 2. High-Level Architecture



```text

&#x20;                USER

&#x20;                  |

&#x20;                  v

&#x20;      React + TypeScript Frontend

&#x20;            (Vite Application)

&#x20;                  |

&#x20;            HTTP / REST API

&#x20;                  |

&#x20;                  v

&#x20;         Python FastAPI Backend

&#x20;                  |

&#x20;                  v

&#x20;      Repository Analysis API

&#x20;                  |

&#x20;                  v

&#x20;    Repository Analysis Orchestrator

&#x20;                  |

&#x20;         +--------+---------+

&#x20;         |                  |

&#x20;         v                  v

&#x20;  Repository Scanner   Safe File Reader

&#x20;         |                  |

&#x20;         +--------+---------+

&#x20;                  |

&#x20;         Eligible Python Files

&#x20;                  |

&#x20;         +--------+---------+

&#x20;         |                  |

&#x20;         v                  v

&#x20;   Python Analyzer    Security Analyzer

&#x20;         |                  |

&#x20;         v                  v

&#x20;   Code Intelligence  Security Findings

&#x20;   Quality Issues

&#x20;         |                  |

&#x20;         +--------+---------+

&#x20;                  |

&#x20;                  v

&#x20;             Risk Engine

&#x20;                  |

&#x20;                  v

&#x20;      Aggregated Analysis Result

&#x20;                  |

&#x20;         +--------+---------+

&#x20;         |                  |

&#x20;         v                  v

&#x20;      SQLite Database   API Response

&#x20;         |                  |

&#x20;         +--------+---------+

&#x20;                  |

&#x20;                  v

&#x20;          Frontend Dashboard

```



\## 3. Technology Stack



| Layer | Technology |

|---|---|

| Frontend | React |

| Frontend language | TypeScript |

| Frontend tooling | Vite |

| UI icons | Lucide React |

| Data visualization | Recharts |

| Backend | Python |

| API framework | FastAPI |

| Data validation | Pydantic |

| Static analysis | Python AST |

| Persistence | SQLite |

| Backend testing | Pytest |

| API testing | HTTPX |

| Python linting | Ruff |

| Frontend linting | ESLint |



\## 4. Backend Architecture



The backend is organized into API routes, analyzers, core infrastructure, and application services.



\### 4.1 API Layer



The FastAPI application exposes endpoints for repository analysis, scan history, comparisons, and application health.



Primary endpoints:



| Method | Endpoint | Purpose |

|---|---|---|

| GET | `/health` | Application health |

| POST | `/api/v1/analysis/scan` | Analyze a local repository |

| GET | `/api/v1/history` | Retrieve scan history |

| GET | `/api/v1/history/repositories` | Retrieve analyzed repositories |

| GET | `/api/v1/history/compare/{baseline\_scan\_id}/{target\_scan\_id}` | Compare two scans |

| GET | `/api/v1/history/{scan\_id}` | Retrieve a specific scan |



\### 4.2 Repository Scanner



The repository scanner inventories supported files and collects metadata.



Responsibilities:



\- Identify supported programming languages and file types.

\- Record relative paths, filenames, extensions, languages, and file sizes.

\- Generate language breakdowns and repository statistics.

\- Skip symbolic links.

\- Exclude sensitive files and environment secrets.

\- Ignore dependency, build, cache, and version-control directories.

\- Enforce configurable file-count, file-size, and directory-depth limits.



Default scanner limits:



| Limit | Default |

|---|---:|

| Maximum files | 10,000 |

| Maximum file size | 1 MB |

| Maximum directory depth | 20 |



The scanner collects metadata without reading source-file contents.



\### 4.3 Repository Analysis Orchestrator



The orchestrator coordinates the analysis pipeline.



Responsibilities:



1\. Invoke the repository scanner.

2\. Identify eligible Python files.

3\. Validate file paths and repository containment.

4\. Reject symbolic links and files exceeding configured size limits.

5\. Read valid UTF-8 source files.

6\. Run Python structural and quality analysis.

7\. Run security analysis.

8\. Aggregate findings and analysis errors.

9\. Calculate the repository-level quality score.

10\. Generate the risk assessment.



Individual file failures are recorded without necessarily stopping the analysis of the remaining files.



\### 4.4 Python Analyzer



The Python analyzer uses the built-in Abstract Syntax Tree (AST) module.



It extracts:



\- Function and method definitions.

\- Qualified function names.

\- Class definitions and inheritance.

\- Dataclass information.

\- Import statements and imported names.

\- Function parameters and return counts.

\- Cyclomatic complexity.

\- Control-flow nesting depth.

\- Source-line statistics.



It also evaluates five maintainability rules:



| Rule | Description | Severity |

|---|---|---|

| QUALITY001 | High cyclomatic complexity | HIGH |

| QUALITY002 | Long functions | MEDIUM |

| QUALITY003 | Excessive function parameters | MEDIUM |

| QUALITY004 | Deeply nested control flow | MEDIUM |

| QUALITY005 | Unused imports | LOW |



Quality thresholds:



\- Complexity: 6 or higher.

\- Function length: more than 50 lines.

\- Parameters: more than 5.

\- Control-flow nesting: 4 or higher.



The quality score starts at 100 and applies severity-based penalties for detected issues.



| Issue severity | Score penalty |

|---|---:|

| CRITICAL | 20 |

| HIGH | 12 |

| MEDIUM | 6 |

| LOW | 2 |



The resulting score is clamped to a minimum of zero and assigned a grade from A to F.



These metrics are heuristic maintainability indicators, not formal measures of software correctness.



\### 4.5 Security Analyzer



The security analyzer parses Python source using AST-based detection rules.



Implemented security checks:



| Rule | Security category |

|---|---|

| SEC001 | Dynamic code execution |

| SEC002 | Shell command injection risk |

| SEC003 | Insecure deserialization |

| SEC004 | Unsafe YAML loading |

| SEC005 | Weak hash algorithms |

| SEC006 | Potential hardcoded credentials |

| SEC007 | Potential SQL injection |



Findings include rule identifiers, severity, confidence, affected file, line number, evidence, explanation, remediation guidance, and CWE references where applicable.



Detection is static and heuristic. Findings require human review and do not independently prove exploitability.



\### 4.6 Risk Engine



The risk engine calculates a deterministic, explainable security risk score.



Severity weights:



| Severity | Weight |

|---|---:|

| CRITICAL | 10.0 |

| HIGH | 7.0 |

| MEDIUM | 4.0 |

| LOW | 1.5 |



Confidence multipliers:



| Confidence | Multiplier |

|---|---:|

| HIGH | 1.00 |

| MEDIUM | 0.75 |

| LOW | 0.50 |



Finding contribution:



`Severity Weight × Confidence Multiplier`



Repository score:



`Minimum of 100 and the sum of all finding contributions`



Risk classification:



| Score | Risk level |

|---|---|

| 0–24.99 | LOW |

| 25–49.99 | MEDIUM |

| 50–74.99 | HIGH |

| 75–100 | CRITICAL |



The final risk level is the more severe of the aggregate score classification and the highest individual finding severity.



The engine also generates severity counts, confidence counts, category breakdowns, highest-risk categories, individual finding contributions, and remediation recommendations.



The risk score is a prioritization heuristic, not an exploitation probability.



\## 5. Data Persistence



RepoSentry uses SQLite for local scan-history persistence.



The database stores analysis results so users can revisit previous scans and compare repository states.



The database is maintained locally and is excluded from version control.



\## 6. Frontend Architecture



The frontend is a React and TypeScript application built with Vite.



Its dashboard provides views for:



\- Repository overview.

\- Code intelligence.

\- Security findings.

\- Risk analytics.

\- Remediation guidance.

\- Scan history.

\- Code-quality analysis.



The interface communicates with the backend API to retrieve scan results and historical data.



Recharts supports data visualization, while Lucide React supplies interface icons.



\## 7. Error Handling



RepoSentry distinguishes between repository-level failures and individual file-analysis failures.



Examples include:



\- Invalid repository paths.

\- Directory access errors.

\- Unsupported or skipped files.

\- Files exceeding configured size limits.

\- Symbolic links.

\- Invalid UTF-8 source files.

\- Python syntax errors.

\- Structural-analysis failures.

\- Security-analysis failures.



Errors are recorded with relevant file paths and analysis stages where applicable.



\## 8. Security and Privacy Design



RepoSentry follows a local-first analysis model.



\- Analyzed repository code is not executed.

\- Source files are not uploaded to a remote analysis service.

\- The scanner does not follow symbolic links.

\- File paths are checked before source reading.

\- File-size and scan-count limits help constrain resource consumption.

\- Sensitive files and actual environment files are skipped.

\- SQLite scan history remains local.



The security analyzer uses heuristic static checks. It should complement, not replace, code review, dependency auditing, dynamic testing, or professional security assessment.



\## 9. Current Scope and Limitations



\- Repository inventory recognizes multiple programming languages and file types.

\- Detailed structural and quality analysis currently focuses on Python.

\- The implemented security rules focus on Python source.

\- Static pattern matching can produce false positives and false negatives.

\- The security analyzer does not provide complete interprocedural or whole-program data-flow analysis.

\- The quality score is a heuristic and should not be interpreted as a guarantee of software quality.

\- The risk score is designed for prioritization rather than probability estimation.



\## 10. Future Enhancements



Potential future improvements include:



\- Additional language-specific analyzers.

\- More advanced data-flow analysis.

\- Dependency vulnerability intelligence.

\- Configurable security policies.

\- Exportable analysis reports.

\- Continuous integration integration.

\- Expanded historical trend analysis.

\- Additional remediation automation.



\---



\*\*RepoSentry\*\*  

Local-first repository intelligence, security analysis, and code-quality assessment.

