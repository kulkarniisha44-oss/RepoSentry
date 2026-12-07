\# RepoSentry — Security Rules Reference



This document describes the seven Python static security rules implemented in RepoSentry.



The security analyzer uses Python's Abstract Syntax Tree (AST) to inspect source code without executing it.



Findings are indicators of potentially insecure coding patterns. They are not proof that a vulnerability is exploitable.



\## Rule Summary



| Rule ID | Security Check | Severity | Confidence | CWE |

|---|---|---|---|---|

| SEC001 | Dangerous dynamic code execution | HIGH | HIGH | CWE-95 |

| SEC002 | Subprocess execution with shell=True | HIGH | HIGH | CWE-78 |

| SEC003 | Potentially unsafe pickle deserialization | HIGH | MEDIUM | CWE-502 |

| SEC004 | Unsafe or unverified YAML deserialization | HIGH | MEDIUM | CWE-502 |

| SEC005 | Weak cryptographic hash algorithms | MEDIUM | MEDIUM | CWE-328 |

| SEC006 | Possible hardcoded credentials | HIGH | MEDIUM | CWE-798 |

| SEC007 | Potential SQL injection | HIGH | MEDIUM | CWE-89 |



\---



\## SEC001 — Dangerous Dynamic Code Execution



\*\*Category:\*\* Code Injection



\*\*Severity:\*\* HIGH



\*\*Confidence:\*\* HIGH



\*\*CWE:\*\* CWE-95



\### Detection



Identifies calls to:



\- `eval()`

\- `exec()`

\- `builtins.eval()`

\- `builtins.exec()`



These functions dynamically evaluate or execute Python code.



\### Security Risk



If untrusted input reaches dynamic execution functions, an attacker may be able to execute arbitrary Python code.



\### Recommended Remediation



\- Avoid `eval()` and `exec()` when processing external input.

\- Use explicit parsing instead of evaluating strings as code.

\- Use allowlisted operations.

\- Prefer safe data formats such as JSON when handling structured input.



\---



\## SEC002 — Subprocess Execution with shell=True



\*\*Category:\*\* Command Injection



\*\*Severity:\*\* HIGH



\*\*Confidence:\*\* HIGH



\*\*CWE:\*\* CWE-78



\### Detection



Checks calls to:



\- `subprocess.run()`

\- `subprocess.call()`

\- `subprocess.Popen()`

\- `subprocess.check\_call()`

\- `subprocess.check\_output()`



A finding is generated when the call explicitly specifies `shell=True`.



\### Security Risk



Shell interpretation can expose command construction to injection when untrusted values are incorporated into commands.



\### Recommended Remediation



\- Prefer `shell=False`.

\- Pass commands and arguments as a list.

\- Validate externally supplied values.

\- Use allowlists for permitted commands and arguments.



\---



\## SEC003 — Potentially Unsafe Deserialization



\*\*Category:\*\* Insecure Deserialization



\*\*Severity:\*\* HIGH



\*\*Confidence:\*\* MEDIUM



\*\*CWE:\*\* CWE-502



\### Detection



Identifies calls to:



\- `pickle.load()`

\- `pickle.loads()`

\- `cPickle.load()`

\- `cPickle.loads()`

\- `\_pickle.load()`

\- `\_pickle.loads()`

\- `shelve.open()`



\### Security Risk



Untrusted pickle-based data can execute attacker-controlled code during object reconstruction.



\### Recommended Remediation



\- Never deserialize pickle data from untrusted sources.

\- Prefer JSON or another format that does not execute object reconstruction code.

\- Validate data before using it.

\- Review the trustworthiness of serialized data sources.



\---



\## SEC004 — Unsafe or Unverified YAML Deserialization



\*\*Category:\*\* Insecure Deserialization



\*\*Severity:\*\* HIGH



\*\*Confidence:\*\* MEDIUM



\*\*CWE:\*\* CWE-502



\### Detection



Identifies:



\- `yaml.load()`

\- `ruamel.yaml.load()`



The analyzer checks whether an explicitly supplied loader resolves to `SafeLoader` or `CSafeLoader`.



Calls without a verified safe loader are flagged.



\### Security Risk



Unsafe YAML loading can construct arbitrary Python objects from YAML input.



\### Recommended Remediation



\- Prefer `yaml.safe\_load()`.

\- Explicitly configure `yaml.SafeLoader` where appropriate.

\- Validate the resulting data.

\- Avoid loading YAML from untrusted sources using unsafe constructors.



\---



\## SEC005 — Weak Cryptographic Hash Algorithm



\*\*Category:\*\* Cryptography



\*\*Severity:\*\* MEDIUM



\*\*Confidence:\*\* MEDIUM



\*\*CWE:\*\* CWE-328



\### Detection



Identifies function calls whose final function name is:



\- `md5`

\- `sha1`



\### Security Risk



MD5 and SHA-1 have known collision weaknesses and should not be used where collision resistance is required.



\### Recommended Remediation



For general cryptographic hashing:



\- Prefer SHA-256.

\- Consider SHA-3 where appropriate.



For password storage:



\- Use a dedicated password hashing algorithm such as Argon2id, scrypt, or bcrypt.

\- Do not store passwords using ordinary fast cryptographic hashes.



\---



\## SEC006 — Possible Hardcoded Credential



\*\*Category:\*\* Secrets Management



\*\*Severity:\*\* HIGH



\*\*Confidence:\*\* MEDIUM



\*\*CWE:\*\* CWE-798



\### Detection



Checks assignments to variable names containing credential-related terms:



\- `password`

\- `passwd`

\- `secret`

\- `token`

\- `api\_key`

\- `apikey`

\- `access\_key`

\- `private\_key`

\- `client\_secret`



The assigned value must be a literal string of at least eight non-whitespace characters.



Known placeholder values and certain example-style values are excluded.



\### Security Risk



Hardcoded credentials may be exposed through source control, logs, or accidental distribution of application code.



\### Recommended Remediation



\- Load credentials from environment variables.

\- Use a dedicated secrets manager for production systems.

\- Avoid committing real credentials.

\- Rotate any real credential that has been exposed.



\---



\## SEC007 — Potential SQL Injection



\*\*Category:\*\* SQL Injection



\*\*Severity:\*\* HIGH



\*\*Confidence:\*\* MEDIUM



\*\*CWE:\*\* CWE-89



\### Detection



Inspects calls ending in:



\- `.execute()`

\- `.executemany()`



The analyzer looks for SQL expressions constructed using:



\- f-strings

\- string concatenation or other binary string expressions



It checks for SQL-related keywords such as `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `FROM`, and `WHERE`.



Basic local variable tracking is supported for dynamically constructed SQL expressions.



\### Security Risk



Constructing SQL statements through string formatting or concatenation can allow untrusted values to modify query structure.



\### Recommended Remediation



\- Use parameterized SQL queries.

\- Bind values separately from SQL statements.

\- Avoid inserting user-controlled values directly into SQL strings.

\- Validate and constrain external inputs.



\---



\## Analysis Methodology



RepoSentry's security analyzer:



1\. Reads Python source files as UTF-8 text.

2\. Parses source code using Python's `ast` module.

3\. Traverses the resulting syntax tree.

4\. Identifies supported security-sensitive patterns.

5\. Records source location, evidence, severity, confidence, category, description, remediation, and CWE identifier.

6\. Removes duplicate findings for the same rule and source location.

7\. Sorts findings by line number, column, and rule identifier.



\### Finding Metadata



Each finding includes:



| Field | Description |

|---|---|

| `rule\_id` | Unique security rule identifier |

| `title` | Finding title |

| `severity` | Risk severity |

| `confidence` | Detection confidence |

| `category` | Security category |

| `file\_path` | Source file |

| `line\_number` | Finding line |

| `column` | Source column |

| `evidence` | Relevant source expression |

| `description` | Explanation of the potential risk |

| `remediation` | Recommended corrective action |

| `cwe` | Related Common Weakness Enumeration identifier |



\## Known Limitations



The analyzer is intentionally a lightweight static analysis engine.



\- It does not execute repository code.

\- It does not perform complete program data-flow analysis.

\- It does not prove that detected patterns are exploitable.

\- It does not understand every possible obfuscation or dynamically constructed expression.

\- SQL detection uses a limited set of keywords and basic local variable tracking.

\- Credential detection relies on variable names and literal string characteristics.

\- Security findings require contextual review.

\- Unsupported languages and patterns are outside the current rule coverage.



A clean scan does not guarantee that a repository is free from security vulnerabilities.



\## Rule Coverage



\*\*Current implemented coverage: 7 Python security rules.\*\*



| Category | Implemented Rules |

|---|---|

| Code Injection | SEC001 |

| Command Injection | SEC002 |

| Insecure Deserialization | SEC003, SEC004 |

| Cryptography | SEC005 |

| Secrets Management | SEC006 |

| SQL Injection | SEC007 |



This reference describes the implementation in `backend/app/analyzers/security\_analyzer.py`.



