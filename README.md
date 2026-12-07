\# RepoSentry



\*\*Local-First Repository Code Intelligence, Static Security Analysis, and Risk Assessment\*\*



RepoSentry is a developer-focused repository analysis platform built with Python, FastAPI, React, and TypeScript. It combines Python code intelligence, static security checks, code quality insights, risk assessment, remediation guidance, and historical scan comparison in one interactive dashboard.



The application analyzes local repository directories without executing their source code. Scan reports are stored in a local SQLite database.



\## Overview



RepoSentry helps developers understand the structure, security posture, and maintainability of Python repositories.



Its analysis workflow combines:



\- Repository discovery and source-file scanning

\- Python structural and code quality analysis

\- Rule-based static security analysis

\- Security risk assessment

\- Remediation guidance

\- Historical scan storage and comparison



\## Key Features



\### 1. Repository Analysis



\- Scan a local repository directory.

\- Discover repository files.

\- Analyze Python source files.

\- Generate structured analysis reports.

\- Store completed scans locally.



\### 2. Python Code Intelligence



\- Function and class discovery

\- Qualified function names

\- Source-line information

\- Function complexity and structural metrics

\- Code quality insights



\### 3. Static Security Analysis



RepoSentry includes seven implemented Python security rules, SEC001–SEC007.



The rules identify selected insecure coding patterns, including:



\- SQL injection risks

\- Command injection risks

\- Code injection risks

\- Insecure deserialization patterns

\- Hardcoded secrets

\- Cryptographic weaknesses



These are rule-based static checks, not a complete security audit. Findings require developer review and validation.



\### 4. Risk Analytics



\- Security severity aggregation

\- Risk scoring

\- Finding categorization

\- Risk-level summaries

\- High-confidence finding indicators



\### 5. Remediation Guidance



\- Rule-specific remediation playbooks

\- Finding prioritization

\- Recommended secure coding practices

\- Guidance for addressing detected issues



\### 6. Scan History



\- Persistent local scan records

\- Repository-based history

\- Paginated scan retrieval

\- Historical report inspection

\- Comparison between two scans of the same repository



\### 7. Code Quality Insights



RepoSentry includes Python quality rules under the QUALITY001–QUALITY005 identifiers.



The quality analysis provides additional insight into code structure and maintainability.



\## Technology Stack



| Layer | Technology |

|---|---|

| Backend | Python |

| API | FastAPI |

| Data validation | Pydantic |

| Database | SQLite |

| Frontend | React 19 |

| Language | TypeScript |

| Build tool | Vite |

| Charts | Recharts |

| Icons | Lucide React |

| Testing | Pytest, HTTPX |

| Code quality | Ruff, ESLint |



\## Architecture



```text

&#x20;                Developer

&#x20;                    |

&#x20;                    v

&#x20;         React + TypeScript Frontend

&#x20;                    |

&#x20;                 HTTP API

&#x20;                    |

&#x20;                    v

&#x20;            FastAPI Backend

&#x20;                    |

&#x20;         Repository Analysis Engine

&#x20;                    |

&#x20;       +------------+-------------+

&#x20;       |            |             |

&#x20;       v            v             v

&#x20;  Repository    Python Code    Static Security

&#x20;   Scanner      Intelligence     Analyzer

&#x20;       |            |             |

&#x20;       +------------+-------------+

&#x20;                    |

&#x20;                    v

&#x20;               Risk Engine

&#x20;                    |

&#x20;                    v

&#x20;            Analysis Report

&#x20;                    |

&#x20;         +----------+----------+

&#x20;         |                     |

&#x20;         v                     v

&#x20;   Remediation            SQLite Database

&#x20;    Guidance               Scan History

&#x20;                               |

&#x20;                               v

&#x20;                        Historical Comparison

```



\## Project Structure



```text

RepoSentry/

|

├── backend/

│   ├── app/

│   │   ├── analyzers/

│   │   ├── api/

│   │   ├── core/

│   │   ├── models/

│   │   └── services/

│   │

│   ├── tests/

│   ├── requirements.txt

│   └── requirements-dev.txt

│

├── frontend/

│   ├── public/

│   ├── src/

│   ├── package.json

│   ├── package-lock.json

│   └── README.md

│

├── docs/

├── reports/

├── .gitignore

└── README.md

```



\## Requirements



\- Python 3.13 recommended

\- Node.js and npm

\- Windows, Linux, or macOS

\- Git



\## Installation and Setup



\### 1. Clone the repository



```bash

git clone https://github.com/YOUR\_USERNAME

