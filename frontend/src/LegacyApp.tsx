
import { useMemo, useState, type FormEvent, type ReactNode, type CSSProperties } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  ChevronRight,
  CircleDot,
  Code2,
  ExternalLink,
  FileCode2,
  FolderGit2,
  Gauge,
  GitBranch,
  Layers3,
  LayoutDashboard,
  Loader2,
  LockKeyhole,
  Play,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
  BookOpen,
  ClipboardCheck,
} from "lucide-react";
import {
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from "recharts";
import "./App.css";

type Finding = {
  rule_id: string;
  title: string;
  severity: string;
  confidence: string;
  category: string;
  file_path: string;
  line_number: number;
  column?: number;
  evidence?: string;
  description: string;
  remediation: string;
  cwe?: string | null;
};

type FunctionInfo = {
  name: string;
  qualified_name?: string;
  line_start: number;
  line_end: number;
  lines_of_code: number;
  parameter_count: number;
  complexity: number;
  nesting_depth: number;
  is_async: boolean;
};

type ClassInfo = {
  name: string;
  line_start: number;
  line_end: number;
  method_count: number;
  base_classes: string[];
  is_dataclass: boolean;
};

type PythonAnalysis = {
  file_path: string;
  success: boolean;
  metrics: {
    total_lines: number;
    code_lines: number;
    comment_lines: number;
    blank_lines: number;
    total_functions: number;
    total_classes: number;
    total_imports: number;
    average_complexity: number;
    maximum_complexity: number;
  };
  functions: FunctionInfo[];
  classes: ClassInfo[];
  imports: {
    module: string;
    imported_names: string[];
    line_number: number;
    is_relative: boolean;
  }[];
  syntax_error?: string | null;
  errors: string[];
};

type ScanFile = {
  path: string;
  name: string;
  extension: string;
  language: string;
  size_bytes: number;
};

type ScanData = {
  root_path: string;
  total_files: number;
  total_size_bytes: number;
  skipped_files: number;
  skipped_directories: number;
  language_breakdown: Record<string, number>;
  files: ScanFile[];
  errors: string[];
};

type RiskAssessment = {
  risk_score: number;
  risk_level: string;
  total_findings: number;
  severity_counts: Record<string, number>;
  confidence_counts: Record<string, number>;
  category_counts: Record<string, number>;
  highest_risk_categories: unknown[];
  finding_risks: unknown[];
  score_breakdown: Record<string, unknown>;
  recommendations: string[];
};

type ScanResponse = {
  repository_path: string;
  success: boolean;
  summary: {
    total_python_files: number;
    analyzed_python_files: number;
    failed_python_files: number;
    total_security_findings: number;
    risk_score: number;
    risk_level: string;
  };
  scan: ScanData;
  python_analyses: PythonAnalysis[];
  security_findings: Finding[];
  risk_assessment: RiskAssessment;
  analysis_errors: string[];
  errors: string[];
};

type RemediationPlaybook = {
  title: string;
  whyItMatters: string;
  recommendedActions: string[];
  secureExample: string;
  caution: string;
  priority: string;
};

const severityColors: Record<string, string> = {
  CRITICAL: "#f05268",
  HIGH: "#ff9f43",
  MEDIUM: "#f5c451",
  LOW: "#42c9a5",
};

const navigation = [
  { label: "Overview", icon: LayoutDashboard },
  { label: "Security Findings", icon: ShieldAlert },
  { label: "Code Intelligence", icon: Code2 },
  { label: "Risk Analytics", icon: BarChart3 },
  { label: "Remediation", icon: CheckCircle2 },
];

const remediationPlaybooks: Record<string, RemediationPlaybook> = {
  SEC001: {
    title: "Avoid dynamic code execution",
    whyItMatters:
      "eval() and exec() interpret strings as Python code. If attacker-controlled data reaches these functions, the application may execute unintended operations with its process privileges.",
    recommendedActions: [
      "Remove eval() and exec() wherever possible.",
      "Use explicit functions or allowlisted operations instead of interpreting input as code.",
      "For Python literal data only, consider ast.literal_eval() rather than eval().",
      "Validate input against the expected data structure and type.",
    ],
    secureExample: `# Avoid evaluating user-controlled Python code
# unsafe: result = eval(user_input)

# For Python literal data only:
import ast

user_input = "[1, 2, 3]"
result = ast.literal_eval(user_input)

# For application operations, prefer an allowlist:
operations = {
    "add": lambda a, b: a + b,
    "multiply": lambda a, b: a * b,
}

operation = "add"
if operation not in operations:
    raise ValueError("Unsupported operation")

result = operations[operation](2, 3)`,
    caution:
      "ast.literal_eval() is suitable only for Python literals. It is not a general replacement for arbitrary program execution and should still be used with input-size and resource limits.",
    priority: "High",
  },
  SEC002: {
    title: "Avoid shell-based command construction",
    whyItMatters:
      "Launching subprocesses with shell=True can allow shell metacharacters in externally influenced input to change the command being executed.",
    recommendedActions: [
      "Prefer shell=False, which is the default.",
      "Pass the executable and arguments as a list.",
      "Avoid building commands by concatenating strings.",
      "Validate arguments against an explicit allowlist.",
      "Use timeouts and handle subprocess errors.",
    ],
    secureExample: `import subprocess

# Avoid:
# subprocess.run(user_command, shell=True)

# Prefer a fixed executable and separate arguments:
result = subprocess.run(
    ["git", "status", "--short"],
    shell=False,
    capture_output=True,
    text=True,
    timeout=10,
    check=True,
)`,
    caution:
      "Using an argument list reduces shell-injection risk but does not automatically make every argument safe. Validate user-controlled arguments and restrict which executables can be launched.",
    priority: "High",
  },
  SEC003: {
    title: "Do not deserialize untrusted pickle data",
    whyItMatters:
      "Pickle can invoke object reconstruction behavior during deserialization. Loading attacker-controlled pickle data can execute arbitrary code in the application's process.",
    recommendedActions: [
      "Never unpickle data received from untrusted users or external systems.",
      "Use JSON for ordinary structured data where possible.",
      "Validate the schema and types of decoded data.",
      "Restrict pickle usage to trusted, controlled data sources.",
      "Review existing storage and message-processing boundaries.",
    ],
    secureExample: `import json

# Prefer a non-executable data format:
payload = '{"username": "alice", "active": true}'

data = json.loads(payload)

if not isinstance(data, dict):
    raise ValueError("Expected an object")

username = data.get("username")
if not isinstance(username, str):
    raise ValueError("Invalid username")`,
    caution:
      "JSON avoids pickle's arbitrary object reconstruction behavior, but it does not eliminate validation requirements. Validate size, structure, types, and business rules.",
    priority: "High",
  },
  SEC004: {
    title: "Use a safe YAML loader",
    whyItMatters:
      "YAML loaders that construct arbitrary Python objects can introduce unsafe deserialization behavior when processing untrusted documents.",
    recommendedActions: [
      "Use yaml.safe_load() for ordinary YAML data.",
      "Avoid unsafe loaders for user-supplied documents.",
      "Validate the resulting structure and expected fields.",
      "Apply size and resource limits to externally supplied YAML.",
    ],
    secureExample: `import yaml

yaml_text = """
service:
  name: inventory
  enabled: true
"""

data = yaml.safe_load(yaml_text)

if not isinstance(data, dict):
    raise ValueError("Expected a YAML mapping")

service = data.get("service")
if not isinstance(service, dict):
    raise ValueError("Invalid service configuration")`,
    caution:
      "Safe loading prevents arbitrary Python object construction, but the resulting values still need schema validation and application-level checks.",
    priority: "High",
  },
  SEC005: {
    title: "Replace weak cryptographic hashing",
    whyItMatters:
      "MD5 and SHA-1 have known collision weaknesses. They are unsuitable where modern collision resistance is required.",
    recommendedActions: [
      "Use SHA-256 or SHA-3 for general-purpose cryptographic hashing.",
      "Do not use a fast general-purpose hash for password storage.",
      "Use Argon2id, scrypt, bcrypt, or an appropriately configured PBKDF2 implementation for passwords.",
      "Review whether the hash is used for security, integrity, or non-security identification.",
    ],
    secureExample: `import hashlib

message = b"important application data"

# General-purpose cryptographic digest:
digest = hashlib.sha256(message).hexdigest()

print(digest)

# Password storage should instead use a dedicated
# password-hashing implementation such as Argon2id.`,
    caution:
      "SHA-256 is appropriate for many general-purpose digest uses, but it is not a password-hashing replacement. Password storage needs a dedicated, salted, deliberately expensive password-hashing algorithm.",
    priority: "Medium",
  },
  SEC006: {
    title: "Remove hardcoded credentials",
    whyItMatters:
      "Credentials embedded in source code can be exposed through repository access, code review systems, backups, logs, or accidental publication.",
    recommendedActions: [
      "Remove credentials from source code and configuration files.",
      "Load secrets through environment variables or an appropriate secrets manager.",
      "Rotate any real credential that may have been committed.",
      "Review repository history because deleting a secret from the latest commit does not remove earlier copies.",
      "Use least-privilege credentials and restrict access.",
    ],
    secureExample: `import os

# Do not store a real password in source code.
database_password = os.getenv("DATABASE_PASSWORD")

if not database_password:
    raise RuntimeError(
        "DATABASE_PASSWORD is not configured"
    )

# Supply the environment variable through
# your deployment or local development environment.`,
    caution:
      "Environment variables reduce hardcoding in source files but are not a complete secrets-management system. Protect process environments, deployment configuration, logs, and access permissions.",
    priority: "High",
  },
  SEC007: {
    title: "Use parameterized SQL queries",
    whyItMatters:
      "Constructing SQL statements through formatting or concatenation can allow input values to alter query structure, potentially enabling unauthorized database operations or data exposure.",
    recommendedActions: [
      "Use parameterized queries supported by the database driver.",
      "Pass user-controlled values separately from the SQL statement.",
      "Avoid string formatting and concatenation for SQL values.",
      "Use allowlists for dynamic table names, column names, and sort directions because these identifiers generally cannot be bound as ordinary parameters.",
      "Use database accounts with only the permissions required.",
    ],
    secureExample: `# Example using a DB-API style cursor:
username = "alice"

# Avoid:
# query = f"SELECT * FROM users WHERE username = '{username}'"
# cursor.execute(query)

# Prefer bound parameters:
cursor.execute(
    "SELECT * FROM users WHERE username = ?",
    (username,),
)

# Placeholder syntax varies by database driver.
# Follow the syntax supported by your driver.`,
    caution:
      "Parameter placeholder syntax varies between database drivers. Parameters protect values, not arbitrary SQL identifiers. Validate dynamic identifiers separately using an allowlist.",
    priority: "High",
  },
};

function formatBytes(bytes: number) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), 3);
  return `${(bytes / 1024 ** index).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function severityClass(value: string) {
  return value.toLowerCase();
}

function getPlaybook(ruleId: string): RemediationPlaybook {
  return remediationPlaybooks[ruleId] ?? {
    title: "Review this security finding",
    whyItMatters:
      "This finding was identified by a RepoSentry static security rule. Review the code and surrounding application context before deciding on a fix.",
    recommendedActions: [
      "Inspect the evidence and affected code.",
      "Determine whether untrusted input can reach the reported operation.",
      "Apply the remediation guidance supplied by the analyzer.",
      "Add a regression test for the corrected behavior.",
    ],
    secureExample:
      "# No rule-specific example is currently available.\n# Review the finding and its remediation guidance.",
    caution:
      "Static analysis findings require contextual review. Detection alone does not prove exploitability.",
    priority: "Review",
  };
}

function App() {
  const [activePage, setActivePage] = useState("Overview");
  const [repositoryPath, setRepositoryPath] = useState("");
  const [result, setResult] = useState<ScanResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [copiedRule, setCopiedRule] = useState("");

  const findings = useMemo(
  () => result?.security_findings ?? [],
  [result],
);
  const analyses = result?.python_analyses ?? [];
  const summary = result?.summary;
  const assessment = result?.risk_assessment;

  const severityData = useMemo(() => {
    const counts = assessment?.severity_counts ?? {};
    return ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((name) => ({
      name,
      value:
        counts[name] ??
        findings.filter((item) => item.severity.toUpperCase() === name).length,
      color: severityColors[name],
    }));
  }, [assessment, findings]);

  const languageData = useMemo(
    () =>
      Object.entries(result?.scan?.language_breakdown ?? {})
        .map(([name, value]) => ({ name, value }))
        .sort((a, b) => b.value - a.value),
    [result],
  );

  const allFunctions = analyses.flatMap((analysis) =>
    analysis.functions.map((fn) => ({
      ...fn,
      file_path: analysis.file_path,
    })),
  );

  const allClasses = analyses.flatMap((analysis) =>
    analysis.classes.map((item) => ({
      ...item,
      file_path: analysis.file_path,
    })),
  );

  const filteredFindings = findings.filter((item) => {
    const matchesSeverity =
      filter === "ALL" || item.severity.toUpperCase() === filter;
    const term = search.toLowerCase();
    const matchesSearch =
      !term ||
      `${item.title} ${item.rule_id} ${item.file_path} ${item.category}`
        .toLowerCase()
        .includes(term);
    return matchesSeverity && matchesSearch;
  });

  const findingRuleIds = new Set(findings.map((item) => item.rule_id));
  const affectedPlaybooks = Object.entries(remediationPlaybooks).filter(
    ([ruleId]) => findingRuleIds.has(ruleId),
  );

  const sortedRemediationFindings = [...findings].sort((a, b) => {
    const order: Record<string, number> = {
      CRITICAL: 0,
      HIGH: 1,
      MEDIUM: 2,
      LOW: 3,
    };
    return (
      (order[a.severity.toUpperCase()] ?? 4) -
      (order[b.severity.toUpperCase()] ?? 4)
    );
  });

  async function runScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (!repositoryPath.trim()) {
      setError("Enter the full path to a local repository.");
      return;
    }

    setLoading(true);
    setError("");
    setSelectedFinding(null);

    try {
      const response = await fetch("/api/v1/analysis/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repository_path: repositoryPath.trim(),
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || data.message || `Scan failed (${response.status})`,
        );
      }

      setResult(data as ScanResponse);
      setActivePage("Overview");
    } catch (err) {
      setError(
        err instanceof Error
          ? `${err.message}. Check that the RepoSentry backend is running on 127.0.0.1:8000.`
          : "Unable to connect to the RepoSentry API.",
      );
    } finally {
      setLoading(false);
    }
  }

  async function copyExample(ruleId: string, example: string) {
    try {
      await navigator.clipboard.writeText(example);
      setCopiedRule(ruleId);
      window.setTimeout(() => setCopiedRule(""), 1800);
    } catch {
      setError("Clipboard access was unavailable. Select and copy the example manually.");
    }
  }

  const totalFunctions = analyses.reduce(
    (sum, item) => sum + item.metrics.total_functions,
    0,
  );
  const totalClasses = analyses.reduce(
    (sum, item) => sum + item.metrics.total_classes,
    0,
  );
  const totalImports = analyses.reduce(
    (sum, item) => sum + item.metrics.total_imports,
    0,
  );
  const totalLines = analyses.reduce(
    (sum, item) => sum + item.metrics.total_lines,
    0,
  );
  const avgComplexity = analyses.length
    ? analyses.reduce(
        (sum, item) => sum + item.metrics.average_complexity,
        0,
      ) / analyses.length
    : 0;

  const riskLevel = summary?.risk_level ?? "—";
  const riskScore = summary?.risk_score ?? 0;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <Shield size={23} strokeWidth={2.3} />
          </div>
          <div>
            <div className="brand-name">
              Repo<span>Sentry</span>
            </div>
            <div className="brand-caption">CODE INTELLIGENCE PLATFORM</div>
          </div>
        </div>

        <div className="workspace-label">WORKSPACE</div>
        <div className="workspace-card">
          <div className="workspace-icon">
            <FolderGit2 size={18} />
          </div>
          <div className="workspace-copy">
            <strong>Local environment</strong>
            <span>{result ? "Repository analyzed" : "Awaiting repository"}</span>
          </div>
          <CircleDot
            size={12}
            className={result ? "status-live" : "status-idle"}
          />
        </div>

        <div className="nav-label">ANALYSIS</div>
        <nav className="nav-list">
          {navigation.map(({ label, icon: Icon }) => (
            <button
              key={label}
              className={`nav-item ${activePage === label ? "active" : ""}`}
              onClick={() => setActivePage(label)}
            >
              <Icon size={18} />
              <span>{label}</span>
              {label === "Security Findings" && findings.length > 0 && (
                <span className="nav-count">{findings.length}</span>
              )}
              {label === "Remediation" && findings.length > 0 && (
                <span className="nav-count">{findings.length}</span>
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="backend-status">
            <span className="pulse-dot" />
            <div>
              <strong>Local analysis engine</strong>
              <small>API integration enabled</small>
            </div>
          </div>
          <div className="sidebar-version">
            <span>RepoSentry</span>
            <span>v1.0.0</span>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Workspace</span>
            <ChevronRight size={14} />
            <strong>{activePage}</strong>
          </div>
          <div className="topbar-right">
            <div className="environment-pill">
              <span /> LOCAL ENVIRONMENT
            </div>
            <button
              className="icon-button"
              title="Refresh page"
              onClick={() => window.location.reload()}
            >
              <RefreshCw size={17} />
            </button>
            <div className="avatar">RS</div>
          </div>
        </header>

        <div className="page-content">
          <section className="welcome-row">
            <div>
              <div className="eyebrow">
                <span className="eyebrow-line" /> SECURITY INTELLIGENCE
              </div>
              <h1>
                {activePage === "Overview" ? "Repository overview" : activePage}
              </h1>
              <p className="page-subtitle">
                {activePage === "Overview"
                  ? "Understand your codebase. Detect risks. Build with confidence."
                  : `Explore ${activePage.toLowerCase()} from your latest repository analysis.`}
              </p>
            </div>
            <div className="scan-time">
              <div className="scan-time-icon">
                <Activity size={16} />
              </div>
              <div>
                <span>ANALYSIS STATUS</span>
                <strong>{result ? "Analysis complete" : "Waiting for scan"}</strong>
              </div>
            </div>
          </section>

          <section className="scan-panel">
            <div className="scan-panel-heading">
              <div className="scan-icon">
                <Terminal size={19} />
              </div>
              <div>
                <h2>Scan a repository</h2>
                <p>
                  Analyze a local codebase with RepoSentry&apos;s static analysis
                  engine.
                </p>
              </div>
              <span className="scan-mode">
                <LockKeyhole size={12} /> LOCAL ONLY
              </span>
            </div>

            <form className="scan-form" onSubmit={runScan}>
              <div className="path-input-wrap">
                <FolderGit2 size={17} />
                <input
                  value={repositoryPath}
                  onChange={(event) => setRepositoryPath(event.target.value)}
                  placeholder="Enter absolute path — e.g. C:\Users\YourName\Desktop\MyProject"
                  aria-label="Repository path"
                />
              </div>
              <button className="scan-button" disabled={loading}>
                {loading ? (
                  <Loader2 size={17} className="spin" />
                ) : (
                  <Play size={16} fill="currentColor" />
                )}
                {loading ? "Analyzing..." : "Run analysis"}
              </button>
            </form>

            {error && (
              <div className="error-message">
                <AlertCircle size={16} />
                {error}
              </div>
            )}

            {result && (
              <div className="scan-success">
                <CheckCircle2 size={15} />
                Latest scan: <strong>{result.repository_path}</strong>
                <span>{result.scan?.total_files ?? 0} files discovered</span>
              </div>
            )}
          </section>

          {!result ? (
            <EmptyDashboard />
          ) : (
            <>
              {activePage === "Overview" && (
                <>
                  <div className="section-heading">
                    <div>
                      <h2>Security at a glance</h2>
                      <p>Live metrics from your latest repository scan</p>
                    </div>
                    <span className="data-source">
                      <span /> REAL SCAN DATA
                    </span>
                  </div>

                  <section className="metric-grid">
                    <MetricCard
                      icon={<FileCode2 />}
                      label="Python files"
                      value={summary?.total_python_files ?? 0}
                      detail={`${summary?.analyzed_python_files ?? 0} analyzed`}
                      tone="blue"
                    />
                    <MetricCard
                      icon={<ShieldAlert />}
                      label="Security findings"
                      value={summary?.total_security_findings ?? 0}
                      detail="Detected by security rules"
                      tone="red"
                    />
                    <MetricCard
                      icon={<Code2 />}
                      label="Functions"
                      value={totalFunctions}
                      detail={`${totalClasses} classes discovered`}
                      tone="purple"
                    />
                    <MetricCard
                      icon={<Gauge />}
                      label="Risk score"
                      value={`${riskScore}/100`}
                      detail={`Risk level: ${riskLevel}`}
                      tone="amber"
                    />
                  </section>

                  <section className="dashboard-grid">
                    <div className="panel risk-panel">
                      <PanelTitle
                        title="Risk assessment"
                        subtitle="Aggregate repository risk score"
                        icon={<Gauge size={17} />}
                      />
                      <div className="risk-gauge-wrap">
                        <div
                          className="risk-gauge"
                          style={
                            {
                              "--risk-angle": `${Math.min(100, Math.max(0, riskScore)) * 3.6}deg`,
                            } as CSSProperties
                          }
                        >
                          <div className="gauge-inner">
                            <strong>{riskScore}</strong>
                            <span>OUT OF 100</span>
                          </div>
                        </div>
                      </div>
                      <div className="risk-level-row">
                        <span
                          className={`severity-badge ${severityClass(riskLevel)}`}
                        >
                          {riskLevel}
                        </span>
                        <span>Calculated risk level</span>
                      </div>
                      <div className="risk-footnote">
                        Prioritization score based on detected findings and
                        confidence weights.
                      </div>
                    </div>

                    <div className="panel">
                      <PanelTitle
                        title="Finding distribution"
                        subtitle="Security findings by severity"
                        icon={<BarChart3 size={17} />}
                      />
                      {findings.length ? (
                        <>
                          <div className="severity-chart">
                            <ResponsiveContainer width="100%" height={190}>
                              <PieChart>
                                <Pie
                                  data={severityData.filter((item) => item.value > 0)}
                                  dataKey="value"
                                  nameKey="name"
                                  innerRadius={57}
                                  outerRadius={81}
                                  paddingAngle={4}
                                  stroke="none"
                                >
                                  {severityData
                                    .filter((item) => item.value > 0)
                                    .map((item) => (
                                      <Cell key={item.name} fill={item.color} />
                                    ))}
                                </Pie>
                                <Tooltip
                                  contentStyle={{
                                    background: "#151d2b",
                                    border: "1px solid #29364a",
                                    borderRadius: 10,
                                    color: "#fff",
                                  }}
                                />
                              </PieChart>
                            </ResponsiveContainer>
                            <div className="donut-center">
                              <strong>{findings.length}</strong>
                              <span>FINDINGS</span>
                            </div>
                          </div>
                          <div className="severity-legend">
                            {severityData.map((item) => (
                              <div key={item.name}>
                                <span style={{ background: item.color }} />
                                {item.name}
                                <strong>{item.value}</strong>
                              </div>
                            ))}
                          </div>
                        </>
                      ) : (
                        <ChartEmpty message="No security findings were detected in this scan." />
                      )}
                    </div>

                    <div className="panel">
                      <PanelTitle
                        title="Codebase composition"
                        subtitle="Files discovered by language"
                        icon={<Layers3 size={17} />}
                      />
                      {languageData.length ? (
                        <div className="language-list">
                          {languageData.slice(0, 7).map((item, index) => {
                            const total = languageData.reduce(
                              (sum, row) => sum + row.value,
                              0,
                            );
                            return (
                              <div className="language-row" key={item.name}>
                                <div className="language-name">
                                  <span className={`language-dot dot-${index % 5}`} />
                                  {item.name}
                                  <strong>{item.value}</strong>
                                </div>
                                <div className="language-track">
                                  <span
                                    style={{
                                      width: `${(item.value / total) * 100}%`,
                                    }}
                                  />
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      ) : (
                        <ChartEmpty message="No language statistics available." />
                      )}
                      <div className="panel-footnote">
                        {result.scan?.total_files ?? 0} files discovered ·{" "}
                        {formatBytes(result.scan?.total_size_bytes ?? 0)} total
                      </div>
                    </div>

                    <div className="panel">
                      <PanelTitle
                        title="Code intelligence"
                        subtitle="Structural metrics from Python analysis"
                        icon={<Code2 size={17} />}
                      />
                      <div className="code-metrics">
                        <div>
                          <span>Total lines</span>
                          <strong>{totalLines.toLocaleString()}</strong>
                        </div>
                        <div>
                          <span>Classes</span>
                          <strong>{totalClasses}</strong>
                        </div>
                        <div>
                          <span>Imports</span>
                          <strong>{totalImports}</strong>
                        </div>
                        <div>
                          <span>Avg. complexity</span>
                          <strong>{avgComplexity.toFixed(2)}</strong>
                        </div>
                      </div>
                      <div className="panel-footnote">
                        {summary?.analyzed_python_files ?? 0} Python files analyzed
                      </div>
                    </div>
                  </section>

                  <section className="panel recent-findings-panel">
                    <div className="panel-heading-row">
                      <PanelTitle
                        title="Recent security findings"
                        subtitle="Issues identified by static analysis"
                        icon={<ShieldAlert size={17} />}
                      />
                      <button
                        className="text-button"
                        onClick={() => setActivePage("Security Findings")}
                      >
                        View all <ChevronRight size={14} />
                      </button>
                    </div>
                    <FindingsTable
                      items={findings.slice(0, 5)}
                      onSelect={setSelectedFinding}
                    />
                  </section>
                </>
              )}

              {activePage === "Security Findings" && (
                <section className="panel full-panel">
                  <div className="panel-heading-row">
                    <PanelTitle
                      title="Security findings"
                      subtitle={`${findings.length} finding(s) identified in this repository`}
                      icon={<ShieldAlert size={17} />}
                    />
                    <div className="table-controls">
                      <div className="search-box">
                        <Search size={15} />
                        <input
                          value={search}
                          onChange={(e) => setSearch(e.target.value)}
                          placeholder="Search findings..."
                        />
                      </div>
                      <select
                        value={filter}
                        onChange={(e) => setFilter(e.target.value)}
                      >
                        <option value="ALL">All severities</option>
                        <option value="CRITICAL">Critical</option>
                        <option value="HIGH">High</option>
                        <option value="MEDIUM">Medium</option>
                        <option value="LOW">Low</option>
                      </select>
                    </div>
                  </div>
                  <FindingsTable
                    items={filteredFindings}
                    onSelect={setSelectedFinding}
                  />
                </section>
              )}

              {activePage === "Code Intelligence" && (
                <>
                  <section className="metric-grid">
                    <MetricCard
                      icon={<Code2 />}
                      label="Functions"
                      value={totalFunctions}
                      detail="Across analyzed Python files"
                      tone="blue"
                    />
                    <MetricCard
                      icon={<Layers3 />}
                      label="Classes"
                      value={totalClasses}
                      detail="Classes identified"
                      tone="purple"
                    />
                    <MetricCard
                      icon={<GitBranch />}
                      label="Imports"
                      value={totalImports}
                      detail="Import statements"
                      tone="amber"
                    />
                    <MetricCard
                      icon={<Activity />}
                      label="Avg. complexity"
                      value={avgComplexity.toFixed(2)}
                      detail="Approximate per-file average"
                      tone="green"
                    />
                  </section>

                  <section className="panel full-panel">
                    <PanelTitle
                      title="Function inventory"
                      subtitle="Functions extracted through Python AST analysis"
                      icon={<Code2 size={17} />}
                    />
                    <div className="data-table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>FUNCTION</th>
                            <th>FILE</th>
                            <th>LINES</th>
                            <th>PARAMETERS</th>
                            <th>COMPLEXITY</th>
                          </tr>
                        </thead>
                        <tbody>
                          {allFunctions.length ? (
                            allFunctions.map((fn, index) => (
                              <tr key={`${fn.file_path}-${fn.name}-${index}`}>
                                <td className="mono-name">
                                  {fn.name}
                                  {fn.is_async && <span className="async-tag">ASYNC</span>}
                                </td>
                                <td className="file-cell">{fn.file_path}</td>
                                <td>{fn.line_start}–{fn.line_end}</td>
                                <td>{fn.parameter_count}</td>
                                <td>
                                  <span className={`complexity-tag ${fn.complexity > 10 ? "complex" : ""}`}>
                                    {fn.complexity}
                                  </span>
                                </td>
                              </tr>
                            ))
                          ) : (
                            <tr>
                              <td colSpan={5} className="empty-cell">
                                No function data available.
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </section>

                  <section className="panel full-panel">
                    <PanelTitle
                      title="Class inventory"
                      subtitle="Classes and inheritance information"
                      icon={<Layers3 size={17} />}
                    />
                    <div className="data-table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>CLASS</th>
                            <th>FILE</th>
                            <th>METHODS</th>
                            <th>BASE CLASSES</th>
                            <th>TYPE</th>
                          </tr>
                        </thead>
                        <tbody>
                          {allClasses.length ? (
                            allClasses.map((item, index) => (
                              <tr key={`${item.file_path}-${item.name}-${index}`}>
                                <td className="mono-name">{item.name}</td>
                                <td className="file-cell">{item.file_path}</td>
                                <td>{item.method_count}</td>
                                <td>{item.base_classes.join(", ") || "—"}</td>
                                <td>{item.is_dataclass ? "Dataclass" : "Standard"}</td>
                              </tr>
                            ))
                          ) : (
                            <tr>
                              <td colSpan={5} className="empty-cell">
                                No class data available.
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </section>
                </>
              )}

              {activePage === "Risk Analytics" && (
                <>
                  <section className="metric-grid">
                    <MetricCard
                      icon={<Gauge />}
                      label="Risk score"
                      value={`${riskScore}/100`}
                      detail={riskLevel}
                      tone="amber"
                    />
                    <MetricCard
                      icon={<ShieldAlert />}
                      label="Total findings"
                      value={findings.length}
                      detail="All detected severities"
                      tone="red"
                    />
                    <MetricCard
                      icon={<CheckCircle2 />}
                      label="High confidence"
                      value={assessment?.confidence_counts?.HIGH ?? 0}
                      detail="High-confidence detections"
                      tone="green"
                    />
                    <MetricCard
                      icon={<AlertTriangle />}
                      label="Categories"
                      value={Object.keys(assessment?.category_counts ?? {}).length}
                      detail="Affected security categories"
                      tone="purple"
                    />
                  </section>

                  <section className="dashboard-grid analytics-grid">
                    <div className="panel">
                      <PanelTitle
                        title="Severity breakdown"
                        subtitle="Distribution of detected security issues"
                        icon={<BarChart3 size={17} />}
                      />
                      {findings.length ? (
                        <div className="severity-bars">
                          {severityData.map((item) => (
                            <div className="severity-bar-row" key={item.name}>
                              <span>{item.name}</span>
                              <div>
                                <i
                                  style={{
                                    width: `${findings.length ? (item.value / findings.length) * 100 : 0}%`,
                                    background: item.color,
                                  }}
                                />
                              </div>
                              <strong>{item.value}</strong>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <ChartEmpty message="Run a scan to populate risk analytics." />
                      )}
                    </div>

                    <div className="panel">
                      <PanelTitle
                        title="Category breakdown"
                        subtitle="Findings grouped by security category"
                        icon={<Layers3 size={17} />}
                      />
                      {Object.entries(assessment?.category_counts ?? {}).length ? (
                        <div className="language-list">
                          {Object.entries(assessment?.category_counts ?? {}).map(
                            ([name, value]) => (
                              <div className="language-row" key={name}>
                                <div className="language-name">
                                  {name}
                                  <strong>{value}</strong>
                                </div>
                                <div className="language-track">
                                  <span
                                    style={{
                                      width: `${findings.length ? (Number(value) / findings.length) * 100 : 0}%`,
                                    }}
                                  />
                                </div>
                              </div>
                            ),
                          )}
                        </div>
                      ) : (
                        <ChartEmpty message="No category data available." />
                      )}
                    </div>
                  </section>

                  <section className="panel full-panel">
                    <PanelTitle
                      title="Risk scoring methodology"
                      subtitle="How RepoSentry calculates its prioritization score"
                      icon={<Gauge size={17} />}
                    />
                    <p className="methodology-copy">
                      The risk engine combines severity weights with confidence
                      multipliers and aggregates finding contributions into a
                      score capped at 100. The score is a prioritization aid,
                      not a probability of exploitation or an industry-standard
                      rating.
                    </p>
                    <div className="risk-scale">
                      <span>0–24 · LOW</span>
                      <span>25–49 · MEDIUM</span>
                      <span>50–74 · HIGH</span>
                      <span>75–100 · CRITICAL</span>
                    </div>
                  </section>
                </>
              )}

              {activePage === "Remediation" && (
                <>
                  <section className="metric-grid">
                    <MetricCard
                      icon={<ShieldAlert />}
                      label="Findings to review"
                      value={findings.length}
                      detail="From the latest repository scan"
                      tone="red"
                    />
                    <MetricCard
                      icon={<AlertTriangle />}
                      label="High priority"
                      value={findings.filter((item) => ["CRITICAL", "HIGH"].includes(item.severity.toUpperCase())).length}
                      detail="Critical and high severity"
                      tone="amber"
                    />
                    <MetricCard
                      icon={<BookOpen />}
                      label="Applicable playbooks"
                      value={affectedPlaybooks.length}
                      detail="Rule-specific guidance available"
                      tone="blue"
                    />
                    <MetricCard
                      icon={<ClipboardCheck />}
                      label="Rules supported"
                      value={Object.keys(remediationPlaybooks).length}
                      detail="Documented security checks"
                      tone="green"
                    />
                  </section>

                  <section className="panel full-panel">
                    <PanelTitle
                      title="Remediation priorities"
                      subtitle="Review higher-severity findings first"
                      icon={<ClipboardCheck size={17} />}
                    />
                    {sortedRemediationFindings.length ? (
                      <div className="recommendation-list">
                        {sortedRemediationFindings.map((finding, index) => (
                          <button
                            className="recommendation remediation-priority"
                            key={`${finding.rule_id}-${finding.file_path}-${finding.line_number}-${index}`}
                            onClick={() => setSelectedFinding(finding)}
                          >
                            <div className="recommendation-icon">
                              <AlertTriangle size={17} />
                            </div>
                            <div className="remediation-priority-copy">
                              <strong>{finding.title}</strong>
                              <span>
                                {finding.rule_id} · {finding.file_path} · Line {finding.line_number}
                              </span>
                            </div>
                            <span className={`severity-badge ${severityClass(finding.severity)}`}>
                              {finding.severity}
                            </span>
                            <ChevronRight size={16} />
                          </button>
                        ))}
                      </div>
                    ) : (
                      <ChartEmpty message="No findings were detected. Continue reviewing code changes and running security checks; this result does not prove the repository is vulnerability-free." />
                    )}
                  </section>

                  <section className="panel full-panel">
                    <PanelTitle
                      title="Rule remediation playbooks"
                      subtitle="Secure coding guidance for RepoSentry's supported security rules"
                      icon={<BookOpen size={17} />}
                    />
                    <div className="remediation-playbook-grid">
                      {Object.entries(remediationPlaybooks).map(([ruleId, playbook]) => {
                        const matchingFindings = findings.filter((item) => item.rule_id === ruleId);
                        return (
                          <article className="remediation-playbook" key={ruleId}>
                            <div className="remediation-playbook-top">
                              <span className="finding-rule">{ruleId}</span>
                              <span className={`playbook-status ${matchingFindings.length ? "detected" : "not-detected"}`}>
                                {matchingFindings.length ? `${matchingFindings.length} detected` : "No detection"}
                              </span>
                            </div>
                            <h3>{playbook.title}</h3>
                            <p>{playbook.whyItMatters}</p>
                            <div className="playbook-actions">
                              <strong>Recommended actions</strong>
                              <ul>
                                {playbook.recommendedActions.slice(0, 3).map((action) => (
                                  <li key={action}>{action}</li>
                                ))}
                              </ul>
                            </div>
                            <button
                              className="text-button"
                              onClick={() => {
                                const finding = matchingFindings[0];
                                if (finding) {
                                  setSelectedFinding(finding);
                                } else {
                                  setSelectedFinding({
                                    rule_id: ruleId,
                                    title: playbook.title,
                                    severity: "INFO",
                                    confidence: "REFERENCE",
                                    category: "Security guidance",
                                    file_path: "—",
                                    line_number: 0,
                                    description: playbook.whyItMatters,
                                    remediation: playbook.recommendedActions.join(" "),
                                    cwe: null,
                                  });
                                }
                              }}
                            >
                              Explore playbook <ChevronRight size={14} />
                            </button>
                          </article>
                        );
                      })}
                    </div>
                  </section>

                  <section className="panel full-panel">
                    <PanelTitle
                      title="General risk-engine recommendations"
                      subtitle="Additional repository-level guidance"
                      icon={<ShieldCheck size={17} />}
                    />
                    <div className="recommendation-list">
                      {(assessment?.recommendations ?? []).map((item, index) => (
                        <div className="recommendation" key={`${item}-${index}`}>
                          <div className="recommendation-icon">
                            <CheckCircle2 size={17} />
                          </div>
                          <span>{item}</span>
                        </div>
                      ))}
                      {!assessment?.recommendations?.length && (
                        <ChartEmpty message="No additional repository-level recommendations are available." />
                      )}
                    </div>
                  </section>

                  <div className="bottom-note">
                    <BookOpen size={13} />
                    Playbooks provide defensive coding guidance. Validate each
                    recommendation against the application's actual context.
                  </div>
                </>
              )}

              {activePage !== "Remediation" && (
                <div className="bottom-note">
                  <LockKeyhole size={13} /> Analysis runs locally. RepoSentry does
                  not execute repository code or upload source files.
                </div>
              )}
            </>
          )}
        </div>
      </main>

      {selectedFinding && (
        <div
          className="modal-backdrop"
          onClick={() => setSelectedFinding(null)}
        >
          <div
            className="finding-modal"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="modal-top">
              <span
                className={`severity-badge ${severityClass(selectedFinding.severity)}`}
              >
                {selectedFinding.severity}
              </span>
              <button
                className="icon-button"
                onClick={() => setSelectedFinding(null)}
              >
                <X size={18} />
              </button>
            </div>

            <div className="modal-rule">
              {selectedFinding.rule_id}
              {selectedFinding.cwe ? ` · ${selectedFinding.cwe}` : ""}
            </div>
            <h2>{selectedFinding.title}</h2>
            <p>{selectedFinding.description}</p>

            {selectedFinding.file_path !== "—" && (
              <div className="finding-location">
                <FileCode2 size={15} />
                <span>{selectedFinding.file_path}</span>
                <strong>:{selectedFinding.line_number}</strong>
              </div>
            )}

            {selectedFinding.evidence && (
              <div className="evidence-block">
                <span>DETECTION EVIDENCE</span>
                <code>{selectedFinding.evidence}</code>
              </div>
            )}

            <div className="fix-block">
              <div>
                <CheckCircle2 size={17} /> ANALYZER REMEDIATION
              </div>
              <p>{selectedFinding.remediation}</p>
            </div>

            {(() => {
              const playbook = getPlaybook(selectedFinding.rule_id);
              return (
                <>
                  <div className="playbook-detail">
                    <div className="playbook-detail-heading">
                      <BookOpen size={17} />
                      <strong>Why this matters</strong>
                    </div>
                    <p>{playbook.whyItMatters}</p>
                  </div>

                  <div className="playbook-detail">
                    <div className="playbook-detail-heading">
                      <ClipboardCheck size={17} />
                      <strong>Recommended actions</strong>
                    </div>
                    <ul>
                      {playbook.recommendedActions.map((action) => (
                        <li key={action}>{action}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="evidence-block secure-example-block">
                    <div className="secure-example-heading">
                      <span>SECURE CODING EXAMPLE</span>
                      <button
                        className="text-button"
                        onClick={() => copyExample(selectedFinding.rule_id, playbook.secureExample)}
                      >
                        {copiedRule === selectedFinding.rule_id ? (
                          <><CheckCircle2 size={14} /> Copied</>
                        ) : (
                          <>Copy example <ClipboardCheck size={14} /></>
                        )}
                      </button>
                    </div>
                    <pre><code>{playbook.secureExample}</code></pre>
                  </div>

                  <div className="playbook-caution">
                    <AlertTriangle size={16} />
                    <div>
                      <strong>Implementation note</strong>
                      <p>{playbook.caution}</p>
                    </div>
                  </div>
                </>
              );
            })()}

            <div className="modal-meta">
              <span>
                Confidence: <strong>{selectedFinding.confidence}</strong>
              </span>
              <span>
                Category: <strong>{selectedFinding.category}</strong>
              </span>
            </div>
            {selectedFinding.cwe && (
              <div className="cwe-reference">
                <span>CWE reference</span>
                <a
                  href={`https://cwe.mitre.org/data/definitions/${selectedFinding.cwe.replace("CWE-", "")}.html`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {selectedFinding.cwe} <ExternalLink size={13} />
                </a>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function MetricCard({
  icon,
  label,
  value,
  detail,
  tone,
}: {
  icon: ReactNode;
  label: string;
  value: string | number;
  detail: string;
  tone: string;
}) {
  return (
    <div className="metric-card">
      <div className={`metric-icon ${tone}`}>{icon}</div>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value}</div>
      <div className="metric-detail">{detail}</div>
    </div>
  );
}

function PanelTitle({
  title,
  subtitle,
  icon,
}: {
  title: string;
  subtitle: string;
  icon: ReactNode;
}) {
  return (
    <div className="panel-title-row">
      <div className="panel-title-icon">{icon}</div>
      <div>
        <h3>{title}</h3>
        <p>{subtitle}</p>
      </div>
    </div>
  );
}

function ChartEmpty({ message }: { message: string }) {
  return (
    <div className="chart-empty">
      <div>
        <BarChart3 size={22} />
      </div>
      <span>{message}</span>
    </div>
  );
}

function FindingsTable({
  items,
  onSelect,
}: {
  items: Finding[];
  onSelect: (item: Finding) => void;
}) {
  if (!items.length) {
    return (
      <ChartEmpty message="No matching security findings. This does not prove the repository is vulnerability-free." />
    );
  }

  return (
    <div className="data-table-wrap">
      <table>
        <thead>
          <tr>
            <th>SEVERITY</th>
            <th>RULE / FINDING</th>
            <th>LOCATION</th>
            <th>CONFIDENCE</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items.map((item, index) => (
            <tr
              key={`${item.rule_id}-${item.file_path}-${item.line_number}-${index}`}
              onClick={() => onSelect(item)}
              className="clickable-row"
            >
              <td>
                <span className={`severity-badge ${severityClass(item.severity)}`}>
                  {item.severity}
                </span>
              </td>
              <td>
                <div className="finding-title">{item.title}</div>
                <div className="finding-rule">
                  {item.rule_id} · {item.category}
                </div>
              </td>
              <td>
                <div className="file-cell">{item.file_path}</div>
                <div className="line-cell">Line {item.line_number}</div>
              </td>
              <td>
                <span className="confidence-tag">{item.confidence}</span>
              </td>
              <td>
                <ChevronRight size={16} className="row-chevron" />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EmptyDashboard() {
  return (
    <div className="empty-dashboard">
      <div className="empty-visual">
        <div className="orbit orbit-one" />
        <div className="orbit orbit-two" />
        <div className="empty-shield">
          <ShieldCheck size={46} />
        </div>
        <div className="orbit-dot dot-a" />
        <div className="orbit-dot dot-b" />
        <div className="orbit-dot dot-c" />
      </div>
      <div className="empty-eyebrow">READY WHEN YOU ARE</div>
      <h2>Your repository. Under the microscope.</h2>
      <p>
        Enter a local repository path above and run your first analysis.
        RepoSentry will map your codebase, inspect Python structure, detect
        security patterns and calculate a risk score.
      </p>
      <div className="empty-feature-grid">
        <div>
          <Shield size={19} />
          <strong>Security analysis</strong>
          <span>AST-based security rules</span>
        </div>
        <div>
          <Code2 size={19} />
          <strong>Code intelligence</strong>
          <span>Functions, classes & complexity</span>
        </div>
        <div>
          <BarChart3 size={19} />
          <strong>Risk analytics</strong>
          <span>Severity & confidence scoring</span>
        </div>
      </div>
      <div className="empty-footnote">
        <LockKeyhole size={13} /> Local analysis · No source uploads · No code
        execution
      </div>
    </div>
  );
}

export default App;
