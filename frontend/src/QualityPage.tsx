
import { useEffect, useMemo, useState } from "react";
import type { CSSProperties } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowDownRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  FileCode2,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Target,
} from "lucide-react";
import "./QualityPage.css";

type AnyRecord = Record<string, unknown>;

type QualityIssue = {
  id: string;
  rule: string;
  severity: string;
  message: string;
  file: string;
  line: number | null;
  recommendation: string;
};

type FileQuality = {
  path: string;
  score: number;
  grade: string;
  issueCount: number;
  functions: number;
  complexity: number;
  issues: QualityIssue[];
};

const API = "/api/v1";

function isRecord(value: unknown): value is AnyRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): AnyRecord {
  return isRecord(value) ? value : {};
}

function asArray(value: unknown): AnyRecord[] {
  return Array.isArray(value)
    ? value.filter((item): item is AnyRecord => isRecord(item))
    : [];
}

function textValue(...values: unknown[]): string {
  for (const value of values) {
    if (value !== undefined && value !== null && String(value).trim()) {
      return String(value);
    }
  }
  return "";
}

function numberValue(...values: unknown[]): number {
  for (const value of values) {
    if (value === undefined || value === null || value === "") continue;

    const number = Number(value);
    if (Number.isFinite(number)) return number;
  }
  return 0;
}

function normalizeIssue(issue: AnyRecord, index: number): QualityIssue {
  return {
    id: textValue(issue.id, issue.rule_id, issue.rule, `issue-${index}`),
    rule: textValue(issue.rule_id, issue.rule, issue.code, "QUALITY"),
    severity: textValue(issue.severity, issue.priority, "MEDIUM").toUpperCase(),
    message: textValue(
      issue.message,
      issue.description,
      issue.title,
      "Quality issue detected"
    ),
    file: textValue(
      issue.file_path,
      issue.file,
      issue.path,
      "Unknown file"
    ),
    line:
      issue.line_number !== undefined
        ? numberValue(issue.line_number)
        : issue.line !== undefined
          ? numberValue(issue.line)
          : null,
    recommendation: textValue(
      issue.recommendation,
      issue.remediation,
      issue.suggestion,
      "Review this issue and improve the implementation."
    ),
  };
}

function severityClass(severity: string): string {
  const value = severity.toLowerCase();
  if (value === "critical" || value === "high") return "high";
  if (value === "medium") return "medium";
  return "low";
}

function gradeClass(grade: string): string {
  if (grade === "A") return "grade-a";
  if (grade === "B") return "grade-b";
  if (grade === "C") return "grade-c";
  if (grade === "D") return "grade-d";
  return "grade-f";
}

function QualityPage() {
  const [report, setReport] = useState<AnyRecord | null>(null);
  const [scanId, setScanId] = useState<number | string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [reloadKey, setReloadKey] = useState(0);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [expandedFile, setExpandedFile] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<"issues" | "files">("issues");

  useEffect(() => {
    let cancelled = false;

    const loadLatestReport = async () => {
      const historyResponse = await fetch(`${API}/history?limit=1`);

      if (!historyResponse.ok) {
        throw new Error("Unable to load scan history.");
      }

      const historyData: unknown = await historyResponse.json();
      const historyRecord = asRecord(historyData);
      const historyItems = asArray(
        historyRecord.items ?? historyRecord.scans
      );
      const latest = historyItems[0];
      const latestId = latest?.id;

      if (
        latestId === undefined ||
        latestId === null ||
        latestId === ""
      ) {
        throw new Error(
          "No saved scans were found. Run a repository scan first."
        );
      }

      const detailResponse = await fetch(
        `${API}/history/${encodeURIComponent(String(latestId))}`
      );

      if (!detailResponse.ok) {
        throw new Error("Unable to load the latest scan report.");
      }

      const detailData: unknown = await detailResponse.json();

      if (!isRecord(detailData)) {
        throw new Error("The latest scan report has an invalid format.");
      }

      return {
        detail: detailData,
        id: latestId as number | string,
      };
    };

    void Promise.resolve()
      .then(() => loadLatestReport())
      .then(({ detail, id }) => {
        if (cancelled) return;

        setReport(detail);
        setScanId(id);
        setError("");
      })
      .catch((err: unknown) => {
        if (cancelled) return;

        setError(
          err instanceof Error
            ? err.message
            : "An unexpected error occurred."
        );
        setReport(null);
        setScanId(null);
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [reloadKey]);

  const refreshReport = () => {
    setLoading(true);
    setError("");
    setReloadKey((current) => current + 1);
  };

  const issues = useMemo(
    () => asArray(report?.quality_issues).map(normalizeIssue),
    [report]
  );

  const files = useMemo<FileQuality[]>(() => {
    return asArray(report?.python_analyses).map((file) => {
      const metrics = asRecord(file.metrics);
      const fileIssues = asArray(file.quality_issues).map(normalizeIssue);

      return {
        path: textValue(file.file_path, "Unknown file"),
        score: numberValue(metrics.quality_score),
        grade: textValue(metrics.quality_grade, "—"),
        issueCount: numberValue(
          metrics.total_quality_issues,
          fileIssues.length
        ),
        functions: numberValue(metrics.total_functions),
        complexity: numberValue(metrics.maximum_complexity),
        issues: fileIssues,
      };
    });
  }, [report]);

  const quality = useMemo(
    () => asRecord(report?.code_quality),
    [report]
  );

  const summary = useMemo(
    () => asRecord(report?.summary),
    [report]
  );

  const qualityScore = numberValue(
    quality.quality_score,
    quality.score,
    summary.quality_score
  );

  const totalIssues = numberValue(
    quality.total_issues,
    quality.total_quality_issues,
    summary.total_quality_issues,
    issues.length
  );

  const averageGrade =
    quality.grade ??
    (qualityScore >= 90
      ? "A"
      : qualityScore >= 80
        ? "B"
        : qualityScore >= 70
          ? "C"
          : qualityScore >= 60
            ? "D"
            : "F");

  const severityCounts = useMemo(() => {
    const counts = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };

    issues.forEach((issue) => {
      const severity = issue.severity as keyof typeof counts;
      if (severity in counts) {
        counts[severity] += 1;
      }
    });

    return counts;
  }, [issues]);

  const filteredIssues = useMemo(() => {
    const query = search.trim().toLowerCase();

    return issues.filter((issue) => {
      const matchesSeverity =
        severityFilter === "ALL" ||
        issue.severity === severityFilter;

      const matchesSearch =
        !query ||
        [
          issue.rule,
          issue.message,
          issue.file,
          issue.recommendation,
        ]
          .join(" ")
          .toLowerCase()
          .includes(query);

      return matchesSeverity && matchesSearch;
    });
  }, [issues, search, severityFilter]);

  const recommendations = useMemo(() => {
    const values = asArray(
      quality.recommendations ?? report?.recommendations
    );

    if (values.length) {
      return values
        .map((item) =>
          textValue(
            item.message,
            item.recommendation,
            item.title
          )
        )
        .filter(Boolean);
    }

    return [
      ...new Set(issues.map((issue) => issue.recommendation)),
    ].slice(0, 6);
  }, [quality, report, issues]);

  const filesWithIssues = files.filter(
    (file) => file.issueCount > 0
  ).length;

  const averageComplexity = files.length
    ? (
        files.reduce(
          (sum, file) => sum + file.complexity,
          0
        ) / files.length
      ).toFixed(1)
    : "0.0";

  if (loading) {
    return (
      <main className="quality-page">
        <div className="quality-loading">
          <RefreshCw className="quality-spin" size={24} />
          <strong>Loading code quality intelligence</strong>
          <span>
            Retrieving the latest saved repository analysis…
          </span>
        </div>
      </main>
    );
  }

  if (error || !report) {
    return (
      <main className="quality-page">
        <div className="quality-error">
          <AlertCircle size={28} />
          <h2>Code quality report unavailable</h2>
          <p>{error || "No report data is available."}</p>
          <button onClick={refreshReport}>
            <RefreshCw size={15} /> Try again
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="quality-page">
      <header className="quality-header">
        <div>
          <div className="quality-eyebrow">
            <Sparkles size={14} /> CODE INTELLIGENCE
          </div>
          <h1>Code Quality</h1>
          <p>
            Structural analysis, maintainability signals, and actionable
            improvement opportunities across your Python codebase.
          </p>
          <div className="quality-scan-meta">
            <span>
              <span className="quality-live-dot" /> Latest saved scan
            </span>
            <span>Scan #{scanId}</span>
            <span>
              {textValue(
                report.repository_path,
                "Repository path unavailable"
              )}
            </span>
          </div>
        </div>
        <button className="quality-refresh" onClick={refreshReport}>
          <RefreshCw size={15} /> Refresh
        </button>
      </header>

      <section className="quality-overview-grid">
        <article className="quality-score-card">
          <div className="quality-card-label">
            <Target size={15} /> OVERALL QUALITY SCORE
          </div>
          <div className="quality-score-content">
            <div
              className="quality-score-ring"
              style={
                {
                  "--score": `${Math.max(
                    0,
                    Math.min(100, qualityScore)
                  )}%`,
                } as CSSProperties
              }
            >
              <div>
                <strong>{qualityScore.toFixed(0)}</strong>
                <span>out of 100</span>
              </div>
            </div>
            <div className="quality-score-description">
              <span
                className={`quality-grade ${gradeClass(
                  String(averageGrade)
                )}`}
              >
                Grade {String(averageGrade)}
              </span>
              <strong>
                {qualityScore >= 90
                  ? "Excellent structure"
                  : qualityScore >= 80
                    ? "Good quality baseline"
                    : qualityScore >= 70
                      ? "Room to improve"
                      : "Improvement recommended"}
              </strong>
              <p>
                Average quality score across successfully analyzed
                Python files.
              </p>
            </div>
          </div>
        </article>

        <article className="quality-stat-card">
          <div className="quality-stat-icon purple">
            <AlertTriangle size={18} />
          </div>
          <span className="quality-stat-label">
            TOTAL QUALITY ISSUES
          </span>
          <strong>{totalIssues}</strong>
          <small>Detected by static quality rules</small>
        </article>

        <article className="quality-stat-card">
          <div className="quality-stat-icon blue">
            <FileCode2 size={18} />
          </div>
          <span className="quality-stat-label">
            PYTHON FILES ANALYZED
          </span>
          <strong>{files.length}</strong>
          <small>
            {filesWithIssues} files contain quality findings
          </small>
        </article>

        <article className="quality-stat-card">
          <div className="quality-stat-icon green">
            <Code2 size={18} />
          </div>
          <span className="quality-stat-label">
            AVERAGE MAX COMPLEXITY
          </span>
          <strong>{averageComplexity}</strong>
          <small>
            Average of per-file maximum complexity
          </small>
        </article>
      </section>

      <section className="quality-severity-panel">
        <div className="quality-section-heading">
          <div>
            <h2>Issue distribution</h2>
            <p>Quality findings grouped by analyzer severity.</p>
          </div>
          <span className="quality-section-count">
            {issues.length} findings
          </span>
        </div>
        <div className="quality-severity-grid">
          {(
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const
          ).map((severity) => (
            <button
              key={severity}
              className={`quality-severity-item ${severity.toLowerCase()} ${
                severityFilter === severity ? "active" : ""
              }`}
              onClick={() => {
                setSeverityFilter(
                  severityFilter === severity ? "ALL" : severity
                );
                setActiveTab("issues");
              }}
            >
              <span>{severity}</span>
              <strong>{severityCounts[severity]}</strong>
              <div className="quality-severity-track">
                <span
                  style={{
                    width: `${
                      issues.length
                        ? (severityCounts[severity] /
                            issues.length) *
                          100
                        : 0
                    }%`,
                  }}
                />
              </div>
            </button>
          ))}
        </div>
      </section>

      <section className="quality-workspace-panel">
        <div className="quality-tabs">
          <button
            className={activeTab === "issues" ? "active" : ""}
            onClick={() => setActiveTab("issues")}
          >
            <AlertCircle size={15} /> Quality issues
            <span>{issues.length}</span>
          </button>
          <button
            className={activeTab === "files" ? "active" : ""}
            onClick={() => setActiveTab("files")}
          >
            <FileCode2 size={15} /> File-level analysis
            <span>{files.length}</span>
          </button>
        </div>

        {activeTab === "issues" ? (
          <div className="quality-issues-content">
            <div className="quality-list-toolbar">
              <div>
                <h2>Detected issues</h2>
                <p>
                  Review the rule, affected file, and suggested
                  remediation.
                </p>
              </div>
              <div className="quality-search">
                <Search size={15} />
                <input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Search issues or files…"
                />
              </div>
            </div>

            <div className="quality-filter-row">
              <button
                className={severityFilter === "ALL" ? "active" : ""}
                onClick={() => setSeverityFilter("ALL")}
              >
                All severities
              </button>
              {(
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const
              ).map((severity) => (
                <button
                  key={severity}
                  className={
                    severityFilter === severity ? "active" : ""
                  }
                  onClick={() =>
                    setSeverityFilter(
                      severityFilter === severity ? "ALL" : severity
                    )
                  }
                >
                  {severity}
                </button>
              ))}
            </div>

            {filteredIssues.length ? (
              <div className="quality-issue-list">
                {filteredIssues.map((issue, index) => (
                  <article
                    className="quality-issue-row"
                    key={`${issue.id}-${issue.file}-${index}`}
                  >
                    <div
                      className={`quality-issue-severity ${severityClass(
                        issue.severity
                      )}`}
                    >
                      {severityClass(issue.severity) === "high" ? (
                        <AlertTriangle size={16} />
                      ) : severityClass(issue.severity) ===
                        "medium" ? (
                        <AlertCircle size={16} />
                      ) : (
                        <CheckCircle2 size={16} />
                      )}
                    </div>
                    <div className="quality-issue-main">
                      <div className="quality-issue-title-line">
                        <strong>{issue.message}</strong>
                        <span
                          className={`quality-severity-badge ${severityClass(
                            issue.severity
                          )}`}
                        >
                          {issue.severity}
                        </span>
                      </div>
                      <div className="quality-issue-meta">
                        <code>{issue.rule}</code>
                        <span>
                          <FileCode2 size={12} /> {issue.file}
                        </span>
                        {issue.line !== null && issue.line > 0 && (
                          <span>Line {issue.line}</span>
                        )}
                      </div>
                      <div className="quality-recommendation">
                        <Sparkles size={13} />
                        <span>{issue.recommendation}</span>
                      </div>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <div className="quality-empty">
                <CheckCircle2 size={24} />
                <strong>No matching quality issues</strong>
                <span>
                  Try changing the search term or severity filter.
                </span>
              </div>
            )}
          </div>
        ) : (
          <div className="quality-files-content">
            <div className="quality-list-toolbar">
              <div>
                <h2>Python file quality</h2>
                <p>
                  Per-file scores, grades, and structural metrics.
                </p>
              </div>
              <div className="quality-search">
                <Search size={15} />
                <input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Search Python files…"
                />
              </div>
            </div>
            <div className="quality-file-list">
              {files
                .filter((file) =>
                  file.path
                    .toLowerCase()
                    .includes(search.toLowerCase())
                )
                .map((file) => (
                  <article
                    className="quality-file-row"
                    key={file.path}
                  >
                    <button
                      className="quality-file-summary"
                      onClick={() =>
                        setExpandedFile(
                          expandedFile === file.path
                            ? null
                            : file.path
                        )
                      }
                    >
                      <FileCode2 size={17} />
                      <span className="quality-file-path">
                        {file.path}
                      </span>
                      <span
                        className={`quality-grade ${gradeClass(
                          file.grade
                        )}`}
                      >
                        {file.grade}
                      </span>
                      <strong className="quality-file-score">
                        {file.score.toFixed(0)}
                      </strong>
                      <span className="quality-file-issues">
                        {file.issueCount} issues
                      </span>
                      {expandedFile === file.path ? (
                        <ChevronUp size={16} />
                      ) : (
                        <ChevronDown size={16} />
                      )}
                    </button>
                    {expandedFile === file.path && (
                      <div className="quality-file-details">
                        <div>
                          <span>Functions</span>
                          <strong>{file.functions}</strong>
                        </div>
                        <div>
                          <span>Maximum complexity</span>
                          <strong>{file.complexity}</strong>
                        </div>
                        <div>
                          <span>Quality issues</span>
                          <strong>{file.issueCount}</strong>
                        </div>
                        {file.issues.length > 0 && (
                          <div className="quality-file-issue-list">
                            {file.issues.map((issue, index) => (
                              <p key={`${issue.id}-${index}`}>
                                <b>{issue.rule}</b> · {issue.message}
                              </p>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </article>
                ))}
            </div>
          </div>
        )}
      </section>

      <section className="quality-recommendations-panel">
        <div className="quality-section-heading">
          <div>
            <h2>
              <Sparkles size={17} /> Improvement recommendations
            </h2>
            <p>
              Suggestions generated from the static quality analysis.
            </p>
          </div>
          <span className="quality-section-count">
            {recommendations.length} suggestions
          </span>
        </div>
        {recommendations.length ? (
          <div className="quality-recommendation-grid">
            {recommendations.map((recommendation, index) => (
              <article key={`${recommendation}-${index}`}>
                <span>
                  {String(index + 1).padStart(2, "0")}
                </span>
                <p>{recommendation}</p>
                <ArrowDownRight size={15} />
              </article>
            ))}
          </div>
        ) : (
          <div className="quality-no-recommendations">
            <CheckCircle2 size={18} />
            No recommendations were returned for this scan.
          </div>
        )}
      </section>

      <footer className="quality-footnote">
        <ShieldCheck size={14} />
        Static analysis only. Findings are heuristic signals for code
        review, not proof of defects.
      </footer>
    </main>
  );
}

export default QualityPage;
