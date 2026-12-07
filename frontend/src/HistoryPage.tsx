
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock3,
  FileSearch,
  GitCompareArrows,
  History,
  RefreshCw,
  Search,
  X,
  TrendingUp,
} from "lucide-react";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import "./HistoryPage.css";

type HistoryRecord = {
  id: number;
  repository_path: string;
  repository_name: string;
  scanned_at: string;
  success: boolean;
  risk_score: number;
  risk_level: string;
  total_files: number;
  total_python_files: number;
  analyzed_python_files: number;
  failed_python_files: number;
  total_security_findings: number;
  quality_score: number | null;
  total_quality_issues: number;
};

type RepositoryRecord = {
  repository_path: string;
  repository_name: string;
  total_scans: number;
  last_scanned_at: string;
};

type Finding = {
  rule_id?: string;
  title?: string;
  severity?: string;
  file_path?: string;
  file?: string;
  line_number?: number;
  line?: number;
  description?: string;
  remediation?: string;
};

type HistoricalReport = {
  repository_path?: string;
  success?: boolean;
  summary?: Record<string, unknown>;
  scan?: Record<string, unknown>;
  security_findings?: Finding[];
  risk_assessment?: Record<string, unknown>;
  code_quality?: Record<string, unknown>;
  quality_issues?: Finding[];
  scan_id?: number;
  scanned_at?: string;
};

type QualityTrendPoint = {
  scan: string;
  quality: number | null;
  issues: number;
  date: string;
  repository: string;
};

type Comparison = {
  baseline_scan_id: number;
  target_scan_id: number;
  repository_path: string;
  risk_score_change: number;
  risk_level_before: string;
  risk_level_after: string;
  metrics: Record<
    string,
    { before: number; after: number; change: number }
  >;
  findings_added: Finding[];
  findings_resolved: Finding[];
  findings_unchanged: number;
};

const PAGE_SIZE = 10;
const TREND_LIMIT = 100;

function formatDate(value: string) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return date.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function formatNumber(value: number) {
  return new Intl.NumberFormat().format(value);
}

function riskClass(value: string) {
  return value.toLowerCase();
}

function riskColor(value: number) {
  if (value >= 75) return "#f05268";
  if (value >= 50) return "#ff9f43";
  if (value >= 25) return "#f5c451";
  return "#42c9a5";
}

function findingLabel(item: Finding) {
  return item.title || item.rule_id || "Unnamed finding";
}

function extractQualityTrend(record: HistoryRecord): QualityTrendPoint {
  return {
    scan: `#${record.id}`,
    quality:
      typeof record.quality_score === "number" &&
      Number.isFinite(record.quality_score)
        ? record.quality_score
        : null,
    issues: Number.isFinite(record.total_quality_issues)
      ? record.total_quality_issues
      : 0,
    date: formatDate(record.scanned_at),
    repository: record.repository_name,
  };
}

async function readJson(response: Response) {
  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      data.detail || `Request failed with status ${response.status}.`,
    );
  }

  return data;
}

export default function HistoryPage() {
  const [history, setHistory] = useState<HistoryRecord[]>([]);
  const [trendHistory, setTrendHistory] = useState<HistoryRecord[]>([]);
  const [repositories, setRepositories] = useState<RepositoryRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [repositoryFilter, setRepositoryFilter] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [selectedReport, setSelectedReport] =
    useState<HistoricalReport | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState("");

  const [baselineId, setBaselineId] = useState("");
  const [targetId, setTargetId] = useState("");
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState("");

  const loadData = useCallback(async () => {
    try {
      const pageParams = new URLSearchParams({
        limit: String(PAGE_SIZE),
        offset: String(offset),
      });

      const trendParams = new URLSearchParams({
        limit: String(TREND_LIMIT),
        offset: "0",
      });

      if (repositoryFilter) {
        pageParams.set("repository_path", repositoryFilter);
        trendParams.set("repository_path", repositoryFilter);
      }

      const [pageResponse, trendResponse, repositoryResponse] =
        await Promise.all([
          fetch(`/api/v1/history?${pageParams.toString()}`),
          fetch(`/api/v1/history?${trendParams.toString()}`),
          fetch("/api/v1/history/repositories"),
        ]);

      const [pageData, trendData, repositoryData] = await Promise.all([
        readJson(pageResponse),
        readJson(trendResponse),
        readJson(repositoryResponse),
      ]);

      setHistory(pageData.items ?? []);
      setTotal(pageData.total ?? 0);
      setTrendHistory(trendData.items ?? []);
      setRepositories(repositoryData.repositories ?? []);
      setError("");
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to connect to the history API.",
      );
    } finally {
      setLoading(false);
    }
  }, [offset, repositoryFilter]);

  const refreshHistory = useCallback(() => {
    setLoading(true);
    setError("");
    void loadData();
  }, [loadData]);

 useEffect(() => {
  void Promise.resolve().then(() => loadData());
}, [loadData]);

  const filteredHistory = useMemo(() => {
    const term = search.trim().toLowerCase();

    if (!term) return history;

    return history.filter((item) =>
      `${item.repository_name} ${item.repository_path} ${item.risk_level} ${item.id}`
        .toLowerCase()
        .includes(term),
    );
  }, [history, search]);

  const trendData = useMemo(
    () =>
      [...trendHistory].reverse().map((item) => ({
        scan: `#${item.id}`,
        risk: item.risk_score,
        date: formatDate(item.scanned_at),
        repository: item.repository_name,
      })),
    [trendHistory],
  );

  const qualityTrend = useMemo(
    () => [...trendHistory].reverse().map(extractQualityTrend),
    [trendHistory],
  );

  const latestQualityRecord = useMemo(
    () =>
      [...trendHistory].find(
        (item) =>
          typeof item.quality_score === "number" &&
          Number.isFinite(item.quality_score),
      ),
    [trendHistory],
  );

  const latestQualityPoint = qualityTrend[qualityTrend.length - 1];

  const selectedRepositoryScans = useMemo(() => {
    if (!repositoryFilter) return history;

    return history.filter(
      (item) => item.repository_path === repositoryFilter,
    );
  }, [history, repositoryFilter]);

  async function openReport(scanId: number) {
    setReportLoading(true);
    setReportError("");
    setSelectedReport(null);

    try {
      const response = await fetch(`/api/v1/history/${scanId}`);
      const data = await readJson(response);

      setSelectedReport(data as HistoricalReport);
    } catch (err) {
      setReportError(
        err instanceof Error ? err.message : "Unable to load report.",
      );
    } finally {
      setReportLoading(false);
    }
  }

  async function runComparison() {
    if (!baselineId || !targetId) {
      setCompareError("Select both scans before comparing.");
      return;
    }

    if (baselineId === targetId) {
      setCompareError("Choose two different scans.");
      return;
    }

    setCompareLoading(true);
    setCompareError("");
    setComparison(null);

    try {
      const response = await fetch(
        `/api/v1/history/compare/${baselineId}/${targetId}`,
      );

      const data = await readJson(response);
      setComparison(data as Comparison);
    } catch (err) {
      setCompareError(
        err instanceof Error ? err.message : "Comparison failed.",
      );
    } finally {
      setCompareLoading(false);
    }
  }

  function changeRepository(value: string) {
    setRepositoryFilter(value);
    setOffset(0);
    setLoading(true);
    setError("");
    setComparison(null);
    setBaselineId("");
    setTargetId("");
  }

  const pageNumber = Math.floor(offset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const hasQualityScores = qualityTrend.some(
    (item) => item.quality !== null,
  );

  return (
    <div className="rs-history">
      <section className="rs-history-heading">
        <div>
          <div className="rs-history-eyebrow">
            <History size={14} />
            REPOSITORY INTELLIGENCE
          </div>
          <h2>Scan history</h2>
          <p>
            Track repository health over time, revisit previous reports and
            measure changes between scans.
          </p>
        </div>

        <button
          className="rs-history-refresh"
          onClick={refreshHistory}
          disabled={loading}
        >
          <RefreshCw size={15} className={loading ? "rs-spin" : ""} />
          Refresh history
        </button>
      </section>

      <section className="rs-history-stats">
        <div className="rs-history-stat">
          <div className="rs-history-stat-icon blue">
            <History size={19} />
          </div>
          <span>Total saved scans</span>
          <strong>{formatNumber(total)}</strong>
          <small>Persisted analysis records</small>
        </div>

        <div className="rs-history-stat">
          <div className="rs-history-stat-icon purple">
            <Activity size={19} />
          </div>
          <span>Tracked repositories</span>
          <strong>{formatNumber(repositories.length)}</strong>
          <small>Repositories with scan history</small>
        </div>

        <div className="rs-history-stat">
          <div className="rs-history-stat-icon amber">
            <Activity size={19} />
          </div>
          <span>Scans on this page</span>
          <strong>{formatNumber(history.length)}</strong>
          <small>Currently loaded records</small>
        </div>
      </section>

      {error && (
        <div className="rs-history-error">
          <AlertCircle size={17} />
          {error}
          <button onClick={refreshHistory}>Retry</button>
        </div>
      )}

      <section className="rs-history-panel">
        <div className="rs-history-panel-heading">
          <div>
            <h3>Risk score timeline</h3>
            <p>
              Historical risk scores across the latest{" "}
              {TREND_LIMIT} saved scans
            </p>
          </div>

          <span className="rs-history-live-label">
            <span />
            STORED SCAN DATA
          </span>
        </div>

        {loading ? (
          <div className="rs-history-loading">
            <RefreshCw size={19} className="rs-spin" />
            Loading risk trends...
          </div>
        ) : trendData.length > 1 ? (
          <div className="rs-history-chart">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={trendData}
                margin={{ top: 12, right: 18, left: 0, bottom: 4 }}
              >
                <CartesianGrid
                  stroke="#29364a"
                  strokeDasharray="4 5"
                  vertical={false}
                />
                <XAxis
                  dataKey="scan"
                  stroke="#8390a5"
                  tick={{ fill: "#9ba8bb", fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  stroke="#8390a5"
                  tick={{ fill: "#9ba8bb", fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                  width={35}
                />
                <Tooltip
                  contentStyle={{
                    background: "#151d2b",
                    border: "1px solid #29364a",
                    borderRadius: 10,
                    color: "#fff",
                  }}
                  formatter={(value) => [`${value}/100`, "Risk score"]}
                  labelFormatter={(label) => `Scan ${label}`}
                />
                <Line
                  type="monotone"
                  dataKey="risk"
                  stroke="#65a9ff"
                  strokeWidth={3}
                  dot={{ r: 4, fill: "#65a9ff", strokeWidth: 0 }}
                  activeDot={{ r: 7, stroke: "#fff", strokeWidth: 2 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="rs-history-empty-chart">
            <Activity size={25} />
            <strong>Not enough history for a trend yet</strong>
            <span>
              Run another scan of a repository to start comparing risk scores
              over time.
            </span>
          </div>
        )}

        <div className="rs-history-chart-note">
          The chart uses up to the latest {TREND_LIMIT} saved scans.
          {repositoryFilter
            ? " It is filtered to the selected repository."
            : " It includes all repositories."}
        </div>
      </section>

      <section className="rs-history-panel">
        <div className="rs-history-panel-heading">
          <div>
            <h3>
              <TrendingUp size={18} />
              Code quality score timeline
            </h3>
            <p>
              Track code quality scores across historical repository scans
            </p>
          </div>

          <span className="rs-history-live-label">
            <span />
            HISTORICAL QUALITY DATA
          </span>
        </div>

        {loading ? (
          <div className="rs-history-loading">
            <RefreshCw size={19} className="rs-spin" />
            Loading quality trends...
          </div>
        ) : hasQualityScores ? (
          <>
            <div className="rs-history-chart">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart
                  data={qualityTrend}
                  margin={{ top: 12, right: 18, left: 0, bottom: 4 }}
                >
                  <CartesianGrid
                    stroke="#29364a"
                    strokeDasharray="4 5"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="scan"
                    stroke="#8390a5"
                    tick={{ fill: "#9ba8bb", fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    domain={[0, 100]}
                    stroke="#8390a5"
                    tick={{ fill: "#9ba8bb", fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                    width={35}
                  />
                  <Tooltip
                    contentStyle={{
                      background: "#151d2b",
                      border: "1px solid #29364a",
                      borderRadius: 10,
                      color: "#fff",
                    }}
                    formatter={(value) => [
                      value === null ? "No data" : `${value}/100`,
                      "Quality score",
                    ]}
                    labelFormatter={(label) => `Scan ${label}`}
                  />
                  <Line
                    type="monotone"
                    dataKey="quality"
                    name="Quality score"
                    connectNulls={false}
                    stroke="#65a9ff"
                    strokeWidth={3}
                    dot={{ r: 4, fill: "#65a9ff", strokeWidth: 0 }}
                    activeDot={{ r: 7, stroke: "#fff", strokeWidth: 2 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>

            <div className="rs-history-chart-note">
              Quality scores use a 0–100 scale. Historical scans without
              quality data are shown as gaps, not as zero scores.
            </div>

            {latestQualityRecord && (
              <div className="rs-history-quality-summary">
                <div>
                  <span>Latest available quality score</span>
                  <strong>
                    {latestQualityRecord.quality_score?.toFixed(1)}
                    <small>/100</small>
                  </strong>
                </div>

                <div>
                  <span>Scan</span>
                  <strong>#{latestQualityRecord.id}</strong>
                </div>

                <div>
                  <span>Repository</span>
                  <strong>{latestQualityRecord.repository_name}</strong>
                </div>
              </div>
            )}
          </>
        ) : (
          <div className="rs-history-empty-chart">
            <TrendingUp size={25} />
            <strong>No quality score history available</strong>
            <span>
              Saved reports with code quality analysis will appear here
              after a scan.
            </span>
          </div>
        )}
      </section>

      <section className="rs-history-panel">
        <div className="rs-history-panel-heading">
          <div>
            <h3>
              <Activity size={18} />
              Quality issue timeline
            </h3>
            <p>
              Monitor the number of detected code quality issues over time
            </p>
          </div>
        </div>

        {loading ? (
          <div className="rs-history-loading">
            <RefreshCw size={19} className="rs-spin" />
            Loading quality issue trends...
          </div>
        ) : qualityTrend.length > 1 ? (
          <div className="rs-history-chart">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={qualityTrend}
                margin={{ top: 12, right: 18, left: 0, bottom: 4 }}
              >
                <CartesianGrid
                  stroke="#29364a"
                  strokeDasharray="4 5"
                  vertical={false}
                />
                <XAxis
                  dataKey="scan"
                  stroke="#8390a5"
                  tick={{ fill: "#9ba8bb", fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  domain={[0, "auto"]}
                  stroke="#8390a5"
                  tick={{ fill: "#9ba8bb", fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                  width={35}
                />
                <Tooltip
                  contentStyle={{
                    background: "#151d2b",
                    border: "1px solid #29364a",
                    borderRadius: 10,
                    color: "#fff",
                  }}
                  formatter={(value) => [value, "Quality issues"]}
                  labelFormatter={(label) => `Scan ${label}`}
                />
                <Line
                  type="monotone"
                  dataKey="issues"
                  name="Quality issues"
                  stroke="#f5c451"
                  strokeWidth={3}
                  dot={{ r: 4, fill: "#f5c451", strokeWidth: 0 }}
                  activeDot={{ r: 7, stroke: "#fff", strokeWidth: 2 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="rs-history-empty-chart">
            <Activity size={25} />
            <strong>Not enough scans for an issue trend</strong>
            <span>
              Run additional scans to see how detected quality issues change
              over time.
            </span>
          </div>
        )}

        <div className="rs-history-chart-note">
          Issue counts use their own scale and are not combined with
          0–100 quality scores.
        </div>

        {latestQualityPoint && (
          <div className="rs-history-quality-summary">
            <div>
              <span>Latest recorded issue count</span>
              <strong>{formatNumber(latestQualityPoint.issues)}</strong>
            </div>

            <div>
              <span>Latest scan</span>
              <strong>{latestQualityPoint.scan}</strong>
            </div>

            <div>
              <span>Repository</span>
              <strong>{latestQualityPoint.repository}</strong>
            </div>
          </div>
        )}
      </section>

      <section className="rs-history-panel">
        <div className="rs-history-panel-heading rs-history-table-heading">
          <div>
            <h3>Saved analysis records</h3>
            <p>Open a previous report or select scans for comparison</p>
          </div>

          <div className="rs-history-filters">
            <label className="rs-history-search">
              <Search size={15} />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search records..."
              />
            </label>

            <select
              value={repositoryFilter}
              onChange={(event) => changeRepository(event.target.value)}
              aria-label="Filter by repository"
            >
              <option value="">All repositories</option>
              {repositories.map((repository) => (
                <option
                  key={repository.repository_path}
                  value={repository.repository_path}
                >
                  {repository.repository_name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <div className="rs-history-loading">
            <RefreshCw size={19} className="rs-spin" />
            Loading saved scans...
          </div>
        ) : filteredHistory.length ? (
          <>
            <div className="rs-history-table-wrap">
              <table className="rs-history-table">
                <thead>
                  <tr>
                    <th>SCAN</th>
                    <th>REPOSITORY</th>
                    <th>DATE</th>
                    <th>RISK SCORE</th>
                    <th>FINDINGS</th>
                    <th>STATUS</th>
                    <th />
                  </tr>
                </thead>

                <tbody>
                  {filteredHistory.map((item) => (
                    <tr key={item.id}>
                      <td className="rs-history-id">#{item.id}</td>

                      <td>
                        <strong>{item.repository_name}</strong>
                        <small className="rs-history-path">
                          {item.repository_path}
                        </small>
                      </td>

                      <td className="rs-history-date">
                        <Clock3 size={13} />
                        {formatDate(item.scanned_at)}
                      </td>

                      <td>
                        <div className="rs-history-risk">
                          <strong style={{ color: riskColor(item.risk_score) }}>
                            {item.risk_score.toFixed(1)}
                          </strong>
                          <span>/100</span>
                          <span
                            className={`rs-history-risk-badge ${riskClass(item.risk_level)}`}
                          >
                            {item.risk_level}
                          </span>
                        </div>
                      </td>

                      <td>{item.total_security_findings}</td>

                      <td>
                        <span
                          className={`rs-history-status ${item.success ? "success" : "failed"}`}
                        >
                          {item.success ? (
                            <CheckCircle2 size={13} />
                          ) : (
                            <AlertCircle size={13} />
                          )}
                          {item.success ? "Completed" : "Partial"}
                        </span>
                      </td>

                      <td>
                        <button
                          className="rs-history-open"
                          onClick={() => void openReport(item.id)}
                        >
                          View report <ChevronRight size={14} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="rs-history-pagination">
              <span>
                Showing {offset + 1}–
                {Math.min(offset + history.length, total)} of {total} scans
              </span>

              <div>
                <button
                  disabled={offset === 0}
                  onClick={() => {
                    setLoading(true);
                    setError("");
                    setOffset((current) =>
                      Math.max(0, current - PAGE_SIZE),
                    );
                  }}
                >
                  <ChevronLeft size={15} />
                  Previous
                </button>

                <span>
                  Page {pageNumber} of {totalPages}
                </span>

                <button
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => {
                    setLoading(true);
                    setError("");
                    setOffset((current) => current + PAGE_SIZE);
                  }}
                >
                  Next
                  <ChevronRight size={15} />
                </button>
              </div>
            </div>
          </>
        ) : (
          <div className="rs-history-empty-table">
            <FileSearch size={27} />
            <strong>
              {total ? "No matching records" : "No saved scans yet"}
            </strong>
            <span>
              {total
                ? "Try a different search term or repository filter."
                : "Run a repository analysis from the Overview page. Completed scans will appear here automatically."}
            </span>
          </div>
        )}
      </section>

      <section className="rs-history-panel rs-history-compare-panel">
        <div className="rs-history-panel-heading">
          <div>
            <h3>
              <GitCompareArrows size={18} />
              Compare repository scans
            </h3>
            <p>
              Compare two saved scans of the same repository to identify
              changes.
            </p>
          </div>
        </div>

        <div className="rs-history-compare-controls">
          <label>
            <span>BASELINE SCAN</span>
            <select
              value={baselineId}
              onChange={(event) => {
                setBaselineId(event.target.value);
                setComparison(null);
              }}
            >
              <option value="">Choose an earlier scan</option>
              {selectedRepositoryScans.map((item) => (
                <option key={item.id} value={item.id}>
                  #{item.id} · {item.repository_name} ·{" "}
                  {formatDate(item.scanned_at)}
                </option>
              ))}
            </select>
          </label>

          <div className="rs-history-compare-arrow">
            <GitCompareArrows size={19} />
          </div>

          <label>
            <span>TARGET SCAN</span>
            <select
              value={targetId}
              onChange={(event) => {
                setTargetId(event.target.value);
                setComparison(null);
              }}
            >
              <option value="">Choose a newer scan</option>
              {selectedRepositoryScans.map((item) => (
                <option key={item.id} value={item.id}>
                  #{item.id} · {item.repository_name} ·{" "}
                  {formatDate(item.scanned_at)}
                </option>
              ))}
            </select>
          </label>

          <button
            className="rs-history-compare-button"
            onClick={() => void runComparison()}
            disabled={compareLoading}
          >
            {compareLoading ? (
              <RefreshCw size={16} className="rs-spin" />
            ) : (
              <GitCompareArrows size={16} />
            )}
            Compare scans
          </button>
        </div>

        {compareError && (
          <div className="rs-history-inline-error">
            <AlertCircle size={15} />
            {compareError}
          </div>
        )}

        {comparison && (
          <div className="rs-history-comparison">
            <div className="rs-history-comparison-summary">
              <div>
                <span>RISK SCORE CHANGE</span>
                <strong
                  className={
                    comparison.risk_score_change < 0
                      ? "improved"
                      : comparison.risk_score_change > 0
                        ? "worsened"
                        : ""
                  }
                >
                  {comparison.risk_score_change > 0 ? "+" : ""}
                  {comparison.risk_score_change.toFixed(2)}
                </strong>
                <small>
                  {comparison.risk_score_change < 0
                    ? "Risk score decreased"
                    : comparison.risk_score_change > 0
                      ? "Risk score increased"
                      : "No score change"}
                </small>
              </div>

              <div>
                <span>RISK LEVEL</span>
                <strong>
                  {comparison.risk_level_before} →{" "}
                  {comparison.risk_level_after}
                </strong>
                <small>
                  Scan #{comparison.baseline_scan_id} to #
                  {comparison.target_scan_id}
                </small>
              </div>

              <div>
                <span>UNCHANGED FINDINGS</span>
                <strong>{comparison.findings_unchanged}</strong>
                <small>Present in both scans</small>
              </div>
            </div>

            <div className="rs-history-metric-changes">
              {Object.entries(comparison.metrics).map(([name, values]) => (
                <div key={name}>
                  <span>{name.replaceAll("_", " ")}</span>
                  <strong>
                    {values.before} <ArrowRightIcon /> {values.after}
                  </strong>
                  <small>
                    Change: {values.change > 0 ? "+" : ""}
                    {values.change}
                  </small>
                </div>
              ))}
            </div>

            <div className="rs-history-finding-changes">
              <FindingChangeList
                title="New findings"
                items={comparison.findings_added}
                tone="added"
                empty="No new findings in the target scan."
              />

              <FindingChangeList
                title="Resolved findings"
                items={comparison.findings_resolved}
                tone="resolved"
                empty="No findings were resolved between these scans."
              />
            </div>
          </div>
        )}
      </section>

      {reportLoading && (
        <div className="rs-history-modal-backdrop">
          <div className="rs-history-modal-loading">
            <RefreshCw size={21} className="rs-spin" />
            Loading historical report...
          </div>
        </div>
      )}

      {reportError && (
        <div className="rs-history-error rs-history-report-error">
          <AlertCircle size={16} />
          {reportError}
          <button onClick={() => setReportError("")}>Dismiss</button>
        </div>
      )}

      {selectedReport && (
        <div
          className="rs-history-modal-backdrop"
          onClick={() => setSelectedReport(null)}
        >
          <section
            className="rs-history-report-modal"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="rs-history-report-header">
              <div>
                <span>HISTORICAL ANALYSIS REPORT</span>
                <h3>Scan #{selectedReport.scan_id ?? "—"}</h3>
                <p>{selectedReport.repository_path}</p>
                {selectedReport.scanned_at && (
                  <small>{formatDate(selectedReport.scanned_at)}</small>
                )}
              </div>

              <button
                className="rs-history-close"
                onClick={() => setSelectedReport(null)}
                aria-label="Close report"
              >
                <X size={19} />
              </button>
            </div>

            <div className="rs-history-report-body">
              <div className="rs-history-report-metrics">
                <div>
                  <span>RISK SCORE</span>
                  <strong>
                    {String(selectedReport.summary?.risk_score ?? "—")}
                  </strong>
                </div>

                <div>
                  <span>RISK LEVEL</span>
                  <strong>
                    {String(selectedReport.summary?.risk_level ?? "—")}
                  </strong>
                </div>

                <div>
                  <span>PYTHON FILES</span>
                  <strong>
                    {String(
                      selectedReport.summary?.total_python_files ?? "—",
                    )}
                  </strong>
                </div>

                <div>
                  <span>FINDINGS</span>
                  <strong>
                    {selectedReport.security_findings?.length ?? 0}
                  </strong>
                </div>
              </div>

              <h4>Security findings</h4>

              {selectedReport.security_findings?.length ? (
                <div className="rs-history-report-findings">
                  {selectedReport.security_findings.map((finding, index) => (
                    <article key={`${finding.rule_id}-${index}`}>
                      <div>
                        <strong>{findingLabel(finding)}</strong>
                        <span>{finding.rule_id || "Rule"}</span>
                      </div>

                      <span
                        className={`rs-history-risk-badge ${riskClass(finding.severity || "LOW")}`}
                      >
                        {finding.severity || "Unknown"}
                      </span>

                      <small>
                        {finding.file_path || finding.file || "Unknown file"}
                        {finding.line_number || finding.line
                          ? ` · Line ${finding.line_number || finding.line}`
                          : ""}
                      </small>

                      {finding.description && <p>{finding.description}</p>}
                    </article>
                  ))}
                </div>
              ) : (
                <div className="rs-history-no-findings">
                  No security findings were recorded in this scan.
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

function ArrowRightIcon() {
  return <span className="rs-history-arrow-right">→</span>;
}

function FindingChangeList({
  title,
  items,
  tone,
  empty,
}: {
  title: string;
  items: Finding[];
  tone: "added" | "resolved";
  empty: string;
}) {
  return (
    <div className={`rs-history-change-list ${tone}`}>
      <h4>
        {tone === "added" ? (
          <ArrowUp size={16} />
        ) : (
          <ArrowDown size={16} />
        )}
        {title}
        <span>{items.length}</span>
      </h4>

      {items.length ? (
        items.map((item, index) => (
          <div
            className="rs-history-change-item"
            key={`${item.rule_id}-${item.file_path}-${index}`}
          >
            <strong>{findingLabel(item)}</strong>

            <small>
              {item.rule_id || "Rule"} ·{" "}
              {item.file_path || item.file || "Unknown file"}
              {item.line_number || item.line
                ? ` · Line ${item.line_number || item.line}`
                : ""}
            </small>

            <span>{item.severity || "Unknown severity"}</span>
          </div>
        ))
      ) : (
        <p className="rs-history-change-empty">{empty}</p>
      )}
    </div>
  );
}
