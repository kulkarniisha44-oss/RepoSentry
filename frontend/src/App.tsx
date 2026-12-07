
import { useState } from "react";
import {
  Activity,
  ArrowLeft,
  History,
  LayoutDashboard,
  ShieldCheck,
} from "lucide-react";
import LegacyApp from "./LegacyApp";
import HistoryPage from "./HistoryPage";
import QualityPage from "./QualityPage";
import "./AppShell.css";

type WorkspacePage = "dashboard" | "quality" | "history";

function App() {
  const [page, setPage] = useState<WorkspacePage>("dashboard");

  return (
    <div className="reposentry-workspace">
      <div className="reposentry-workspace-bar">
        <div className="reposentry-workspace-brand">
          <div className="reposentry-workspace-logo">
            <Activity size={19} />
          </div>
          <div>
            <strong>RepoSentry</strong>
            <span>DEVELOPER INTELLIGENCE</span>
          </div>
        </div>

        <nav className="reposentry-workspace-nav">
          <button
            className={page === "dashboard" ? "selected" : ""}
            onClick={() => setPage("dashboard")}
          >
            {page === "dashboard" ? (
              <LayoutDashboard size={16} />
            ) : (
              <ArrowLeft size={16} />
            )}
            Dashboard
          </button>

          <button
            className={page === "quality" ? "selected" : ""}
            onClick={() => setPage("quality")}
          >
            <ShieldCheck size={16} />
            Code Quality
          </button>

          <button
            className={page === "history" ? "selected" : ""}
            onClick={() => setPage("history")}
          >
            <History size={16} />
            Scan History
          </button>
        </nav>

        <div className="reposentry-workspace-status">
          <span />
          LOCAL WORKSPACE
        </div>
      </div>

      <div className="reposentry-workspace-content">
        {page === "dashboard" && <LegacyApp />}
        {page === "quality" && <QualityPage />}
        {page === "history" && <HistoryPage />}
      </div>
    </div>
  );
}

export default App;
