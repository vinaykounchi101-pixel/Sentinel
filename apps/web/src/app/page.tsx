"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  FileText,
  FolderKanban,
  LayoutDashboard,
  Play,
  RefreshCw,
  Server,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { apiRequest, exchangeLaunchCode, getCsrfNonce, restoreSession } from "@/lib/api";

type Section = "dashboard" | "projects" | "assets" | "scans" | "findings" | "reports" | "settings";

interface DashboardData {
  counts: {
    projects: number;
    assets: number;
    jobs: number;
    active_jobs: number;
    findings: number;
    evidence_artifacts: number;
  };
  severity_distribution: Record<string, number>;
  job_status_counts: Record<string, number>;
  recent_activity: Array<{
    id: string;
    action: string;
    actor: string;
    resource_type: string;
    resource_id: string;
    created_at: string;
  }>;
}

interface Project {
  id: string;
  name: string;
  description: string;
  is_archived: boolean;
  created_at: string;
}

interface Scope {
  id: string;
  project_id: string;
  name: string;
  allowed_targets: string[];
  allow_private_local_lab: boolean;
}

interface Asset {
  id: string;
  project_id: string;
  asset_type: string;
  value: string;
  discovery_source: string;
  last_seen: string;
}

interface ScanJob {
  id: string;
  project_id: string;
  scope_id: string;
  adapter_id: string;
  target: string;
  status: string;
  progress: number;
  initiated_via: string;
  is_mock: boolean;
  error_message: string | null;
  created_at: string;
}

interface Finding {
  id: string;
  project_id: string;
  source_tool: string;
  source_rule_id: string;
  title: string;
  severity: string;
  proof_status: string;
  status: string;
  endpoint_or_location: string;
  occurrence_count: number;
  is_mock: boolean;
  evidence_snippet: string;
}

interface Report {
  id: string;
  title: string;
  format: string;
  created_at: string;
  summary_json: Record<string, unknown>;
}

interface SystemStatus {
  version: string;
  instance_id: string;
  host: string;
  port: number;
  database_dialect: string;
  allow_real_scanners: boolean;
  telemetry_enabled: boolean;
  cli_auth_protection: string;
  evidence_policy: string;
  containment: {
    platform: string;
    job_object_available: boolean;
    is_security_sandbox: boolean;
    note: string;
  };
}

const NAV_ITEMS: Array<{ id: Section; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "projects", label: "Projects", icon: FolderKanban },
  { id: "assets", label: "Assets", icon: Server },
  { id: "scans", label: "Scans", icon: Activity },
  { id: "findings", label: "Findings", icon: AlertTriangle },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "settings", label: "Settings", icon: SettingsIcon },
];

export default function SentinelHome() {
  const [section, setSection] = useState<Section>("dashboard");
  const [authenticated, setAuthenticated] = useState(false);
  const [launchInput, setLaunchInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [scopes, setScopes] = useState<Scope[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [reports, setReports] = useState<Report[]>([]);

  // Form states
  const [projName, setProjName] = useState("");
  const [projDesc, setProjDesc] = useState("");
  const [assetTarget, setAssetTarget] = useState("http://127.0.0.1:18080/");
  const [scanScenario, setScanScenario] = useState<"standard" | "canary_secret" | "fail" | "slow">("standard");
  const [selectedProjectId, setSelectedProjectId] = useState("");

  const refreshAll = useCallback(async () => {
    setError(null);
    const [d, s, p, sc, a, j, f, r] = await Promise.all([
      apiRequest<DashboardData>("/api/v1/dashboard"),
      apiRequest<SystemStatus>("/api/v1/system/status"),
      apiRequest<Project[]>("/api/v1/projects"),
      apiRequest<Scope[]>("/api/v1/scopes"),
      apiRequest<Asset[]>("/api/v1/assets"),
      apiRequest<ScanJob[]>("/api/v1/jobs"),
      apiRequest<Finding[]>("/api/v1/findings"),
      apiRequest<Report[]>("/api/v1/reports"),
    ]);
    setDashboard(d);
    setStatus(s);
    setProjects(p);
    setScopes(sc);
    setAssets(a);
    setJobs(j);
    setFindings(f);
    setReports(r);
    setSelectedProjectId((prev) => prev || (p.length > 0 ? p[0].id : ""));
  }, []);

  // ADR-0003 B1: consume one-time `#launch=<code>` fragment and immediately clear it from URL,
  // or restore an existing HttpOnly cookie session on browser refresh (zero localStorage).
  useEffect(() => {
    const hash = window.location.hash || "";
    const match = hash.match(/launch=([^&]+)/);
    if (match?.[1]) {
      const code = decodeURIComponent(match[1]);
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
      exchangeLaunchCode(code)
        .then(() => {
          setAuthenticated(true);
          return refreshAll();
        })
        .catch((e: Error) => setError(e.message));
      return;
    }
    restoreSession()
      .then((sess) => {
        if (sess?.authenticated) {
          setAuthenticated(true);
          return refreshAll();
        }
      })
      .catch(() => {
        /* stay on login/exchange card if backend not yet reachable */
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleManualExchange = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await exchangeLaunchCode(launchInput.trim());
      setLaunchInput("");
      setAuthenticated(true);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    }
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const p = await apiRequest<Project>("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({ name: projName, description: projDesc }),
      });
      // Automatically create a local-lab mock scope so onboarding works in one step
      await apiRequest<Scope>("/api/v1/scopes", {
        method: "POST",
        body: JSON.stringify({
          project_id: p.id,
          name: "Stage 1 Local Mock Scope",
          allowed_targets: ["http://127.0.0.1:18080/"],
          allow_private_local_lab: true,
          authorization_basis: "Owner-controlled local synthetic test fixture",
        }),
      });
      setProjName("");
      setProjDesc("");
      setSelectedProjectId(p.id);
      setNotice(`Created project "${p.name}" with Stage 1 local mock scope.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create project.");
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId) return setError("Create or select a project first.");
    try {
      await apiRequest("/api/v1/assets", {
        method: "POST",
        body: JSON.stringify({ project_id: selectedProjectId, asset_type: "url", value: assetTarget }),
      });
      setNotice("Asset registered.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create asset.");
    }
  };

  const handleLaunchMockScan = async () => {
    if (!selectedProjectId) return setError("Create a project first.");
    const scope = scopes.find((s) => s.project_id === selectedProjectId);
    if (!scope) return setError("No scope found for selected project.");
    try {
      const job = await apiRequest<ScanJob>("/api/v1/jobs", {
        method: "POST",
        body: JSON.stringify({
          project_id: selectedProjectId,
          scope_id: scope.id,
          adapter_id: "mock",
          target: assetTarget,
          initiated_via: "web",
          options: { scenario: scanScenario, duration_seconds: 6 },
        }),
      });
      setNotice(`Mock scan job ${job.id.slice(0, 8)} submitted (${job.status}).`);
      await refreshAll();
      // Poll briefly until supervised worker reaches terminal state (for fast mock scenarios)
      if (scanScenario !== "slow") {
        for (let i = 0; i < 40; i += 1) {
          await new Promise((r) => setTimeout(r, 250));
          const updated = await apiRequest<ScanJob>(`/api/v1/jobs/${job.id}`);
          if (["Succeeded", "Failed", "Cancelled", "TimedOut", "Interrupted"].includes(updated.status)) {
            setNotice(`Mock scan job ${job.id.slice(0, 8)} finished (${updated.status}).`);
            break;
          }
        }
        await refreshAll();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to launch mock scan.");
    }
  };

  const handleCancelJob = async (jobId: string) => {
    try {
      await apiRequest(`/api/v1/jobs/${jobId}/cancel`, { method: "POST" });
      setNotice(`Cancel requested for job ${jobId.slice(0, 8)}.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cancel job.");
    }
  };

  const handleFindingStatus = async (findingId: string, nextStatus: string) => {
    try {
      await apiRequest(`/api/v1/findings/${findingId}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status: nextStatus }),
      });
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid transition.");
    }
  };

  const handleCreateReport = async () => {
    if (!selectedProjectId) return setError("Select a project first.");
    try {
      await apiRequest("/api/v1/reports", {
        method: "POST",
        body: JSON.stringify({ project_id: selectedProjectId, title: "Stage 1 Summary Report", format: "json" }),
      });
      setNotice("Generated JSON report with provenance and isolation disclosure.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create report.");
    }
  };

  if (!authenticated) {
    return (
      <main className="flex min-h-screen items-center justify-center p-6">
        <div className="w-full max-w-md rounded-xl border border-gray-800 bg-gray-900 p-6 shadow-xl">
          <div className="mb-4 flex items-center gap-3">
            <Shield className="h-8 w-8 text-emerald-400" />
            <div>
              <h1 className="text-xl font-semibold text-white">Sentinel Core</h1>
              <p className="text-xs text-gray-400">Stage 1 Local Foundation • ADR-0003 Bootstrap</p>
            </div>
          </div>
          <p className="mb-4 text-sm text-gray-300">
            Enter your ephemeral one-time launch code (or open via <code>#launch=&lt;code&gt;</code>) to
            establish an <strong>HttpOnly + SameSite=Strict</strong> local session. Nothing is stored in{" "}
            <code>localStorage</code>.
          </p>
          {error && <div className="mb-3 rounded bg-red-950/70 p-2 text-xs text-red-300">{error}</div>}
          <form onSubmit={handleManualExchange} className="space-y-3">
            <input
              type="password"
              value={launchInput}
              onChange={(e) => setLaunchInput(e.target.value)}
              placeholder="One-time launch code"
              className="w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
              required
            />
            <button
              type="submit"
              className="w-full rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500"
            >
              Exchange Launch Code
            </button>
          </form>
        </div>
      </main>
    );
  }

  return (
    <div className="flex min-h-screen">
      {/* Sidebar */}
      <aside className="w-60 border-r border-gray-800 bg-gray-950 p-4">
        <div className="mb-6 flex items-center gap-2">
          <ShieldCheck className="h-6 w-6 text-emerald-400" />
          <div>
            <div className="font-semibold text-white">Sentinel</div>
            <div className="text-[11px] text-amber-400">Stage 1 • Mock Only</div>
          </div>
        </div>
        <nav className="space-y-1">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setSection(id)}
              className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm ${
                section === id ? "bg-emerald-600/20 text-emerald-300" : "text-gray-400 hover:bg-gray-900 hover:text-white"
              }`}
            >
              <Icon className="h-4 w-4" />
              {label}
            </button>
          ))}
        </nav>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-6">
        <div className="mb-6 flex items-center justify-between border-b border-gray-800 pb-4">
          <div>
            <h1 className="text-xl font-semibold capitalize text-white">{section}</h1>
            <p className="text-xs text-gray-400">
              Live data from Sentinel Core API ({status?.database_dialect ?? "sqlite"}) • Telemetry Off • Real Scanners Disabled
            </p>
          </div>
          <button
            onClick={() => void refreshAll()}
            className="flex items-center gap-1.5 rounded-lg border border-gray-700 px-3 py-1.5 text-xs text-gray-200 hover:bg-gray-800"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>

        {error && <div className="mb-4 rounded-lg border border-red-800 bg-red-950/60 p-3 text-sm text-red-200">{error}</div>}
        {notice && (
          <div className="mb-4 rounded-lg border border-emerald-800 bg-emerald-950/50 p-3 text-sm text-emerald-200">
            {notice}
          </div>
        )}

        {section === "dashboard" && dashboard && (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
              {Object.entries(dashboard.counts).map(([k, v]) => (
                <div key={k} className="rounded-xl border border-gray-800 bg-gray-900 p-4">
                  <div className="text-xs uppercase tracking-wide text-gray-400">{k.replace("_", " ")}</div>
                  <div className="mt-1 text-2xl font-bold text-white">{v}</div>
                </div>
              ))}
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-gray-800 bg-gray-900 p-4">
                <h2 className="mb-3 text-sm font-medium text-white">Severity Distribution (Demo/Mock)</h2>
                {Object.keys(dashboard.severity_distribution).length === 0 ? (
                  <p className="text-sm text-gray-400">No findings yet. Submit a mock scan to populate.</p>
                ) : (
                  <ul className="space-y-2 text-sm">
                    {Object.entries(dashboard.severity_distribution).map(([sev, count]) => (
                      <li key={sev} className="flex justify-between rounded bg-gray-950 px-3 py-1.5">
                        <span>{sev}</span>
                        <span className="font-mono font-semibold text-white">{count}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="rounded-xl border border-gray-800 bg-gray-900 p-4">
                <h2 className="mb-3 text-sm font-medium text-white">Recent Activity</h2>
                {dashboard.recent_activity.length === 0 ? (
                  <p className="text-sm text-gray-400">No audit events recorded yet.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs text-gray-300">
                    {dashboard.recent_activity.map((ev) => (
                      <li key={ev.id} className="flex justify-between rounded bg-gray-950 px-2.5 py-1.5">
                        <span className="font-mono text-emerald-300">{ev.action}</span>
                        <span className="text-gray-500">{ev.actor}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        )}

        {section === "projects" && (
          <div className="space-y-4">
            <form onSubmit={handleCreateProject} className="flex flex-wrap gap-2 rounded-xl border border-gray-800 bg-gray-900 p-4">
              <input
                value={projName}
                onChange={(e) => setProjName(e.target.value)}
                placeholder="Project name"
                className="rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
                required
              />
              <input
                value={projDesc}
                onChange={(e) => setProjDesc(e.target.value)}
                placeholder="Description"
                className="flex-1 rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
              />
              <button className="rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500">
                Create Project
              </button>
            </form>
            <div className="space-y-2">
              {projects.length === 0 ? (
                <p className="text-sm text-gray-400">No projects yet. Create one above to begin Stage 1 testing.</p>
              ) : (
                projects.map((p) => (
                  <div key={p.id} className="flex items-center justify-between rounded-lg border border-gray-800 bg-gray-900 p-3">
                    <div>
                      <div className="font-medium text-white">{p.name}</div>
                      <div className="text-xs text-gray-400">{p.description || "No description"} • ID: {p.id.slice(0, 8)}</div>
                    </div>
                    <button
                      onClick={() => setSelectedProjectId(p.id)}
                      className={`rounded px-3 py-1 text-xs ${selectedProjectId === p.id ? "bg-emerald-600 text-white" : "border border-gray-700 text-gray-300"}`}
                    >
                      {selectedProjectId === p.id ? "Selected" : "Select"}
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {section === "assets" && (
          <div className="space-y-4">
            <form onSubmit={handleCreateAsset} className="flex gap-2 rounded-xl border border-gray-800 bg-gray-900 p-4">
              <input
                value={assetTarget}
                onChange={(e) => setAssetTarget(e.target.value)}
                className="flex-1 rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
              />
              <button className="rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white">Add Asset</button>
            </form>
            <div className="space-y-2">
              {assets.length === 0 ? (
                <p className="text-sm text-gray-400">No assets registered yet.</p>
              ) : (
                assets.map((a) => (
                  <div key={a.id} className="rounded-lg border border-gray-800 bg-gray-900 p-3 text-sm">
                    <span className="mr-2 rounded bg-gray-800 px-2 py-0.5 text-xs uppercase text-emerald-300">{a.asset_type}</span>
                    <span className="text-white">{a.value}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {section === "scans" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2 rounded-xl border border-gray-800 bg-gray-900 p-4">
              <select
                value={scanScenario}
                onChange={(e) => setScanScenario(e.target.value as typeof scanScenario)}
                className="rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
              >
                <option value="standard">Mock: Standard</option>
                <option value="canary_secret">Mock: Redaction Canary</option>
                <option value="slow">Mock: Slow (Cancel Test)</option>
                <option value="fail">Mock: Simulated Failure</option>
              </select>
              <input
                value={assetTarget}
                onChange={(e) => setAssetTarget(e.target.value)}
                className="flex-1 rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
              />
              <button
                onClick={() => void handleLaunchMockScan()}
                className="flex items-center gap-1.5 rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500"
              >
                <Play className="h-4 w-4" /> Run Mock Scan
              </button>
            </div>
            <div className="space-y-2">
              {jobs.length === 0 ? (
                <p className="text-sm text-gray-400">No scan jobs yet.</p>
              ) : (
                jobs.map((j) => (
                  <div key={j.id} className="flex items-center justify-between rounded-lg border border-gray-800 bg-gray-900 p-3 text-sm">
                    <div>
                      <div className="font-medium text-white">
                        {j.target}{" "}
                        <span className="ml-1 rounded bg-amber-900/40 px-1.5 py-0.5 text-[11px] text-amber-300">
                          DEMO/MOCK
                        </span>
                      </div>
                      <div className="text-xs text-gray-400">
                        Status: <strong className="text-white">{j.status}</strong> ({j.progress}%) • Via: {j.initiated_via}
                        {j.error_message ? ` • ${j.error_message}` : ""}
                      </div>
                    </div>
                    {(j.status === "Queued" || j.status === "Running") && (
                      <button
                        onClick={() => void handleCancelJob(j.id)}
                        className="rounded border border-red-700 px-3 py-1 text-xs text-red-300 hover:bg-red-950"
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {section === "findings" && (
          <div className="space-y-2">
            {findings.length === 0 ? (
              <p className="text-sm text-gray-400">No normalized findings yet. Run a mock scan to generate test data.</p>
            ) : (
              findings.map((f) => (
                <div key={f.id} className="rounded-lg border border-gray-800 bg-gray-900 p-4 text-sm">
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <div className="font-medium text-white">{f.title}</div>
                      <div className="mt-1 text-xs text-gray-400">
                        {f.source_tool} / {f.source_rule_id} • {f.endpoint_or_location} • Seen: {f.occurrence_count}x •{" "}
                        Proof: {f.proof_status}
                      </div>
                      <pre className="mt-2 overflow-x-auto rounded bg-gray-950 p-2 text-xs text-emerald-300">
                        {f.evidence_snippet}
                      </pre>
                    </div>
                    <select
                      value={f.status}
                      onChange={(e) => void handleFindingStatus(f.id, e.target.value)}
                      className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-xs text-white"
                    >
                      {["Open", "Triaged", "False Positive", "Accepted Risk", "Fixed", "Reopened"].map((st) => (
                        <option key={st} value={st}>{st}</option>
                      ))}
                    </select>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {section === "reports" && (
          <div className="space-y-4">
            <button
              onClick={() => void handleCreateReport()}
              className="rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500"
            >
              Generate Summary Report
            </button>
            <div className="space-y-2">
              {reports.length === 0 ? (
                <p className="text-sm text-gray-400">No reports generated yet.</p>
              ) : (
                reports.map((r) => (
                  <div key={r.id} className="rounded-lg border border-gray-800 bg-gray-900 p-3 text-sm">
                    <div className="font-medium text-white">{r.title} ({r.format})</div>
                    <pre className="mt-2 overflow-x-auto rounded bg-gray-950 p-2 text-xs text-gray-300">
                      {JSON.stringify(r.summary_json, null, 2)}
                    </pre>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {section === "settings" && status && (
          <div className="space-y-3 rounded-xl border border-gray-800 bg-gray-900 p-4 text-sm">
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="text-gray-400">Version</div><div className="text-white">{status.version}</div>
              <div className="text-gray-400">Instance ID</div><div className="text-white">{status.instance_id}</div>
              <div className="text-gray-400">Loopback Bind</div><div className="text-white">{status.host}:{status.port}</div>
              <div className="text-gray-400">Database Dialect</div><div className="text-white">{status.database_dialect}</div>
              <div className="text-gray-400">Real Scanners Allowed</div><div className="text-emerald-400">{String(status.allow_real_scanners)}</div>
              <div className="text-gray-400">Telemetry Enabled</div><div className="text-emerald-400">{String(status.telemetry_enabled)}</div>
              <div className="text-gray-400">CLI Token Protection</div><div className="text-white">{status.cli_auth_protection}</div>
              <div className="text-gray-400">Evidence Policy</div><div className="text-white">{status.evidence_policy}</div>
              <div className="text-gray-400">In-Memory CSRF Active</div><div className="text-white">{getCsrfNonce() ? "Yes" : "No"}</div>
              <div className="text-gray-400">Is Security Sandbox?</div><div className="text-amber-300">{String(status.containment.is_security_sandbox)}</div>
            </div>
            <div className="rounded bg-amber-950/40 p-3 text-xs text-amber-200">{status.containment.note}</div>
          </div>
        )}
      </main>
    </div>
  );
}
