"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Download,
  FileText,
  FolderKanban,
  LayoutDashboard,
  Play,
  RefreshCw,
  Server,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  apiRequest,
  downloadReportExport,
  exchangeLaunchCode,
  getCsrfNonce,
  restoreSession,
} from "@/lib/api";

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
  category_distribution?: Record<string, number>;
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
  excluded_targets: string[];
  allow_private_local_lab: boolean;
  authorization_basis: string;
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
  description: string;
  severity: string;
  category: string;
  priority: string;
  risk_score?: number;
  risk_band?: string;
  triage_notes: string;
  proof_status: string;
  status: string;
  endpoint_or_location: string;
  remediation: string;
  occurrence_count: number;
  is_mock: boolean;
  evidence_snippet: string;
}

interface FindingDetail {
  finding: Finding;
  asset: { id: string; asset_type: string; value: string } | null;
  evidence: {
    id: string;
    evidence_tier: string;
    redaction_status: string;
    mime_type: string;
    size_bytes: number;
    sha256: string;
  } | null;
  comments: Array<{ id: string; author: string; body: string; created_at: string }>;
  related_findings: Array<{ id: string; title: string; severity: string; status: string; category: string }>;
  audit_history: Array<{ id: string; action: string; actor: string; created_at: string }>;
}

interface SecurityGateItem {
  gate_id: string;
  title: string;
  mandatory: boolean;
  status: string;
  reason: string;
}

interface SecurityGatesResponse {
  allow_real_scanners: boolean;
  can_execute_real_scanners: boolean;
  gates: SecurityGateItem[];
  wsl2: {
    accessible: boolean;
    distributions: string[];
    worker_user_configured: boolean;
    automount_disabled: boolean;
    reason: string;
  };
}

interface ScannerCapabilityItem {
  adapter_id: string;
  tool_name: string;
  adapter_version: string;
  is_mock: boolean;
  available: boolean;
  unavailable_reasons: string[];
}

interface PostureData {
  scoring_version: string;
  totals: {
    findings: number;
    open: number;
    resolved: number;
    recurring: number;
    overdue_remediation: number;
  };
  severity_distribution: Record<string, number>;
  risk_distribution: Record<string, number>;
  top_risk_projects: Array<{
    project_id: string;
    project_name: string;
    max_risk_score: number;
    open_findings: number;
    assessment_coverage_pct: number;
  }>;
  top_risk_assets: Array<{
    id: string;
    value: string;
    asset_type: string;
    max_risk_score: number;
    open_findings: number;
  }>;
  remediation_progress_pct: number;
}

interface CompareResult {
  summary: { newly_discovered: number; resolved: number; recurring: number };
  newly_discovered: Array<{ id: string; title: string; severity: string; risk_score: number }>;
  resolved: Array<{ id: string; title: string; severity: string; risk_score: number }>;
  recurring: Array<{ id: string; title: string; severity: string; risk_score: number }>;
}

interface RiskExplanation {
  scoring_version: string;
  score: number;
  band: string;
  formula: string;
  age_days: number;
  missing_context: string[];
  factors: Array<{ name: string; value: unknown; multiplier?: number; impact?: number; bonus?: number; note?: string }>;
}

interface NotificationItem {
  id: string;
  event_type: string;
  severity: string;
  title: string;
  body: string;
  is_read: boolean;
  created_at: string;
}

interface ScheduleItem {
  id: string;
  project_id: string;
  scope_id: string;
  name: string;
  target: string;
  scenario: string;
  frequency: string;
  enabled: boolean;
  last_status: string;
  next_run_at: string | null;
}

interface StatusHistoryItem {
  id: string;
  previous_status: string | null;
  new_status: string;
  actor: string;
  origin: string;
  reason: string;
  created_at: string;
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
    suspended_assign_supported?: boolean;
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

const SEVERITY_BADGE: Record<string, string> = {
  Critical: "bg-red-900/60 text-red-200 border-red-700",
  High: "bg-orange-900/60 text-orange-200 border-orange-700",
  Medium: "bg-amber-900/50 text-amber-200 border-amber-700",
  Low: "bg-sky-900/50 text-sky-200 border-sky-700",
  Informational: "bg-gray-800 text-gray-300 border-gray-700",
};

const ASSET_TYPES = ["url", "domain", "host", "ip", "repository", "file", "package", "container", "service", "cloud_resource"];
const FINDING_STATUSES = ["Open", "Triaged", "False Positive", "Accepted Risk", "Fixed", "Reopened"];

export default function SentinelHome() {
  const [section, setSection] = useState<Section>("dashboard");
  const [authenticated, setAuthenticated] = useState(false);
  const [launchInput, setLaunchInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [scopes, setScopes] = useState<Scope[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [reports, setReports] = useState<Report[]>([]);
  const [gatesData, setGatesData] = useState<SecurityGatesResponse | null>(null);
  const [scannerCaps, setScannerCaps] = useState<ScannerCapabilityItem[]>([]);
  const [posture, setPosture] = useState<PostureData | null>(null);
  const [activeRisk, setActiveRisk] = useState<RiskExplanation | null>(null);
  const [baseJobId, setBaseJobId] = useState("");
  const [targetJobId, setTargetJobId] = useState("");
  const [compareResult, setCompareResult] = useState<CompareResult | null>(null);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [schedules, setSchedules] = useState<ScheduleItem[]>([]);
  const [activeHistory, setActiveHistory] = useState<StatusHistoryItem[]>([]);
  const [schedName, setSchedName] = useState("Daily Mock Check");
  const [schedFreq, setSchedFreq] = useState<"once" | "daily" | "weekly">("daily");

  // Form states
  const [projName, setProjName] = useState("");
  const [projDesc, setProjDesc] = useState("");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [editingScopeId, setEditingScopeId] = useState<string | null>(null);
  const [scopeTargetsInput, setScopeTargetsInput] = useState("");
  const [scopeExclusionsInput, setScopeExclusionsInput] = useState("");

  const [assetType, setAssetType] = useState("url");
  const [assetTarget, setAssetTarget] = useState("http://127.0.0.1:18080/");
  const [assetSearch, setAssetSearch] = useState("");
  const [assetFilterType, setAssetFilterType] = useState("");

  const [scanScenario, setScanScenario] = useState<
    "standard" | "web_api" | "code_security" | "dependency_security" | "sarif_sample" | "canary_secret" | "fail" | "slow"
  >("standard");
  const [sarifText, setSarifText] = useState("");

  // Findings filters, bulk triage, detail drawer
  const [findingSearch, setFindingSearch] = useState("");
  const [findingFilterSeverity, setFindingFilterSeverity] = useState("");
  const [findingFilterStatus, setFindingFilterStatus] = useState("");
  const [findingFilterCategory, setFindingFilterCategory] = useState("");
  const [findingSort, setFindingSort] = useState("last_seen");
  const [selectedFindingIds, setSelectedFindingIds] = useState<string[]>([]);
  const [bulkStatus, setBulkStatus] = useState("Triaged");
  const [activeDetail, setActiveDetail] = useState<FindingDetail | null>(null);
  const [evidenceContent, setEvidenceContent] = useState<string | null>(null);
  const [commentBody, setCommentBody] = useState("");

  const [reportTitle, setReportTitle] = useState("Stage 2 Summary Report");

  const refreshAll = useCallback(async () => {
    setError(null);
    const [d, s, p, sc, a, j, f, r, g, caps, pos, notifs, scheds] = await Promise.all([
      apiRequest<DashboardData>("/api/v1/dashboard"),
      apiRequest<SystemStatus>("/api/v1/system/status"),
      apiRequest<Project[]>("/api/v1/projects"),
      apiRequest<Scope[]>("/api/v1/scopes"),
      apiRequest<Asset[]>("/api/v1/assets"),
      apiRequest<ScanJob[]>("/api/v1/jobs"),
      apiRequest<Finding[]>("/api/v1/findings"),
      apiRequest<Report[]>("/api/v1/reports"),
      apiRequest<SecurityGatesResponse>("/api/v1/security/gates"),
      apiRequest<{ scanners: ScannerCapabilityItem[] }>("/api/v1/scanners/capabilities"),
      apiRequest<PostureData>("/api/v1/analytics/posture"),
      apiRequest<NotificationItem[]>("/api/v1/notifications"),
      apiRequest<ScheduleItem[]>("/api/v1/schedules"),
    ]);
    setDashboard(d);
    setStatus(s);
    setProjects(p);
    setScopes(sc);
    setAssets(a);
    setJobs(j);
    setFindings(f);
    setReports(r);
    setGatesData(g);
    setScannerCaps(caps.scanners || []);
    setPosture(pos);
    setNotifications(notifs);
    setSchedules(scheds);
    setSelectedProjectId((prev) => (prev && p.some((x) => x.id === prev) ? prev : p.length > 0 ? p[0].id : ""));
  }, []);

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
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const openFindingDetail = async (findingId: string) => {
    setError(null);
    setEvidenceContent(null);
    setActiveRisk(null);
    setActiveHistory([]);
    try {
      const [detail, risk, hist] = await Promise.all([
        apiRequest<FindingDetail>(`/api/v1/findings/${findingId}`),
        apiRequest<RiskExplanation>(`/api/v1/findings/${findingId}/risk`),
        apiRequest<StatusHistoryItem[]>(`/api/v1/findings/${findingId}/history`),
      ]);
      setActiveDetail(detail);
      setActiveRisk(risk);
      setActiveHistory(hist);
      if (detail.evidence?.id) {
        const ev = await apiRequest<{ content: unknown }>(`/api/v1/evidence/${detail.evidence.id}`);
        setEvidenceContent(ev.content ? JSON.stringify(ev.content, null, 2) : null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load finding detail.");
    }
  };

  const handleCreateSchedule = async () => {
    if (!selectedProjectId) return setError("Create a project first.");
    const scope = scopes.find((s) => s.project_id === selectedProjectId);
    if (!scope) return setError("No scope found for selected project.");
    try {
      await apiRequest("/api/v1/schedules", {
        method: "POST",
        body: JSON.stringify({
          project_id: selectedProjectId,
          scope_id: scope.id,
          name: schedName || "Scheduled Mock Assessment",
          target: assetTarget,
          scenario: scanScenario,
          frequency: schedFreq,
          adapter_id: "mock",
        }),
      });
      setNotice("Scheduled mock assessment created.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create schedule.");
    }
  };

  const handleRunDueSchedules = async () => {
    try {
      const res = await apiRequest<{ executed_count: number }>("/api/v1/schedules/run-due", { method: "POST" });
      setNotice(`Executed ${res.executed_count} due mock schedule(s).`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run schedules.");
    }
  };

  const handleMarkAllRead = async () => {
    try {
      await apiRequest("/api/v1/notifications/read-all", { method: "POST" });
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to mark notifications read.");
    }
  };

  const handleVerifyFix = async (findingId: string) => {
    try {
      await apiRequest(`/api/v1/findings/${findingId}/verify`, {
        method: "POST",
        body: JSON.stringify({ note: "Verified via Sentinel UI." }),
      });
      setNotice("Fix verification recorded.");
      await openFindingDetail(findingId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed.");
    }
  };

  const handleCompareJobs = async () => {
    if (!baseJobId || !targetJobId) return setError("Select both base and target jobs.");
    setError(null);
    try {
      const res = await apiRequest<CompareResult>(
        `/api/v1/analytics/compare?base_job_id=${encodeURIComponent(baseJobId)}&target_job_id=${encodeURIComponent(targetJobId)}`
      );
      setCompareResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Comparison failed.");
    }
  };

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
    setBusy(true);
    try {
      const p = await apiRequest<Project>("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({ name: projName, description: projDesc }),
      });
      await apiRequest<Scope>("/api/v1/scopes", {
        method: "POST",
        body: JSON.stringify({
          project_id: p.id,
          name: "Local Mock Scope",
          allowed_targets: ["http://127.0.0.1:18080/"],
          allow_private_local_lab: true,
          authorization_basis: "Owner-controlled local synthetic test fixture",
        }),
      });
      setProjName("");
      setProjDesc("");
      setSelectedProjectId(p.id);
      setNotice(`Created project "${p.name}" with local mock scope.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create project.");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleArchiveProject = async (p: Project) => {
    try {
      await apiRequest(`/api/v1/projects/${p.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_archived: !p.is_archived }),
      });
      setNotice(`${p.is_archived ? "Restored" : "Archived"} project "${p.name}".`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update project.");
    }
  };

  const handleDeleteProject = async (p: Project) => {
    try {
      await apiRequest(`/api/v1/projects/${p.id}`, { method: "DELETE" });
      setNotice(`Deleted project "${p.name}".`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete project.");
    }
  };

  const handleSaveScope = async (scopeId: string) => {
    try {
      const allowed = scopeTargetsInput.split(",").map((s) => s.trim()).filter(Boolean);
      const excluded = scopeExclusionsInput.split(",").map((s) => s.trim()).filter(Boolean);
      await apiRequest(`/api/v1/scopes/${scopeId}`, {
        method: "PATCH",
        body: JSON.stringify({ allowed_targets: allowed, excluded_targets: excluded }),
      });
      setEditingScopeId(null);
      setNotice("Scope updated.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update scope.");
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId) return setError("Create or select a project first.");
    try {
      await apiRequest("/api/v1/assets", {
        method: "POST",
        body: JSON.stringify({ project_id: selectedProjectId, asset_type: assetType, value: assetTarget }),
      });
      setNotice("Asset registered.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create asset.");
    }
  };

  const handleDeleteAsset = async (assetId: string) => {
    try {
      await apiRequest(`/api/v1/assets/${assetId}`, { method: "DELETE" });
      setNotice("Asset removed.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete asset.");
    }
  };

  const handleLaunchMockScan = async () => {
    if (!selectedProjectId) return setError("Create a project first.");
    const scope = scopes.find((s) => s.project_id === selectedProjectId);
    if (!scope) return setError("No scope found for selected project.");
    setBusy(true);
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
    } finally {
      setBusy(false);
    }
  };

  const handleImportSarif = async () => {
    if (!selectedProjectId) return setError("Select a project first.");
    try {
      const parsed = JSON.parse(sarifText);
      const res = await apiRequest<{ created: number; deduplicated: number }>("/api/v1/findings/import-sarif", {
        method: "POST",
        body: JSON.stringify({ project_id: selectedProjectId, sarif: parsed }),
      });
      setSarifText("");
      setNotice(`SARIF imported: ${res.created} created, ${res.deduplicated} deduplicated.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid SARIF JSON.");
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
      if (activeDetail?.finding.id === findingId) {
        await openFindingDetail(findingId);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid transition.");
    }
  };

  const handleFindingPriority = async (findingId: string, priority: string) => {
    try {
      await apiRequest(`/api/v1/findings/${findingId}`, {
        method: "PATCH",
        body: JSON.stringify({ priority }),
      });
      await refreshAll();
      if (activeDetail?.finding.id === findingId) {
        await openFindingDetail(findingId);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update priority.");
    }
  };

  const handleBulkTriage = async () => {
    if (selectedFindingIds.length === 0) return;
    try {
      const res = await apiRequest<{ updated: string[]; skipped: Array<{ id: string; reason: string }> }>(
        "/api/v1/findings/bulk-status",
        {
          method: "POST",
          body: JSON.stringify({ finding_ids: selectedFindingIds, status: bulkStatus }),
        }
      );
      setNotice(`Bulk triage updated ${res.updated.length}, skipped ${res.skipped.length}.`);
      setSelectedFindingIds([]);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bulk triage failed.");
    }
  };

  const handleAddComment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeDetail || !commentBody.trim()) return;
    try {
      await apiRequest(`/api/v1/findings/${activeDetail.finding.id}/comments`, {
        method: "POST",
        body: JSON.stringify({ body: commentBody.trim() }),
      });
      setCommentBody("");
      await openFindingDetail(activeDetail.finding.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add comment.");
    }
  };

  const handleCreateReport = async (fmt: "json" | "html") => {
    if (!selectedProjectId) return setError("Select a project first.");
    try {
      await apiRequest("/api/v1/reports", {
        method: "POST",
        body: JSON.stringify({ project_id: selectedProjectId, title: reportTitle || "Summary Report", format: fmt }),
      });
      setNotice(`Generated ${fmt.toUpperCase()} report with provenance and disclosures.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create report.");
    }
  };

  const filteredAssets = assets.filter((a) => {
    if (assetFilterType && a.asset_type !== assetFilterType) return false;
    if (assetSearch && !a.value.toLowerCase().includes(assetSearch.toLowerCase())) return false;
    return true;
  });

  const filteredFindings = [...findings]
    .filter((f) => {
      if (findingFilterSeverity && f.severity !== findingFilterSeverity) return false;
      if (findingFilterStatus && f.status !== findingFilterStatus) return false;
      if (findingFilterCategory && f.category !== findingFilterCategory) return false;
      if (findingSearch) {
        const needle = findingSearch.toLowerCase();
        if (
          !f.title.toLowerCase().includes(needle) &&
          !f.source_rule_id.toLowerCase().includes(needle) &&
          !f.endpoint_or_location.toLowerCase().includes(needle)
        ) {
          return false;
        }
      }
      return true;
    })
    .sort((a, b) => {
      if (findingSort === "occurrence_count") return b.occurrence_count - a.occurrence_count;
      if (findingSort === "severity") {
        const rank: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Informational: 4 };
        return (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9);
      }
      return 0;
    });

  if (!authenticated) {
    return (
      <main className="flex min-h-screen items-center justify-center p-6">
        <div className="w-full max-w-md rounded-xl border border-gray-800 bg-gray-900 p-6 shadow-xl">
          <div className="mb-4 flex items-center gap-3">
            <Shield className="h-8 w-8 text-emerald-400" />
            <div>
              <h1 className="text-xl font-semibold text-white">Sentinel Core</h1>
              <p className="text-xs text-gray-400">Stage 2 Mock-First Platform • ADR-0003 Bootstrap</p>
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
      <aside className="w-60 shrink-0 border-r border-gray-800 bg-gray-950 p-4">
        <div className="mb-6 flex items-center gap-2">
          <ShieldCheck className="h-6 w-6 text-emerald-400" />
          <div>
            <div className="font-semibold text-white">Sentinel</div>
            <div className="text-[11px] text-amber-400">Stage 2 • Mock Only</div>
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
      <main className="flex-1 overflow-x-hidden p-6">
        <div className="mb-6 flex flex-wrap items-center justify-between gap-2 border-b border-gray-800 pb-4">
          <div>
            <h1 className="text-xl font-semibold capitalize text-white">{section}</h1>
            <p className="text-xs text-gray-400">
              Live Sentinel Core API ({status?.database_dialect ?? "sqlite"}) • Telemetry Off • Real Scanners Disabled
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

            <div className="grid gap-4 md:grid-cols-3">
              <div className="rounded-xl border border-gray-800 bg-gray-900 p-4">
                <h2 className="mb-3 text-sm font-medium text-white">Severity Distribution (Mock)</h2>
                {Object.keys(dashboard.severity_distribution).length === 0 ? (
                  <p className="text-sm text-gray-400">No findings yet.</p>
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
                <h2 className="mb-3 text-sm font-medium text-white">Findings by Category</h2>
                {!dashboard.category_distribution || Object.keys(dashboard.category_distribution).length === 0 ? (
                  <p className="text-sm text-gray-400">Run Web, Code, or Dependency mock scans to populate.</p>
                ) : (
                  <ul className="space-y-2 text-sm">
                    {Object.entries(dashboard.category_distribution).map(([cat, count]) => (
                      <li key={cat} className="flex justify-between rounded bg-gray-950 px-3 py-1.5">
                        <span>{cat}</span>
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

            {posture && (
              <div className="grid gap-4 md:grid-cols-3">
                <div className="rounded-xl border border-gray-800 bg-gray-900 p-4">
                  <h2 className="mb-2 text-sm font-medium text-white">Risk Posture ({posture.scoring_version})</h2>
                  <div className="grid grid-cols-2 gap-2 text-xs">
                    <div className="rounded bg-gray-950 p-2"><span className="text-gray-400">Open</span><div className="text-lg font-bold text-white">{posture.totals.open}</div></div>
                    <div className="rounded bg-gray-950 p-2"><span className="text-gray-400">Resolved</span><div className="text-lg font-bold text-emerald-400">{posture.totals.resolved}</div></div>
                    <div className="rounded bg-gray-950 p-2"><span className="text-gray-400">Recurring</span><div className="text-lg font-bold text-amber-300">{posture.totals.recurring}</div></div>
                    <div className="rounded bg-gray-950 p-2"><span className="text-gray-400">Remediated</span><div className="text-lg font-bold text-white">{posture.remediation_progress_pct}%</div></div>
                  </div>
                </div>
                <div className="rounded-xl border border-gray-800 bg-gray-900 p-4">
                  <h2 className="mb-2 text-sm font-medium text-white">Top Risk Projects</h2>
                  {posture.top_risk_projects.length === 0 ? (
                    <p className="text-xs text-gray-400">No project risk data yet.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs">
                      {posture.top_risk_projects.map((p) => (
                        <li key={p.project_id} className="flex justify-between rounded bg-gray-950 px-2.5 py-1.5">
                          <span className="text-white">{p.project_name}</span>
                          <span className="font-mono text-amber-300">Risk {p.max_risk_score} ({p.assessment_coverage_pct}% cov)</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="rounded-xl border border-gray-800 bg-gray-900 p-4">
                  <h2 className="mb-2 text-sm font-medium text-white">Top Risk Assets</h2>
                  {posture.top_risk_assets.length === 0 ? (
                    <p className="text-xs text-gray-400">No asset risk data yet.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs">
                      {posture.top_risk_assets.map((a) => (
                        <li key={a.id} className="flex justify-between rounded bg-gray-950 px-2.5 py-1.5">
                          <span className="truncate text-white">{a.value}</span>
                          <span className="ml-2 shrink-0 font-mono text-amber-300">{a.max_risk_score}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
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
              <button disabled={busy} className="rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50">
                Create Project
              </button>
            </form>
            <div className="space-y-3">
              {projects.length === 0 ? (
                <p className="text-sm text-gray-400">No projects yet. Create one above to begin.</p>
              ) : (
                projects.map((p) => {
                  const pScopes = scopes.filter((s) => s.project_id === p.id);
                  return (
                    <div key={p.id} className="rounded-lg border border-gray-800 bg-gray-900 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="font-medium text-white">
                            {p.name}{" "}
                            {p.is_archived && <span className="ml-1 rounded bg-gray-800 px-1.5 py-0.5 text-[10px] text-gray-400">ARCHIVED</span>}
                          </div>
                          <div className="text-xs text-gray-400">{p.description || "No description"} • ID: {p.id.slice(0, 8)}</div>
                        </div>
                        <div className="flex gap-2">
                          <button
                            onClick={() => setSelectedProjectId(p.id)}
                            className={`rounded px-3 py-1 text-xs ${selectedProjectId === p.id ? "bg-emerald-600 text-white" : "border border-gray-700 text-gray-300"}`}
                          >
                            {selectedProjectId === p.id ? "Selected" : "Select"}
                          </button>
                          <button
                            onClick={() => void handleToggleArchiveProject(p)}
                            className="rounded border border-gray-700 px-2.5 py-1 text-xs text-gray-300 hover:bg-gray-800"
                          >
                            {p.is_archived ? "Restore" : "Archive"}
                          </button>
                          <button
                            onClick={() => void handleDeleteProject(p)}
                            className="rounded border border-red-800 px-2 py-1 text-xs text-red-300 hover:bg-red-950"
                            title="Delete project"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                      {pScopes.map((sc) => (
                        <div key={sc.id} className="mt-3 rounded border border-gray-800 bg-gray-950 p-3 text-xs">
                          <div className="flex items-center justify-between">
                            <span className="font-medium text-emerald-300">Scope: {sc.name}</span>
                            <button
                              onClick={() => {
                                setEditingScopeId(sc.id);
                                setScopeTargetsInput(sc.allowed_targets.join(", "));
                                setScopeExclusionsInput((sc.excluded_targets || []).join(", "));
                              }}
                              className="text-gray-400 hover:text-white"
                            >
                              Edit Scope
                            </button>
                          </div>
                          {editingScopeId === sc.id ? (
                            <div className="mt-2 space-y-2">
                              <input
                                value={scopeTargetsInput}
                                onChange={(e) => setScopeTargetsInput(e.target.value)}
                                placeholder="Allowed targets (comma-separated)"
                                className="w-full rounded border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-white"
                              />
                              <input
                                value={scopeExclusionsInput}
                                onChange={(e) => setScopeExclusionsInput(e.target.value)}
                                placeholder="Excluded targets (comma-separated)"
                                className="w-full rounded border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-white"
                              />
                              <div className="flex gap-2">
                                <button onClick={() => void handleSaveScope(sc.id)} className="rounded bg-emerald-600 px-3 py-1 text-xs text-white">Save</button>
                                <button onClick={() => setEditingScopeId(null)} className="rounded border border-gray-700 px-3 py-1 text-xs text-gray-300">Cancel</button>
                              </div>
                            </div>
                          ) : (
                            <div className="mt-1 text-gray-400">
                              Allowed: {sc.allowed_targets.join(", ")} • Exclusions: {(sc.excluded_targets || []).join(", ") || "None"} •{" "}
                              {sc.allow_private_local_lab ? "Local Lab Allowed" : "Public Only"}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}

        {section === "assets" && (
          <div className="space-y-4">
            <form onSubmit={handleCreateAsset} className="flex flex-wrap gap-2 rounded-xl border border-gray-800 bg-gray-900 p-4">
              <select
                value={assetType}
                onChange={(e) => setAssetType(e.target.value)}
                className="rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
              >
                {ASSET_TYPES.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
              <input
                value={assetTarget}
                onChange={(e) => setAssetTarget(e.target.value)}
                placeholder="Asset value (URL, host, repo://..., package)"
                className="flex-1 rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
                required
              />
              <button className="rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white">Add Asset</button>
            </form>
            <div className="flex flex-wrap gap-2">
              <input
                value={assetSearch}
                onChange={(e) => setAssetSearch(e.target.value)}
                placeholder="Search assets..."
                className="rounded border border-gray-700 bg-gray-950 px-3 py-1.5 text-xs text-white"
              />
              <select
                value={assetFilterType}
                onChange={(e) => setAssetFilterType(e.target.value)}
                className="rounded border border-gray-700 bg-gray-950 px-3 py-1.5 text-xs text-white"
              >
                <option value="">All types</option>
                {ASSET_TYPES.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </div>
            <div className="space-y-2">
              {filteredAssets.length === 0 ? (
                <p className="text-sm text-gray-400">No matching assets.</p>
              ) : (
                filteredAssets.map((a) => (
                  <div key={a.id} className="flex items-center justify-between rounded-lg border border-gray-800 bg-gray-900 p-3 text-sm">
                    <div>
                      <span className="mr-2 rounded bg-gray-800 px-2 py-0.5 text-xs uppercase text-emerald-300">{a.asset_type}</span>
                      <span className="text-white">{a.value}</span>
                      <span className="ml-2 text-xs text-gray-500">via {a.discovery_source}</span>
                    </div>
                    <button
                      onClick={() => void handleDeleteAsset(a.id)}
                      className="rounded border border-red-800/70 p-1 text-red-300 hover:bg-red-950"
                      title="Delete asset"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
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
                <option value="standard">Mock: Standard Web</option>
                <option value="web_api">Mock: Web &amp; API</option>
                <option value="code_security">Mock: Code Security (SAST)</option>
                <option value="dependency_security">Mock: Dependency Security (SCA)</option>
                <option value="sarif_sample">Mock: SARIF Sample</option>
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
                disabled={busy}
                onClick={() => void handleLaunchMockScan()}
                className="flex items-center gap-1.5 rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                <Play className="h-4 w-4" /> Run Mock Scan
              </button>
            </div>

            <div className="rounded-xl border border-gray-800 bg-gray-900 p-4">
              <h2 className="mb-2 flex items-center gap-1.5 text-sm font-medium text-white">
                <Upload className="h-4 w-4 text-emerald-400" /> Safe SARIF 2.1.0 Import (Untrusted Input Redacted &amp; Escaped)
              </h2>
              <textarea
                value={sarifText}
                onChange={(e) => setSarifText(e.target.value)}
                placeholder='Paste SARIF JSON here ({"version":"2.1.0","runs":[...]})'
                rows={3}
                className="w-full rounded border border-gray-700 bg-gray-950 p-2 font-mono text-xs text-white"
              />
              <button
                onClick={() => void handleImportSarif()}
                className="mt-2 rounded border border-emerald-700 px-3 py-1.5 text-xs text-emerald-300 hover:bg-emerald-950"
              >
                Import SARIF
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

            <div className="rounded-xl border border-gray-800 bg-gray-900 p-4 text-xs">
              <div className="mb-2 flex items-center justify-between">
                <h2 className="text-sm font-medium text-white">Scheduled Mock Assessments</h2>
                <button onClick={() => void handleRunDueSchedules()} className="rounded border border-emerald-700 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-950">
                  Run Due Now
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                <input value={schedName} onChange={(e) => setSchedName(e.target.value)} placeholder="Schedule name" className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-white" />
                <select value={schedFreq} onChange={(e) => setSchedFreq(e.target.value as typeof schedFreq)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-white">
                  <option value="once">Once</option>
                  <option value="daily">Daily</option>
                  <option value="weekly">Weekly</option>
                </select>
                <button onClick={() => void handleCreateSchedule()} className="rounded bg-emerald-600 px-3 py-1 text-white">Add Mock Schedule</button>
              </div>
              {schedules.length > 0 && (
                <ul className="mt-2 space-y-1">
                  {schedules.map((s) => (
                    <li key={s.id} className="flex justify-between rounded bg-gray-950 px-2.5 py-1.5">
                      <span className="text-white">{s.name} ({s.frequency}) • {s.scenario}</span>
                      <span className="text-gray-400">{s.last_status}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {jobs.length >= 2 && (
              <div className="rounded-xl border border-gray-800 bg-gray-900 p-4 text-xs">
                <h2 className="mb-2 text-sm font-medium text-white">Assessment Comparison (Fingerprint-Based)</h2>
                <div className="flex flex-wrap gap-2">
                  <select value={baseJobId} onChange={(e) => setBaseJobId(e.target.value)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-white">
                    <option value="">Select base job...</option>
                    {jobs.map((j) => <option key={j.id} value={j.id}>{j.id.slice(0, 8)} • {j.target}</option>)}
                  </select>
                  <select value={targetJobId} onChange={(e) => setTargetJobId(e.target.value)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-white">
                    <option value="">Select target job...</option>
                    {jobs.map((j) => <option key={j.id} value={j.id}>{j.id.slice(0, 8)} • {j.target}</option>)}
                  </select>
                  <button onClick={() => void handleCompareJobs()} className="rounded bg-emerald-600 px-3 py-1 text-white">Compare</button>
                </div>
                {compareResult && (
                  <div className="mt-3 grid grid-cols-3 gap-2">
                    <div className="rounded bg-gray-950 p-2">New: <strong className="text-amber-300">{compareResult.summary.newly_discovered}</strong></div>
                    <div className="rounded bg-gray-950 p-2">Resolved: <strong className="text-emerald-400">{compareResult.summary.resolved}</strong></div>
                    <div className="rounded bg-gray-950 p-2">Recurring: <strong className="text-white">{compareResult.summary.recurring}</strong></div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {section === "findings" && (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-2 rounded-xl border border-gray-800 bg-gray-900 p-3">
              <input
                value={findingSearch}
                onChange={(e) => setFindingSearch(e.target.value)}
                placeholder="Search title, rule, location..."
                className="flex-1 rounded border border-gray-700 bg-gray-950 px-3 py-1.5 text-xs text-white"
              />
              <select value={findingFilterSeverity} onChange={(e) => setFindingFilterSeverity(e.target.value)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-white">
                <option value="">All severities</option>
                {["Critical", "High", "Medium", "Low", "Informational"].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <select value={findingFilterStatus} onChange={(e) => setFindingFilterStatus(e.target.value)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-white">
                <option value="">All statuses</option>
                {FINDING_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <select value={findingFilterCategory} onChange={(e) => setFindingFilterCategory(e.target.value)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-white">
                <option value="">All categories</option>
                {["Web & API", "Code", "Dependency", "SARIF Import"].map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
              <select value={findingSort} onChange={(e) => setFindingSort(e.target.value)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-white">
                <option value="last_seen">Sort: Recent</option>
                <option value="severity">Sort: Severity</option>
                <option value="occurrence_count">Sort: Occurrences</option>
              </select>
            </div>

            {selectedFindingIds.length > 0 && (
              <div className="flex items-center gap-2 rounded-lg border border-emerald-800 bg-emerald-950/40 px-3 py-2 text-xs">
                <span className="text-emerald-200">{selectedFindingIds.length} selected</span>
                <select value={bulkStatus} onChange={(e) => setBulkStatus(e.target.value)} className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-xs text-white">
                  {FINDING_STATUSES.map((st) => <option key={st} value={st}>{st}</option>)}
                </select>
                <button onClick={() => void handleBulkTriage()} className="rounded bg-emerald-600 px-3 py-1 text-xs text-white">Apply Bulk Status</button>
              </div>
            )}

            {filteredFindings.length === 0 ? (
              <p className="text-sm text-gray-400">No normalized findings match the current filter.</p>
            ) : (
              filteredFindings.map((f) => (
                <div key={f.id} className="rounded-lg border border-gray-800 bg-gray-900 p-4 text-sm">
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex items-start gap-2.5">
                      <input
                        type="checkbox"
                        checked={selectedFindingIds.includes(f.id)}
                        onChange={(e) =>
                          setSelectedFindingIds((prev) =>
                            e.target.checked ? [...prev, f.id] : prev.filter((id) => id !== f.id)
                          )
                        }
                        className="mt-1"
                      />
                      <div>
                        <button onClick={() => void openFindingDetail(f.id)} className="text-left font-medium text-white hover:text-emerald-300">
                          {f.title}
                        </button>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-gray-400">
                          <span className={`rounded border px-1.5 py-0.5 text-[10px] ${SEVERITY_BADGE[f.severity] ?? SEVERITY_BADGE.Informational}`}>
                            {f.severity}
                          </span>
                          <span className="rounded bg-gray-800 px-1.5 py-0.5 text-[10px] text-gray-200">{f.category}</span>
                          <span className="rounded bg-gray-800 px-1.5 py-0.5 text-[10px] text-emerald-300">{f.priority}</span>
                          {typeof f.risk_score === "number" && (
                            <span className="rounded bg-gray-800 px-1.5 py-0.5 text-[10px] text-amber-200">
                              Risk {f.risk_score} ({f.risk_band || "Minimal"})
                            </span>
                          )}
                          <span>{f.source_tool} / {f.source_rule_id}</span>
                          <span>• {f.endpoint_or_location}</span>
                          <span>• Seen: {f.occurrence_count}x</span>
                        </div>
                        <pre className="mt-2 overflow-x-auto rounded bg-gray-950 p-2 text-xs text-emerald-300">
                          {f.evidence_snippet}
                        </pre>
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-col gap-1.5">
                      <select
                        value={f.status}
                        onChange={(e) => void handleFindingStatus(f.id, e.target.value)}
                        className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-xs text-white"
                      >
                        {FINDING_STATUSES.map((st) => <option key={st} value={st}>{st}</option>)}
                      </select>
                      <select
                        value={f.priority}
                        onChange={(e) => void handleFindingPriority(f.id, e.target.value)}
                        className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-xs text-white"
                      >
                        {["P1", "P2", "P3", "P4"].map((p) => <option key={p} value={p}>{p}</option>)}
                      </select>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {section === "reports" && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2 rounded-xl border border-gray-800 bg-gray-900 p-4">
              <input
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                placeholder="Report title"
                className="flex-1 rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
              />
              <button onClick={() => void handleCreateReport("json")} className="rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500">
                Generate JSON Report
              </button>
              <button onClick={() => void handleCreateReport("html")} className="rounded border border-emerald-600 px-4 py-2 text-sm font-medium text-emerald-300 hover:bg-emerald-950">
                Generate HTML Report
              </button>
            </div>
            <div className="space-y-2">
              {reports.length === 0 ? (
                <p className="text-sm text-gray-400">No reports generated yet.</p>
              ) : (
                reports.map((r) => (
                  <div key={r.id} className="rounded-lg border border-gray-800 bg-gray-900 p-4 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-medium text-white">{r.title} ({r.format.toUpperCase()})</div>
                      <div className="flex gap-2">
                        <button
                          onClick={() => void downloadReportExport(r.id, "json")}
                          className="flex items-center gap-1 rounded border border-gray-700 px-2.5 py-1 text-xs text-gray-200 hover:bg-gray-800"
                        >
                          <Download className="h-3.5 w-3.5" /> JSON
                        </button>
                        <button
                          onClick={() => void downloadReportExport(r.id, "html")}
                          className="flex items-center gap-1 rounded border border-emerald-700 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-950"
                        >
                          <Download className="h-3.5 w-3.5" /> Safe HTML
                        </button>
                      </div>
                    </div>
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
              <div className="text-gray-400">Suspended Job Assign</div><div className="text-white">{String(status.containment.suspended_assign_supported ?? false)}</div>
              <div className="text-gray-400">Is Security Sandbox?</div><div className="text-amber-300">{String(status.containment.is_security_sandbox)}</div>
            </div>
            <div className="rounded bg-amber-950/40 p-3 text-xs text-amber-200">{status.containment.note}</div>

            <div className="space-y-2 border-t border-gray-800 pt-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-medium text-white">
                  Internal Notifications ({notifications.filter((n) => !n.is_read).length} unread)
                </h2>
                <button onClick={() => void handleMarkAllRead()} className="rounded border border-gray-700 px-2 py-0.5 text-xs text-gray-300 hover:bg-gray-800">
                  Mark All Read
                </button>
              </div>
              {notifications.length === 0 ? (
                <p className="text-xs text-gray-400">No notifications recorded yet.</p>
              ) : (
                <div className="space-y-1">
                  {notifications.slice(0, 10).map((n) => (
                    <div key={n.id} className="rounded bg-gray-950 px-3 py-1.5 text-xs">
                      <span className={n.is_read ? "text-gray-400" : "font-medium text-emerald-300"}>{n.title}</span>
                      <span className="ml-2 text-[10px] text-gray-500">{n.event_type}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {gatesData && (
              <div className="space-y-2 border-t border-gray-800 pt-4">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-medium text-white">Stage 3 Mandatory Security Gates</h2>
                  <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${gatesData.can_execute_real_scanners ? "bg-emerald-900/50 text-emerald-300" : "bg-red-950 text-red-300"}`}>
                    {gatesData.can_execute_real_scanners ? "REAL SCANNERS ALLOWED" : "REAL SCANNERS GATED"}
                  </span>
                </div>
                <div className="rounded bg-gray-950 p-2.5 text-xs text-gray-300">
                  <strong>WSL2 Worker Probe:</strong> {gatesData.wsl2.accessible ? `Accessible (${gatesData.wsl2.distributions.join(", ") || "no distros"})` : "Inaccessible / Denied"} — {gatesData.wsl2.reason}
                </div>
                <div className="space-y-1.5">
                  {gatesData.gates.map((gate) => (
                    <div key={gate.gate_id} className="flex items-start justify-between gap-3 rounded bg-gray-950 px-3 py-2 text-xs">
                      <div>
                        <div className="font-medium text-white">{gate.title}</div>
                        <div className="text-gray-400">{gate.reason}</div>
                      </div>
                      <span className={`shrink-0 rounded px-2 py-0.5 text-[10px] uppercase ${gate.status === "passed" ? "bg-emerald-900/50 text-emerald-300" : gate.status === "failed" ? "bg-red-900/50 text-red-300" : "bg-amber-900/50 text-amber-300"}`}>
                        {gate.status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {scannerCaps.length > 0 && (
              <div className="space-y-2 border-t border-gray-800 pt-4">
                <h2 className="text-sm font-medium text-white">Scanner Adapter Capabilities</h2>
                <div className="space-y-1.5">
                  {scannerCaps.map((sc) => (
                    <div key={sc.adapter_id} className="flex items-start justify-between gap-3 rounded bg-gray-950 px-3 py-2 text-xs">
                      <div>
                        <div className="font-medium text-white">{sc.tool_name} ({sc.adapter_version})</div>
                        {sc.unavailable_reasons.length > 0 && (
                          <div className="text-gray-400">{sc.unavailable_reasons[0]}</div>
                        )}
                      </div>
                      <span className={`shrink-0 rounded px-2 py-0.5 text-[10px] uppercase ${sc.is_mock ? "bg-emerald-900/50 text-emerald-300" : sc.available ? "bg-emerald-900/50 text-emerald-300" : "bg-gray-800 text-amber-300"}`}>
                        {sc.is_mock ? "mock active" : sc.available ? "available" : "gated"}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </main>

      {/* Finding Detail & Evidence Drawer (XSS-safe text rendering) */}
      {activeDetail && (
        <div className="fixed inset-y-0 right-0 z-50 w-full max-w-xl overflow-y-auto border-l border-gray-800 bg-gray-950 p-5 shadow-2xl">
          <div className="mb-4 flex items-start justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">{activeDetail.finding.title}</h2>
              <p className="text-xs text-gray-400">
                {activeDetail.finding.source_rule_id} • {activeDetail.finding.category} • {activeDetail.finding.severity} / {activeDetail.finding.priority}
              </p>
            </div>
            <button onClick={() => setActiveDetail(null)} className="rounded p-1 text-gray-400 hover:bg-gray-800 hover:text-white">
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="space-y-4 text-xs text-gray-300">
            <div>
              <div className="mb-1 font-semibold text-white">Description</div>
              <p>{activeDetail.finding.description}</p>
            </div>
            <div>
              <div className="mb-1 font-semibold text-white">Remediation</div>
              <p className="text-emerald-200">{activeDetail.finding.remediation}</p>
            </div>
            <div>
              <div className="mb-1 font-semibold text-white">Redacted Evidence Snippet</div>
              <pre className="overflow-x-auto rounded bg-gray-900 p-2 text-emerald-300">{activeDetail.finding.evidence_snippet}</pre>
            </div>
            {activeRisk && (
              <div className="rounded border border-gray-800 bg-gray-900 p-2.5">
                <div className="mb-1 font-semibold text-white">
                  Risk Explanation: {activeRisk.score} ({activeRisk.band}) • Age: {activeRisk.age_days}d
                </div>
                <div className="text-[11px] text-gray-400">Model: {activeRisk.scoring_version}</div>
                {activeDetail.finding.status === "Accepted Risk" && (
                  <div className="mt-1 text-[11px] text-amber-300">
                    Business decision: Accepted Risk (technical score preserved).
                  </div>
                )}
                {activeDetail.finding.status === "Fixed" && (
                  <button
                    onClick={() => void handleVerifyFix(activeDetail.finding.id)}
                    className="mt-2 rounded bg-emerald-700 px-2.5 py-1 text-[11px] text-white"
                  >
                    Verify Fix
                  </button>
                )}
                {activeRisk.missing_context.length > 0 && (
                  <div className="mt-1 text-[11px] text-amber-300">
                    Missing context: {activeRisk.missing_context.join(", ")}
                  </div>
                )}
              </div>
            )}
            {activeHistory.length > 0 && (
              <div>
                <div className="mb-1 font-semibold text-white">Durable Lifecycle History ({activeHistory.length})</div>
                <ul className="space-y-1">
                  {activeHistory.map((h) => (
                    <li key={h.id} className="rounded bg-gray-900 px-2 py-1 text-[11px]">
                      <span className="text-white">{h.previous_status || "NEW"} → {h.new_status}</span>
                      <span className="ml-2 text-gray-500">({h.origin}) {h.reason}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {evidenceContent && (
              <div>
                <div className="mb-1 font-semibold text-white">Tier 1 Redacted Artifact Excerpt</div>
                <pre className="max-h-48 overflow-auto rounded bg-gray-900 p-2 text-[11px] text-gray-300">{evidenceContent}</pre>
              </div>
            )}
            {activeDetail.related_findings.length > 0 && (
              <div>
                <div className="mb-1 font-semibold text-white">Related Findings ({activeDetail.related_findings.length})</div>
                <ul className="space-y-1">
                  {activeDetail.related_findings.map((rf) => (
                    <li key={rf.id} className="rounded bg-gray-900 px-2 py-1">
                      <button onClick={() => void openFindingDetail(rf.id)} className="text-left text-emerald-300 hover:underline">
                        [{rf.severity}] {rf.title}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div>
              <div className="mb-1 font-semibold text-white">Triage Comments ({activeDetail.comments.length})</div>
              <div className="mb-2 space-y-1.5">
                {activeDetail.comments.map((c) => (
                  <div key={c.id} className="rounded bg-gray-900 p-2">
                    <div className="text-[10px] text-gray-500">{c.author} • {c.created_at}</div>
                    <div className="mt-0.5 text-gray-200">{c.body}</div>
                  </div>
                ))}
              </div>
              <form onSubmit={handleAddComment} className="flex gap-2">
                <input
                  value={commentBody}
                  onChange={(e) => setCommentBody(e.target.value)}
                  placeholder="Add triage note..."
                  className="flex-1 rounded border border-gray-700 bg-gray-900 px-2 py-1.5 text-xs text-white"
                />
                <button className="rounded bg-emerald-600 px-3 py-1.5 text-xs text-white">Post</button>
              </form>
            </div>
            <div>
              <div className="mb-1 font-semibold text-white">Audit History</div>
              <ul className="space-y-1">
                {activeDetail.audit_history.map((ev) => (
                  <li key={ev.id} className="flex justify-between rounded bg-gray-900 px-2 py-1 text-[11px]">
                    <span className="font-mono text-emerald-300">{ev.action}</span>
                    <span className="text-gray-500">{ev.actor}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
