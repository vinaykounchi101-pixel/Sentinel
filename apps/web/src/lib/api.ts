/**
 * Sentinel Web API client.
 * Security (ADR-0003 B1):
 * - NEVER stores bearer tokens or CSRF nonces in localStorage / sessionStorage.
 * - Uses HttpOnly + SameSite=Strict session cookie (`credentials: "include"`).
 * - Holds CSRF nonce strictly in module memory for state-changing requests.
 */

const API_BASE = process.env.NEXT_PUBLIC_SENTINEL_API_URL || "http://127.0.0.1:8000";

let inMemoryCsrfNonce: string | null = null;

export function setCsrfNonce(nonce: string | null): void {
  inMemoryCsrfNonce = nonce;
}

export function getCsrfNonce(): string | null {
  return inMemoryCsrfNonce;
}

export async function exchangeLaunchCode(code: string): Promise<{ authenticated: boolean; csrf_nonce: string }> {
  const res = await fetch(`${API_BASE}/api/v1/auth/local/exchange`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  if (!res.ok) {
    throw new Error(`Launch code exchange failed (${res.status})`);
  }
  const data = await res.json();
  setCsrfNonce(data.csrf_nonce);
  return data;
}

export async function restoreSession(): Promise<{ authenticated: boolean; csrf_nonce: string } | null> {
  const res = await fetch(`${API_BASE}/api/v1/auth/local/session`, {
    method: "GET",
    credentials: "include",
  });
  if (!res.ok) {
    setCsrfNonce(null);
    return null;
  }
  const data = await res.json();
  setCsrfNonce(data.csrf_nonce);
  return data;
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string> | undefined),
  };
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && inMemoryCsrfNonce) {
    headers["X-Sentinel-CSRF"] = inMemoryCsrfNonce;
  }
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    method,
    headers,
    credentials: "include",
    cache: "no-store",
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      if (err?.detail) detail = String(err.detail);
    } catch {
      /* ignore non-JSON error */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export async function downloadReportExport(reportId: string, format: "json" | "html"): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/reports/${reportId}/export?format=${format}`, {
    method: "GET",
    credentials: "include",
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Export failed (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `sentinel-report-${reportId.slice(0, 8)}.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
