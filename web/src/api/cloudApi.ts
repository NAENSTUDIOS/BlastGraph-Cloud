import type {
  AnalysisBundle,
  AuditEventRecord,
  CloudDashboardMetrics,
  CloudHealthResponse,
  CloudJobRecord,
  CloudOperatingMode,
  CloudOperatorSession,
  PreflightResult,
} from "../shared/types/cloudTypes";

export class CloudApiError extends Error {
  status: number;
  code: string;
  detail: string;

  constructor(status: number, code: string, detail: string) {
    super(detail || code);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export function encodeUtf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

async function apiRequest<T>(
  path: string,
  options: RequestInit & { token?: string | null } = {},
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(path, {
    ...options,
    headers,
  });

  const ctype = resp.headers.get("Content-Type") || "";
  const isJson = ctype.includes("application/json");
  const payload = isJson ? await resp.json() : await resp.text();

  if (!resp.ok) {
    const obj = typeof payload === "object" && payload ? (payload as Record<string, unknown>) : {};
    const code = String(obj.error || obj.error_code || `HTTP_${resp.status}`);
    const detail = String(obj.safe_message || obj.message || obj.detail || resp.statusText || code);
    throw new CloudApiError(resp.status, code, detail);
  }
  return payload as T;
}

export async function fetchHealth(): Promise<CloudHealthResponse> {
  return apiRequest<CloudHealthResponse>("/api/health");
}

export async function fetchAuthSession(token: string | null): Promise<{
  authenticated: boolean;
  require_auth: boolean;
  operator: CloudOperatorSession | null;
}> {
  return apiRequest("/api/auth/session", { token });
}

export async function loginOperator(
  operatorId: string,
  password: string,
): Promise<{ token: string; operator: CloudOperatorSession }> {
  return apiRequest("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ operator_id: operatorId, password }),
  });
}

export async function logoutOperator(token: string | null): Promise<{ logged_out: boolean }> {
  return apiRequest("/api/auth/logout", {
    method: "POST",
    body: JSON.stringify({}),
    token,
  });
}

export async function fetchDashboard(token: string | null): Promise<{
  mode: CloudOperatingMode;
  aws_connected: boolean;
  metrics: CloudDashboardMetrics;
  recent_jobs: CloudJobRecord[];
}> {
  return apiRequest("/api/dashboard", { token });
}

export async function fetchJobs(
  token: string | null,
  params: { limit?: number; offset?: number; state?: string; q?: string } = {},
): Promise<{ jobs: CloudJobRecord[] }> {
  const sp = new URLSearchParams();
  if (params.limit) sp.set("limit", String(params.limit));
  if (params.offset) sp.set("offset", String(params.offset));
  if (params.state && params.state !== "ALL") sp.set("state", params.state);
  if (params.q && params.q.trim()) sp.set("q", params.q.trim());
  const qs = sp.toString();
  return apiRequest(`/api/jobs${qs ? `?${qs}` : ""}`, { token });
}

export async function runPreflight(
  planText: string,
  token: string | null,
): Promise<{ preflight: PreflightResult }> {
  return apiRequest("/api/jobs/preflight", {
    method: "POST",
    token,
    body: JSON.stringify({ plan_base64: encodeUtf8ToBase64(planText) }),
  });
}

export async function submitAnalysisJob(
  params: {
    planText: string;
    filename: string;
    telemetryText?: string | null;
  },
  token: string | null,
): Promise<{
  status: string;
  upload_id: string;
  mode: CloudOperatingMode;
  report_prefix: string;
  job: CloudJobRecord;
  bundle: AnalysisBundle;
}> {
  const body: Record<string, string> = {
    plan_base64: encodeUtf8ToBase64(params.planText),
    filename: params.filename,
  };
  if (params.telemetryText && params.telemetryText.trim()) {
    body.telemetry_base64 = encodeUtf8ToBase64(params.telemetryText);
  }
  return apiRequest("/api/jobs", {
    method: "POST",
    token,
    body: JSON.stringify(body),
  });
}

export async function fetchJobReport(
  uploadId: string,
  token: string | null,
): Promise<{ bundle: AnalysisBundle }> {
  return apiRequest(`/api/jobs/${encodeURIComponent(uploadId)}/report`, { token });
}

export async function simulateJobControls(
  uploadId: string,
  selectedControlIds: string[],
  token: string | null,
): Promise<{ bundle: AnalysisBundle }> {
  return apiRequest(`/api/jobs/${encodeURIComponent(uploadId)}/simulate`, {
    method: "POST",
    token,
    body: JSON.stringify({ selected_control_ids: selectedControlIds }),
  });
}

export async function downloadJobArtifact(
  uploadId: string,
  format: "json" | "manifest" | "summary" | "html",
  token: string | null,
): Promise<{ filename: string; contentType: string; blob: Blob }> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(`/api/jobs/${encodeURIComponent(uploadId)}/export?format=${format}`, {
    headers,
  });
  if (!resp.ok) {
    throw new CloudApiError(resp.status, `HTTP_${resp.status}`, `Failed to export ${format} artifact.`);
  }
  const ext = format === "html" ? "html" : "json";
  const prefix = format === "summary" ? "report-summary" : format === "manifest" ? "manifest" : "report";
  const blob = await resp.blob();
  return {
    filename: `${uploadId}-${prefix}.${ext}`,
    contentType: resp.headers.get("Content-Type") || "application/octet-stream",
    blob,
  };
}

export async function runRetentionCleanup(token: string | null): Promise<{
  purged_count: number;
  purged_upload_ids: string[];
}> {
  return apiRequest("/api/retention/cleanup", {
    method: "POST",
    token,
    body: JSON.stringify({}),
  });
}

export async function fetchAuditEvents(
  token: string | null,
  limit = 100,
): Promise<{ events: AuditEventRecord[] }> {
  return apiRequest(`/api/audit?limit=${limit}`, { token });
}
