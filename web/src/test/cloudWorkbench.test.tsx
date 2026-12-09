import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { useCloudStore } from "../app/store";
import { inspectUploadedPdf } from "../shared/utils/pdfPlanExtractor";
import { encodeCanonicalJcs, isExternalReportJsonText, verifyExternalReportImport } from "../shared/utils/reportVerification";

const SAMPLE_BUNDLE = {
  report: {
    schema_version: "1.0.0",
    core_version: "1.0.0",
    metadata: {
      mode: "OFFLINE",
      terraform_format_version: "1.2",
      terraform_version: "1.9.5",
      input_sha256: "a".repeat(64),
      non_exhaustive_redaction_notice: "Redacted sample notice",
    },
    engine_statuses: {
      iam: {
        engine: "Engine 2: IAM Governance",
        status: "NOT_APPLICABLE",
        reason: "Zero IAM resources in test baseline.",
        evaluated_items_count: 0,
      },
    },
    resource_summary: {
      total_resource_changes: 4,
      assets_count: 2,
      identities_count: 0,
      network_nodes_count: 2,
      redacted_count: 1,
      unknown_count: 1,
      redacted_paths: ["/resource_changes/0/change/after/password"],
      unknown_paths: ["/resource_changes/1/change/after_unknown/endpoint"],
    },
    iam_governance: { non_human_identities: [] },
    graph: {
      nodes: [
        {
          id: "internet",
          label: "0.0.0.0/0",
          node_type: "internet",
          resource_address: "internet",
          resource_type: "cidr",
          vpc_id: null,
          subnet_id: null,
          is_critical: false,
          is_entry: true,
          sensitive: false,
          unknown: false,
        },
        {
          id: "aws_db_instance.rds",
          label: "core_rds",
          node_type: "database",
          resource_address: "aws_db_instance.rds",
          resource_type: "aws_db_instance",
          vpc_id: null,
          subnet_id: null,
          is_critical: true,
          is_entry: false,
          sensitive: true,
          unknown: false,
        },
      ],
      edges: [
        {
          id: "e-1",
          source_id: "internet",
          target_id: "aws_db_instance.rds",
          relation_type: "NETWORK_REACHABLE",
          decision: "ALLOW",
          classification: "CONFIRMED_IN_MODEL",
          confidence: "HIGH",
          provenance: {
            resource_address: "aws_db_instance.rds",
            json_pointer: "/resource_changes/1/change/after",
            source_fixture: "plan.json",
          },
          evidence_summary: "Direct ingress from 0.0.0.0/0 on 5432",
          rule_trace: ["NET-SG-INGRESS"],
          assumptions: [],
          protocol: "tcp",
          port: 5432,
          action: null,
          sensitive: false,
          unknown: false,
        },
      ],
      blocked_edges: [],
      containers: [],
      paths: [
        {
          path_id: "PATH-001",
          node_ids: ["internet", "aws_db_instance.rds"],
          edge_ids: ["e-1"],
          classification: "CONFIRMED_IN_MODEL",
          confidence: "HIGH",
          entry_node_id: "internet",
          target_node_id: "aws_db_instance.rds",
          summary: "Internet -> RDS",
          assumptions: [],
        },
      ],
      confirmed_path_count: 1,
      potential_path_count: 0,
      indeterminate_path_count: 0,
      critical_asset_ids: ["aws_db_instance.rds"],
    },
    findings: [
      {
        finding_id: "F-001",
        engine: "network",
        rule_id: "NET-001",
        title: "Public SSH/DB Reachability",
        severity: "CRITICAL",
        confidence: "HIGH",
        classification: "CONFIRMED_IN_MODEL",
        explanation: "Reachable from 0.0.0.0/0",
        recommendation: "Restrict CIDR ingress",
        evidence: {},
        provenance: {
          resource_address: "aws_db_instance.rds",
          json_pointer: "/resource_changes/1/change/after",
          source_fixture: "plan.json",
        },
        affected_addresses: ["aws_db_instance.rds"],
        sensitive: false,
        unknown: false,
      },
    ],
    remediation: {
      status: "OPTIMAL",
      status_reason: "Minimum cost hitting set",
      total_cost: 2,
      selected_control_ids: ["REM-001"],
      candidates: [
        {
          control_id: "REM-001",
          title: "Restrict SG ingress",
          control_type: "SG_INGRESS",
          target_resource: "aws_security_group.pub",
          cost_weight: 2,
          covered_path_ids: ["PATH-001"],
          target_edge_ids: ["e-1"],
          simulated_patch: {},
          rationale: "Blocks 0.0.0.0/0 ingress",
          json_pointer: "/resource_changes/0",
        },
      ],
      broken_path_ids: ["PATH-001"],
      residual_path_ids: [],
      re_simulation_verified: true,
      limitations: [],
      simulated_graph: {
        edges: [],
        simulated_blocked_edges: [],
        paths: [],
        confirmed_path_count: 0,
        potential_path_count: 0,
        indeterminate_path_count: 0,
      },
    },
    detection_matrix: {
      status: "NOT_EVALUATED",
      status_reason: "No synthetic telemetry provided.",
      evaluated: false,
      rows: [],
    },
    diagnostics: [],
  },
  manifest: {
    schema_version: "1.0.0",
    core_version: "1.0.0",
    report_schema_version: "1.0.0",
    input_sha256: "a".repeat(64),
    report_sha256: "b".repeat(64),
    canonicalization: "RFC8785_JCS",
    timestamp: "2026-12-08T00:00:00Z",
    checksum_scope: "Canonical report digest",
  },
  summary: {
    schema_version: "1.0.0",
    core_version: "1.0.0",
    mode: "OFFLINE",
    status: "CONFIRMED_FINDINGS",
    input_sha256: "a".repeat(64),
    report_sha256: "b".repeat(64),
    severity_counts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
    classification_counts: { CONFIRMED_IN_MODEL: 1, POTENTIAL: 0, INDETERMINATE: 0 },
    confirmed_high_critical_count: 1,
    total_findings: 1,
    attack_path_count: 1,
    confirmed_path_count: 1,
    potential_path_count: 0,
    indeterminate_path_count: 0,
    confirmed_attack_path_count: 1,
    remediation_status: "OPTIMAL",
    detection_evaluated: false,
    safe_resource_addresses: [],
  },
};

function mockFetchImpl(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = String(input);
  const method = (init?.method ?? "GET").toUpperCase();

  const jsonResp = (data: unknown, status = 200) =>
    Promise.resolve(
      new Response(JSON.stringify(data), {
        status,
        headers: { "Content-Type": "application/json" },
      }),
    );

  if (url === "/api/health") {
    return jsonResp({
      status: "OK",
      mode: "OFFLINE",
      aws_connected: false,
      core_version: "1.0.0",
      core_wheel_sha256: "f".repeat(64),
      auth_mode: "LOCAL_OPTIONAL",
      storage: { sqlite_path: "blastgraph_cloud.db", recovered_from_corruption: false, recovered_stale_jobs: 0 },
    });
  }
  if (url === "/api/auth/session") {
    return jsonResp({ authenticated: false, require_auth: false, operator: null });
  }
  if (url === "/api/dashboard") {
    return jsonResp({
      mode: "OFFLINE",
      aws_connected: false,
      metrics: {
        total_jobs: 1,
        completed_jobs: 1,
        active_jobs: 0,
        failed_or_rejected_jobs: 0,
        total_findings: 1,
        severity_totals: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        confirmed_attack_paths: 1,
        potential_attack_paths: 0,
        indeterminate_attack_paths: 0,
        quota: { month_pk: "2026-12", used: 1, limit: 50, remaining: 49 },
        recovered_from_corruption: false,
      },
      recent_jobs: [
        {
          upload_id: "11111111-1111-4111-8111-111111111111",
          filename: "scenario_1_bastion_to_rds.json",
          mode: "OFFLINE",
          operator_id: "local-operator",
          state: "COMPLETED",
          error_code: null,
          safe_reason: null,
          input_sha256: "a".repeat(64),
          report_sha256: "b".repeat(64),
          report_prefix: "reports/11111111-1111-4111-8111-111111111111",
          summary: SAMPLE_BUNDLE.summary,
          stages: [],
          created_at: 1700000000,
          updated_at: 1700000005,
          last_event_time_ms: 1700000005000,
          expires_at: 1800000000,
        },
      ],
    });
  }
  if (url.startsWith("/api/jobs?") || url === "/api/jobs") {
    if (method === "GET") {
      return jsonResp({
        jobs: [
          {
            upload_id: "11111111-1111-4111-8111-111111111111",
            filename: "scenario_1_bastion_to_rds.json",
            mode: "OFFLINE",
            operator_id: "local-operator",
            state: "COMPLETED",
            error_code: null,
            safe_reason: null,
            input_sha256: "a".repeat(64),
            report_sha256: "b".repeat(64),
            report_prefix: "reports/11111111-1111-4111-8111-111111111111",
            summary: SAMPLE_BUNDLE.summary,
            stages: [],
            created_at: 1700000000,
            updated_at: 1700000005,
            last_event_time_ms: 1700000005000,
            expires_at: 1800000000,
          },
        ],
      });
    }
  }
  if (url.startsWith("/api/audit")) {
    return jsonResp({ events: [] });
  }
  if (url === "/api/jobs/11111111-1111-4111-8111-111111111111/report") {
    return jsonResp({ bundle: SAMPLE_BUNDLE });
  }
  if (url === "/api/jobs/11111111-1111-4111-8111-111111111111/simulate" && method === "POST") {
    const simCopy = structuredClone(SAMPLE_BUNDLE);
    simCopy.report.metadata.mode = "SIMULATED" as "OFFLINE";
    return jsonResp({ bundle: simCopy });
  }
  return jsonResp({ error: "NOT_FOUND" }, 404);
}

describe("BlastGraph Cloud Offline UI", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn(mockFetchImpl));
    useCloudStore.setState({
      activeSection: "dashboard",
      activeJob: null,
      activeBundle: null,
      simulatedBundle: null,
      theme: "dark",
      requireAuth: false,
      operator: null,
    });
  });

  it("renders dashboard metrics from /api/dashboard and navigates to job report views", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/BlastGraph Cloud Operations Dashboard/i)).toBeInTheDocument();
      expect(screen.getByText("scenario_1_bastion_to_rds.json")).toBeInTheDocument();
    });

    expect(screen.getByText(/MODE 1 — COMPLETE OFFLINE ACTIVE/i)).toBeInTheDocument();
    expect(screen.getByText(/DISCONNECTED/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Inspect$/i }));
    await waitFor(() => {
      expect(screen.getByText(/Attack Graph Investigation/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Accessible Table/i }));
    expect(screen.getByText(/Graph Nodes \(2\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Findings/i }));
    expect(screen.getAllByText(/Public SSH\/DB Reachability/i).length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: /IAM Governance/i }));
    expect(screen.getByText(/Engine 2 Status: NOT_APPLICABLE/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Remediation Sim/i }));
    expect(screen.getByText(/Restrict SG ingress/i)).toBeInTheDocument();
    expect(screen.getByText(/Remediation Cut-Set Diff Sandbox/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Inspect Config Patch/i }));
    expect(screen.getByText(/Hide Patch/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Evidence & Export/i }));
    expect(screen.getByText(/Deterministic Cryptographic Manifest/i)).toBeInTheDocument();
    expect(screen.getByText(/What SHA-256 Proves vs\. Does Not Prove/i)).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(screen.getByRole("dialog", { name: /Command palette search/i })).toBeInTheDocument();
  });

  it("toggles Light and Dark theme and navigates to Auth & Mode Settings", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/BlastGraph Cloud Operations Dashboard/i)).toBeInTheDocument();
    });

    const themeBtn = screen.getByRole("button", { name: /Switch to light theme/i });
    fireEvent.click(themeBtn);
    expect(document.documentElement.classList.contains("dark")).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: /Auth & Mode/i }));
    expect(screen.getByText(/Mode 2 — AWS Connected Architecture/i)).toBeInTheDocument();
  });
});

describe("BlastGraph Cloud Browser-Native Persistence & Adapters", () => {
  it("persists jobs/reports, enforces quota, exports/restores backups, and builds sanitized HTML", async () => {
    const { IndexedDbPersistenceAdapter, currentMonthPk } = await import(
      "../services/indexedDbPersistence"
    );
    const repo = new IndexedDbPersistenceAdapter();
    await repo.initialize();

    const job = {
      upload_id: "22222222-2222-4222-8222-222222222222",
      filename: "vpc_plan.json",
      mode: "OFFLINE" as const,
      operator_id: "default-local",
      state: "COMPLETED" as const,
      error_code: null,
      safe_reason: null,
      input_sha256: "c".repeat(64),
      report_sha256: "b".repeat(64),
      report_prefix: "indexeddb://default-local/22222222",
      summary: SAMPLE_BUNDLE.summary as never,
      stages: [],
      created_at: 1700000100,
      updated_at: 1700000101,
      last_event_time_ms: 1700000101000,
      expires_at: 1999999999,
    };

    const q1 = await repo.consumeMonthlyQuota(currentMonthPk(), 1);
    expect(q1.allowed).toBe(true);
    const q2 = await repo.consumeMonthlyQuota(currentMonthPk(), 1);
    expect(q2.allowed).toBe(false);

    await repo.saveJob(job);
    await repo.saveReportBundle(job.upload_id, SAMPLE_BUNDLE as never, '{"format_version":"1.2"}');
    const loaded = await repo.loadReportBundle(job.upload_id);
    expect(loaded?.bundle.manifest.report_sha256).toBe("b".repeat(64));

    const { buildBrowserCloudHtmlReport } = await import("../services/browserHtmlExporter");
    const htmlStr = buildBrowserCloudHtmlReport(SAMPLE_BUNDLE as never, {
      uploadId: job.upload_id,
      filename: job.filename,
      mode: "OFFLINE",
      runtimeLabel: "Browser-Native Pyodide + IndexedDB",
    });
    expect(htmlStr).toContain("Offline Evidence Report");
    expect(htmlStr).toContain("Browser-Native Pyodide + IndexedDB");

    const htmlArtifact = repo.buildExportArtifact(
      job.upload_id,
      job.filename,
      SAMPLE_BUNDLE as never,
      "html",
    );
    expect(htmlArtifact.filename).toBe(`${job.upload_id}-report.html`);
    expect(htmlArtifact.blob.size).toBeGreaterThan(500);

    const backup = await repo.exportWorkspaceBackup("default-local");
    expect(backup.jobs.length).toBe(1);

    await repo.clearAllData();
    expect((await repo.listJobs()).length).toBe(0);

    const restored = await repo.importWorkspaceBackup(backup);
    expect(restored.importedJobs).toBe(1);
    expect((await repo.listJobs()).length).toBe(1);
  });

  it("accepts PDF plan upload in Cloud UI and extracts embedded Terraform JSON cleanly", async () => {
    const tfJson = JSON.stringify({
      format_version: "1.2",
      terraform_version: "1.9.5",
      resource_changes: [
        { address: "aws_db_instance.core_rds", type: "aws_db_instance", change: { actions: ["create"], after: {} } },
      ],
    });
    const escaped = tfJson.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
    const streamBody = `BT (${escaped}) Tj ET`;
    const pdfBytes = new TextEncoder().encode(
      `%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n2 0 obj << /Length ${streamBody.length} >>\nstream\n${streamBody}\nendstream\n%%EOF`,
    );

    const extracted = await inspectUploadedPdf("cloud_plan.pdf", pdfBytes);
    expect(extracted.kind).toBe("terraform_plan_json");
    expect(extracted.jsonText).toContain("aws_db_instance.core_rds");

    useCloudStore.setState({
      activeSection: "intake",
      backendMode: "browser-native",
      requireAuth: false,
      operator: { operator_id: "default-local", role: "ADMIN", auth_method: "LOCAL", mode: "OFFLINE" },
    });
    render(<App />);
    const input = document.getElementById("cloud-plan-file") as HTMLInputElement;
    expect(input.accept).toContain(".pdf");
    const file = new File([pdfBytes], "cloud_plan.pdf", { type: "application/pdf" });
    Object.defineProperty(file, "arrayBuffer", { value: async () => pdfBytes.buffer });
    fireEvent.change(input, { target: { files: [file] } });
    expect(await screen.findByText(/Loaded: cloud_plan\.pdf/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Load Synthetic Sample Telemetry/i }));
    expect(await screen.findByText(/Active: sample_synthetic_telemetry\.json/i)).toBeInTheDocument();
  });

  it("verifies external report + manifest SHA-256 and renders DetectionMatrixView + SOLVER: OPTIMAL parity", async () => {
    const enc = new TextEncoder();
    const canonicalBytes = enc.encode(encodeCanonicalJcs(SAMPLE_BUNDLE.report));
    const digestBuf = await crypto.subtle.digest("SHA-256", canonicalBytes);
    const reportSha = Array.from(new Uint8Array(digestBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const reportBytes = enc.encode(JSON.stringify(SAMPLE_BUNDLE.report));
    const manifestBytes = enc.encode(
      JSON.stringify({
        schema_version: "1.0.0",
        core_version: "1.0.0",
        report_schema_version: "1.0.0",
        input_sha256: "a".repeat(64),
        report_sha256: reportSha,
        canonicalization: "RFC8785-JCS",
        timestamp: "2026-12-09T00:00:00Z",
        checksum_scope: "Canonical bytes",
      }),
    );

    const verified = await verifyExternalReportImport(reportBytes, manifestBytes);
    expect(verified.hashStatus).toBe("VERIFIED");

    const unverified = await verifyExternalReportImport(reportBytes, null);
    expect(unverified.hashStatus).toBe("UNVERIFIED_NO_MANIFEST");

    useCloudStore.setState({
      activeSection: "detection",
      activeBundle: verified.bundle as never,
      simulatedBundle: {
        ...verified.bundle,
        report: {
          ...verified.bundle.report,
          remediation: {
            ...verified.bundle.report.remediation,
            status: "APPROXIMATE",
          },
        },
      } as never,
      selectedControlIds: ["REM-001"],
      backendMode: "browser-native",
      requireAuth: false,
      operator: { operator_id: "default-local", role: "ADMIN", auth_method: "LOCAL", mode: "OFFLINE" },
    });
    render(<App />);
    expect(await screen.findByText(/2D Detection Telemetry Coverage Matrix/i)).toBeInTheDocument();
    expect(screen.getByText(/NOT_EVALUATED \(NO FIXTURE\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Remediation Sim/i }));
    expect(await screen.findByText(/SOLVER: OPTIMAL/i)).toBeInTheDocument();
  });

  it("renders Dashboard Priority Intelligence Brief automatically and auto-imports report JSON dropped in intake", async () => {
    const rawReportText = JSON.stringify(SAMPLE_BUNDLE.report);
    expect(isExternalReportJsonText(rawReportText)).toBe(true);
    expect(isExternalReportJsonText(JSON.stringify({ format_version: "1.2", resource_changes: [] }))).toBe(false);

    useCloudStore.setState({
      activeSection: "dashboard",
      activeBundle: SAMPLE_BUNDLE as never,
      activeJob: {
        upload_id: "11111111-1111-4111-8111-111111111111",
        filename: "scenario_1_bastion_to_rds.json",
        mode: "OFFLINE",
        operator_id: "default-local",
        state: "COMPLETED",
        error_code: null,
        safe_reason: null,
        input_sha256: "a".repeat(64),
        report_sha256: "b".repeat(64),
        report_prefix: "indexeddb://test",
        summary: SAMPLE_BUNDLE.summary as never,
        stages: [],
        created_at: 1700000000,
        updated_at: 1700000005,
        last_event_time_ms: 1700000005000,
        expires_at: 1999999999,
      },
      backendMode: "browser-native",
      requireAuth: false,
      operator: { operator_id: "default-local", role: "ADMIN", auth_method: "LOCAL", mode: "OFFLINE" },
    });
    render(<App />);
    expect(await screen.findByText(/What BlastGraph Found & What To Do Next/i)).toBeInTheDocument();
    expect(screen.getByText(/Apply REM-001 in simulator/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Upload & Pipeline/i }));
    const input = document.getElementById("cloud-plan-file") as HTMLInputElement;
    const reportBytes = new TextEncoder().encode(rawReportText);
    const file = new File([reportBytes], "report (4).json", { type: "application/json" });
    Object.defineProperty(file, "arrayBuffer", { value: async () => reportBytes.buffer });
    fireEvent.change(input, { target: { files: [file] } });
    expect(await screen.findByText(/Attack Graph Investigation/i)).toBeInTheDocument();
  });
});
