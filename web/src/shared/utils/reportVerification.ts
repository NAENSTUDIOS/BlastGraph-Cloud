import type {
  AnalysisBundle,
  ManifestDocument,
  ReportDocument,
  ReportSummaryDocument,
} from "../types/cloudTypes";

export const MAX_IMPORT_BYTES = 10 * 1024 * 1024;

export interface ImportVerificationResult {
  bundle: AnalysisBundle;
  hashStatus: "VERIFIED" | "UNVERIFIED_NO_MANIFEST" | "HASH_MISMATCH";
  computedReportSha256: string;
  expectedReportSha256: string | null;
  statusMessage: string;
}

function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

export function encodeCanonicalJcs(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Non-finite number encountered in canonical JCS serialization.");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => encodeCanonicalJcs(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort(compareUtf16CodeUnits);
    return `{${keys
      .filter((k) => obj[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${encodeCanonicalJcs(obj[k])}`)
      .join(",")}}`;
  }
  throw new Error(`Unsupported value type for canonical JCS: ${typeof value}`);
}

function stripExcludedReportFields(
  report: ReportDocument,
  excludes?: string[],
): Record<string, unknown> {
  const cloned = JSON.parse(JSON.stringify(report)) as Record<string, unknown>;
  const fields = excludes ?? ["metadata.engine_timings_ms", "metadata.timings_ms"];
  for (const field of fields) {
    if (field.startsWith("metadata.") && cloned.metadata && typeof cloned.metadata === "object") {
      const key = field.slice("metadata.".length);
      delete (cloned.metadata as Record<string, unknown>)[key];
    }
  }
  return cloned;
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const hashBuf = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function validateReportSchema(obj: unknown): obj is ReportDocument {
  if (!obj || typeof obj !== "object") return false;
  const r = obj as Record<string, unknown>;
  if (typeof r.schema_version !== "string" || typeof r.core_version !== "string") return false;
  if (!r.graph || typeof r.graph !== "object") return false;
  if (!Array.isArray(r.findings)) return false;
  if (!r.remediation || typeof r.remediation !== "object") return false;
  if (!r.detection_matrix || typeof r.detection_matrix !== "object") return false;
  const g = r.graph as Record<string, unknown>;
  return Array.isArray(g.nodes) && Array.isArray(g.edges) && Array.isArray(g.paths);
}

export function validateManifestSchema(obj: unknown): obj is ManifestDocument {
  if (!obj || typeof obj !== "object") return false;
  const m = obj as Record<string, unknown>;
  return (
    typeof m.input_sha256 === "string" &&
    typeof m.report_sha256 === "string" &&
    typeof m.core_version === "string"
  );
}

/**
 * Returns true if raw UTF-8 JSON represents an exported BlastGraph report
 * (standalone report.json or wrapped { report, manifest } bundle) rather than a Terraform plan.
 */
export function isExternalReportJsonText(rawText: string): boolean {
  try {
    const parsed = JSON.parse(rawText) as unknown;
    if (!parsed || typeof parsed !== "object") return false;
    if (validateReportSchema(parsed)) return true;
    if (
      "report" in (parsed as Record<string, unknown>) &&
      validateReportSchema((parsed as Record<string, unknown>).report)
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function verifyExternalReportImport(
  reportBytes: Uint8Array,
  manifestBytes?: Uint8Array | null,
): Promise<ImportVerificationResult> {
  if (reportBytes.byteLength === 0 || reportBytes.byteLength > MAX_IMPORT_BYTES) {
    throw new Error(`Report file exceeds safe import bounds (1 byte - ${MAX_IMPORT_BYTES} bytes).`);
  }

  const reportText = new TextDecoder("utf-8", { fatal: true }).decode(reportBytes);
  const rawParsed = JSON.parse(reportText) as unknown;
  // Support importing either standalone report.json or a wrapped { report, manifest } bundle
  let parsedReportUnknown = rawParsed;
  let embeddedManifest: ManifestDocument | null = null;
  if (
    rawParsed &&
    typeof rawParsed === "object" &&
    "report" in (rawParsed as Record<string, unknown>) &&
    validateReportSchema((rawParsed as Record<string, unknown>).report)
  ) {
    const bundleObj = rawParsed as Record<string, unknown>;
    parsedReportUnknown = bundleObj.report;
    if (!manifestBytes && validateManifestSchema(bundleObj.manifest)) {
      embeddedManifest = bundleObj.manifest;
    }
  }

  if (!validateReportSchema(parsedReportUnknown)) {
    throw new Error("Invalid BlastGraph report.json schema.");
  }
  const parsedReport = parsedReportUnknown;

  const rawHash = await sha256HexBytes(reportBytes);
  let parsedManifest: ManifestDocument | null = embeddedManifest;

  if (manifestBytes && manifestBytes.byteLength > 0) {
    if (manifestBytes.byteLength > 1024 * 1024) {
      throw new Error("manifest.json exceeds 1 MiB limit.");
    }
    const manText = new TextDecoder("utf-8", { fatal: true }).decode(manifestBytes);
    const manObj = JSON.parse(manText);
    if (!validateManifestSchema(manObj)) {
      throw new Error("Invalid BlastGraph manifest.json schema.");
    }
    parsedManifest = manObj;
  }

  const canonicalHashBytes = new TextEncoder().encode(
    encodeCanonicalJcs(
      stripExcludedReportFields(parsedReport, parsedManifest?.hashed_payload_excludes),
    ),
  );
  const canonicalHash = await sha256HexBytes(canonicalHashBytes);
  const computedHash =
    parsedManifest?.canonicalization === "RFC8785-JCS" ? canonicalHash : rawHash;

  const fallbackManifest: ManifestDocument = parsedManifest ?? {
    schema_version: "1.0.0",
    core_version: parsedReport.core_version,
    report_schema_version: parsedReport.schema_version,
    input_sha256: parsedReport.metadata?.input_sha256 ?? "unavailable",
    report_sha256: computedHash,
    canonicalization: "RFC8785-JCS",
    timestamp: "imported-without-manifest",
    checksum_scope:
      "No manifest.json was supplied; local WebCrypto SHA-256 computed over imported report bytes only.",
  };

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const classificationCounts = { CONFIRMED_IN_MODEL: 0, POTENTIAL: 0, INDETERMINATE: 0 };
  let confirmedHighCrit = 0;

  for (const f of parsedReport.findings) {
    severityCounts[f.severity] = (severityCounts[f.severity] ?? 0) + 1;
    classificationCounts[f.classification] = (classificationCounts[f.classification] ?? 0) + 1;
    if (
      f.classification === "CONFIRMED_IN_MODEL" &&
      (f.severity === "CRITICAL" || f.severity === "HIGH")
    ) {
      confirmedHighCrit += 1;
    }
  }

  const confirmedPaths = parsedReport.graph.paths.filter(
    (p) => p.classification === "CONFIRMED_IN_MODEL",
  ).length;
  const potentialPaths = parsedReport.graph.paths.filter(
    (p) => p.classification === "POTENTIAL",
  ).length;
  const indeterminatePaths = parsedReport.graph.paths.filter(
    (p) => p.classification === "INDETERMINATE",
  ).length;

  const summary: ReportSummaryDocument = {
    schema_version: parsedReport.schema_version,
    core_version: parsedReport.core_version,
    mode: parsedReport.metadata?.mode ?? "OFFLINE",
    status: "IMPORTED",
    input_sha256: fallbackManifest.input_sha256,
    report_sha256: parsedManifest ? parsedManifest.report_sha256 : computedHash,
    severity_counts: severityCounts,
    classification_counts: classificationCounts,
    confirmed_high_critical_count: confirmedHighCrit,
    total_findings: parsedReport.findings.length,
    attack_path_count: parsedReport.graph.paths.length,
    confirmed_path_count: confirmedPaths,
    potential_path_count: potentialPaths,
    indeterminate_path_count: indeterminatePaths,
    confirmed_attack_path_count: confirmedPaths,
    remediation_status: parsedReport.remediation.status,
    detection_evaluated: parsedReport.detection_matrix.evaluated,
    safe_resource_addresses: [],
  };

  let hashStatus: ImportVerificationResult["hashStatus"] = "UNVERIFIED_NO_MANIFEST";
  let statusMessage =
    "Imported report.json without manifest.json. Integrity against a manifest is unverified.";

  if (parsedManifest) {
    const exp = parsedManifest.report_sha256.toLowerCase();
    if (rawHash.toLowerCase() === exp || canonicalHash.toLowerCase() === exp) {
      hashStatus = "VERIFIED";
      statusMessage =
        "REPORT HASH VERIFIED — deterministic payload matches manifest.json SHA-256 only (does not prove authenticity or live AWS state).";
    } else {
      hashStatus = "HASH_MISMATCH";
      statusMessage =
        "REPORT HASH MISMATCH — report.json content does NOT match manifest.json report_sha256!";
    }
  }

  const embeddedTimings =
    parsedManifest?.runtime_diagnostics?.engine_timings_ms ??
    parsedReport.metadata?.engine_timings_ms ??
    parsedReport.metadata?.timings_ms;

  return {
    bundle: {
      report: parsedReport,
      manifest: fallbackManifest,
      summary,
      runtime_diagnostics: embeddedTimings
        ? { engine_timings_ms: embeddedTimings, hashed: false }
        : parsedManifest?.runtime_diagnostics,
    },
    hashStatus,
    computedReportSha256: computedHash,
    expectedReportSha256: parsedManifest?.report_sha256 ?? null,
    statusMessage,
  };
}
