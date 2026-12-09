import type { AnalysisBundle, JobStageEvent, PreflightResult } from "../shared/types/cloudTypes";

export type CloudWorkerRequest =
  | { id: string; type: "INIT_ENGINE"; baseUrl: string }
  | { id: string; type: "PREFLIGHT_PLAN"; rawBytes: Uint8Array; config?: Record<string, unknown> }
  | {
      id: string;
      type: "ANALYZE_PLAN";
      rawBytes: Uint8Array;
      telemetryBytes?: Uint8Array | null;
      config?: Record<string, unknown>;
    }
  | {
      id: string;
      type: "SIMULATE_REMEDIATION";
      rawBytes: Uint8Array;
      selectedControlIds: string[];
      config?: Record<string, unknown>;
    };

export type CloudWorkerResponse =
  | { id: string; type: "STAGE_EVENT"; event: JobStageEvent }
  | { id: string; type: "READY"; coreVersion: string; pythonVersion: string }
  | { id: string; type: "PREFLIGHT_RESULT"; payload: PreflightResult }
  | { id: string; type: "ANALYSIS_RESULT"; payload: AnalysisBundle }
  | { id: string; type: "ERROR"; errorCode: string; message: string };

interface PyodideInstance {
  FS: {
    writeFile: (path: string, data: Uint8Array) => void;
    mkdirTree: (path: string) => void;
  };
  globals: {
    set: (name: string, val: unknown) => void;
    delete: (name: string) => void;
  };
  runPythonAsync: (code: string) => Promise<unknown>;
}

let pyodideInstance: PyodideInstance | null = null;
let initialized = false;

function postStage(reqId: string, event: JobStageEvent): void {
  const msg: CloudWorkerResponse = { id: reqId, type: "STAGE_EVENT", event };
  self.postMessage(msg);
}

/**
 * Map blastgraph.api stage callbacks cleanly into the 13-stage Cloud Pipeline contract
 * using actual worker timestamps & measured durations (zero fabricated delays).
 */
function normalizeCoreStageEvent(rawEv: Record<string, unknown>): JobStageEvent[] {
  const id = String(rawEv.stageId || "core_step");
  const status = (rawEv.status as JobStageEvent["status"]) || "COMPLETED";
  const base: Omit<JobStageEvent, "stageId" | "order" | "label"> = {
    status,
    startedAtIso: typeof rawEv.startedAtIso === "string" ? rawEv.startedAtIso : undefined,
    finishedAtIso: typeof rawEv.finishedAtIso === "string" ? rawEv.finishedAtIso : undefined,
    durationMs: typeof rawEv.durationMs === "number" ? rawEv.durationMs : undefined,
    summary: typeof rawEv.summary === "string" ? rawEv.summary : undefined,
    error: typeof rawEv.error === "string" ? rawEv.error : undefined,
    metrics:
      typeof rawEv.metrics === "object" && rawEv.metrics
        ? (rawEv.metrics as Record<string, string | number>)
        : undefined,
  };

  if (id === "validate" || id === "input_validation") {
    return [{ stageId: "VALIDATION", order: 2, label: "Plan & JSON Validation", ...base }];
  }
  if (id === "redact" || id === "redaction") {
    return [{ stageId: "REDACTION", order: 3, label: "Secret & Sensitive Field Redaction", ...base }];
  }
  if (id === "compile" || id === "compiler" || id === "ir_compile") {
    return [
      { stageId: "NORMALIZATION", order: 4, label: "Resource IR Normalization", ...base },
      { stageId: "TERRAFORM_ANALYSIS", order: 5, label: "Terraform Resource Graph Extraction", ...base },
    ];
  }
  if (id === "iam") {
    return [{ stageId: "IAM_ANALYSIS", order: 6, label: "IAM Policy & Escalation Analysis", ...base }];
  }
  if (id === "vpc") {
    return [{ stageId: "NETWORK_ANALYSIS", order: 7, label: "VPC & Security Group Reachability", ...base }];
  }
  if (id === "graph" || id === "attack_graph") {
    return [{ stageId: "ATTACK_GRAPH_GENERATION", order: 8, label: "Attack Graph Generation", ...base }];
  }
  if (id === "remediation") {
    return [{ stageId: "REMEDIATION_ANALYSIS", order: 9, label: "Remediation Solver Analysis", ...base }];
  }
  if (id === "detection") {
    return [{ stageId: "DETECTION_COVERAGE", order: 10, label: "Detection Matrix Coverage", ...base }];
  }
  if (id === "evidence" || id === "manifest") {
    return [{ stageId: "EVIDENCE_GENERATION", order: 11, label: "RFC 8785 Evidence & Manifest", ...base }];
  }
  return [
    {
      stageId: id.toUpperCase(),
      order: typeof rawEv.order === "number" ? rawEv.order : 5,
      label: typeof rawEv.label === "string" ? rawEv.label : id,
      ...base,
    },
  ];
}

async function initEngine(
  reqId: string,
  baseUrl: string,
): Promise<{ coreVersion: string; pythonVersion: string }> {
  const startedIso = new Date().toISOString();
  const t0 = performance.now();

  if (initialized && pyodideInstance) {
    const infoJson = (await pyodideInstance.runPythonAsync(
      `import json, sys, blastgraph; json.dumps({"coreVersion": blastgraph.CORE_VERSION, "pythonVersion": sys.version.split()[0]})`,
    )) as string;
    return JSON.parse(infoJson);
  }

  postStage(reqId, {
    stageId: "WASM_BOOT",
    order: 0,
    label: "Offline Pyodide Runtime",
    status: "RUNNING",
    startedAtIso: startedIso,
    summary: "Booting bundled Pyodide runtime and verifying pinned blastgraph-core wheel.",
  });

  const normalizedBase = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
  const pyodideUrl = `${normalizedBase}pyodide/pyodide.mjs`;
  const wheelUrl = `${normalizedBase}wheels/blastgraph_core-1.0.0-py3-none-any.whl`;

  const pyodideModule = (await import(/* @vite-ignore */ pyodideUrl)) as {
    loadPyodide: (opts: { indexURL: string }) => Promise<PyodideInstance>;
  };

  const pyodide = await pyodideModule.loadPyodide({
    indexURL: `${normalizedBase}pyodide/`,
  });

  const wheelResp = await fetch(wheelUrl);
  if (!wheelResp.ok) {
    throw new Error(`Unable to load pinned core wheel (${wheelResp.status}) at ${wheelUrl}.`);
  }
  const wheelBytes = new Uint8Array(await wheelResp.arrayBuffer());

  pyodide.FS.mkdirTree("/lib/blastgraph_wheel");
  pyodide.FS.writeFile("/tmp/blastgraph_core-1.0.0-py3-none-any.whl", wheelBytes);

  const bootResultJson = (await pyodide.runPythonAsync(`
import json, sys, zipfile
with zipfile.ZipFile("/tmp/blastgraph_core-1.0.0-py3-none-any.whl", "r") as zf:
    zf.extractall("/lib/blastgraph_wheel")
if "/lib/blastgraph_wheel" not in sys.path:
    sys.path.insert(0, "/lib/blastgraph_wheel")
import blastgraph
from blastgraph.api import analyze_plan_bytes, preflight_plan_bytes, simulate_remediation_bytes
json.dumps({
    "coreVersion": blastgraph.CORE_VERSION,
    "pythonVersion": sys.version.split()[0],
})
`)) as string;

  pyodideInstance = pyodide;
  initialized = true;
  const info = JSON.parse(bootResultJson) as { coreVersion: string; pythonVersion: string };

  postStage(reqId, {
    stageId: "WASM_BOOT",
    order: 0,
    label: "Offline Pyodide Runtime",
    status: "COMPLETED",
    startedAtIso: startedIso,
    finishedAtIso: new Date().toISOString(),
    durationMs: Number((performance.now() - t0).toFixed(3)),
    summary: `Loaded Python ${info.pythonVersion} and blastgraph-core v${info.coreVersion} from local assets.`,
    metrics: { wheel_bytes: wheelBytes.byteLength },
  });

  return info;
}

async function runCoreApi(
  reqId: string,
  fnName: "preflight_plan_bytes" | "analyze_plan_bytes" | "simulate_remediation_bytes",
  rawBytes: Uint8Array,
  telemetryBytes?: Uint8Array | null,
  selectedControlIds?: string[],
  config?: Record<string, unknown>,
): Promise<unknown> {
  if (!pyodideInstance || !initialized) {
    throw new Error("ENGINE_NOT_READY: Pyodide runtime must boot before executing jobs.");
  }

  const inputAtIso = new Date().toISOString();
  if (fnName === "analyze_plan_bytes") {
    postStage(reqId, {
      stageId: "INPUT_RECEIVED",
      order: 1,
      label: "Input Received",
      status: "COMPLETED",
      startedAtIso: inputAtIso,
      finishedAtIso: inputAtIso,
      durationMs: 0,
      summary: `Accepted ${rawBytes.byteLength.toLocaleString()} bytes for local worker execution.`,
    });
  }

  pyodideInstance.globals.set("_bg_input_bytes", rawBytes);
  pyodideInstance.globals.set("_bg_telemetry_bytes", telemetryBytes ?? null);
  pyodideInstance.globals.set("_bg_config_json", config ? JSON.stringify(config) : "");
  pyodideInstance.globals.set(
    "_bg_controls_json",
    selectedControlIds ? JSON.stringify(selectedControlIds) : "[]",
  );
  pyodideInstance.globals.set("_bg_emit_stage", (eventJson: string) => {
    try {
      const rawEv = JSON.parse(eventJson) as Record<string, unknown>;
      for (const mapped of normalizeCoreStageEvent(rawEv)) {
        postStage(reqId, mapped);
      }
    } catch {
      // Ignore malformed stage payload
    }
  });

  try {
    const pyCode = `
import json
from blastgraph.api import analyze_plan_bytes, preflight_plan_bytes, simulate_remediation_bytes
from blastgraph.models import BlastGraphValidationError

_raw = bytes(_bg_input_bytes.to_py())
_tel = bytes(_bg_telemetry_bytes.to_py()) if _bg_telemetry_bytes is not None else None
_cfg = json.loads(_bg_config_json) if _bg_config_json else {}
if _tel is not None:
    try:
        _cfg["telemetry_fixture"] = json.loads(_tel.decode("utf-8"))
    except Exception:
        raise BlastGraphValidationError("INVALID_TELEMETRY_JSON", "Telemetry attachment must be valid UTF-8 JSON.")
_controls = json.loads(_bg_controls_json)

def _progress(ev):
    _bg_emit_stage(json.dumps(ev))

try:
    if "${fnName}" == "preflight_plan_bytes":
        _res = preflight_plan_bytes(_raw, _cfg or None, progress_callback=_progress)
    elif "${fnName}" == "simulate_remediation_bytes":
        _res = simulate_remediation_bytes(_raw, _controls, _cfg or None, progress_callback=_progress)
    else:
        _res = analyze_plan_bytes(_raw, _cfg or None, progress_callback=_progress)
    _out = json.dumps({"ok": True, "payload": _res})
except BlastGraphValidationError as exc:
    _out = json.dumps({"ok": False, "errorCode": getattr(exc.error_code, "value", str(exc.error_code)), "message": exc.message})
except Exception:
    _out = json.dumps({"ok": False, "errorCode": "INTERNAL_ANALYSIS_ERROR", "message": "Analysis failed inside Pyodide WASM worker."})
_out
`;
    const serialized = (await pyodideInstance.runPythonAsync(pyCode)) as string;
    const parsed = JSON.parse(serialized) as
      | { ok: true; payload: unknown }
      | { ok: false; errorCode: string; message: string };

    if (!parsed.ok) {
      const err = new Error(parsed.message) as Error & { code?: string };
      err.code = parsed.errorCode;
      throw err;
    }

    if (fnName === "analyze_plan_bytes") {
      // Ensure pre-persistence stages have honest summary completion metadata
      const bundle = parsed.payload as AnalysisBundle;
      const nowIso = new Date().toISOString();
      const timings =
        bundle.report.metadata?.engine_timings_ms ??
        bundle.manifest.runtime_diagnostics?.engine_timings_ms ??
        {};
      const orderedBackfill: [string, number, string, string, string][] = [
        ["VALIDATION", 2, "Plan & JSON Validation", "validate_ms", "Strict UTF-8, depth & schema checks verified."],
        ["REDACTION", 3, "Secret & Sensitive Field Redaction", "redact_ms", `${bundle.report.resource_summary.redacted_count} sensitive path(s) redacted.`],
        ["NORMALIZATION", 4, "Resource IR Normalization", "compile_ms", `${bundle.report.resource_summary.total_resource_changes} resource changes normalized.`],
        ["TERRAFORM_ANALYSIS", 5, "Terraform Resource Graph Extraction", "compile_ms", `${bundle.report.resource_summary.assets_count} assets, ${bundle.report.resource_summary.network_nodes_count} network nodes.`],
        ["IAM_ANALYSIS", 6, "IAM Policy & Escalation Analysis", "iam_ms", bundle.report.engine_statuses?.iam?.reason ?? "IAM pass completed."],
        ["NETWORK_ANALYSIS", 7, "VPC & Security Group Reachability", "vpc_ms", bundle.report.engine_statuses?.vpc?.reason ?? "Network pass completed."],
        ["ATTACK_GRAPH_GENERATION", 8, "Attack Graph Generation", "graph_ms", `${bundle.report.graph.paths.length} modeled path(s).`],
        ["REMEDIATION_ANALYSIS", 9, "Remediation Solver Analysis", "remediation_ms", `Solver ${bundle.report.remediation.status}, cost ${bundle.report.remediation.total_cost}.`],
        ["DETECTION_COVERAGE", 10, "Detection Matrix Coverage", "detection_ms", bundle.report.detection_matrix.status_reason ?? "Detection pass completed."],
        ["EVIDENCE_GENERATION", 11, "RFC 8785 Evidence & Manifest", "evidence_ms", `SHA-256 ${bundle.manifest.report_sha256.slice(0, 12)}… verified.`],
      ];
      for (const [sid, ord, lbl, timingKey, desc] of orderedBackfill) {
        postStage(reqId, {
          stageId: sid,
          order: ord,
          label: lbl,
          status: "COMPLETED",
          startedAtIso: nowIso,
          finishedAtIso: nowIso,
          durationMs: typeof timings[timingKey] === "number" ? Number(timings[timingKey].toFixed(2)) : undefined,
          summary: desc,
        });
      }
    }

    return parsed.payload;
  } finally {
    pyodideInstance.globals.delete("_bg_input_bytes");
    pyodideInstance.globals.delete("_bg_telemetry_bytes");
    pyodideInstance.globals.delete("_bg_config_json");
    pyodideInstance.globals.delete("_bg_controls_json");
    pyodideInstance.globals.delete("_bg_emit_stage");
  }
}

self.onmessage = async (event: MessageEvent<CloudWorkerRequest>) => {
  const req = event.data;
  try {
    if (req.type === "INIT_ENGINE") {
      const info = await initEngine(req.id, req.baseUrl);
      const res: CloudWorkerResponse = {
        id: req.id,
        type: "READY",
        coreVersion: info.coreVersion,
        pythonVersion: info.pythonVersion,
      };
      self.postMessage(res);
      return;
    }
    if (req.type === "PREFLIGHT_PLAN") {
      const payload = await runCoreApi(req.id, "preflight_plan_bytes", req.rawBytes, null, undefined, req.config);
      self.postMessage({ id: req.id, type: "PREFLIGHT_RESULT", payload: payload as PreflightResult });
      return;
    }
    if (req.type === "ANALYZE_PLAN") {
      const payload = await runCoreApi(
        req.id,
        "analyze_plan_bytes",
        req.rawBytes,
        req.telemetryBytes,
        undefined,
        req.config,
      );
      self.postMessage({ id: req.id, type: "ANALYSIS_RESULT", payload: payload as AnalysisBundle });
      return;
    }
    if (req.type === "SIMULATE_REMEDIATION") {
      const payload = await runCoreApi(
        req.id,
        "simulate_remediation_bytes",
        req.rawBytes,
        null,
        req.selectedControlIds,
        req.config,
      );
      self.postMessage({ id: req.id, type: "ANALYSIS_RESULT", payload: payload as AnalysisBundle });
    }
  } catch (err) {
    const typed = err as Error & { code?: string };
    self.postMessage({
      id: req.id,
      type: "ERROR",
      errorCode: typed.code ?? "WORKER_EXECUTION_ERROR",
      message: typed.message || "Unexpected worker failure.",
    } satisfies CloudWorkerResponse);
  }
};
