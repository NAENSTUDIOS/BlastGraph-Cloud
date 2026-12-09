export type PdfExtractionKind =
  | "terraform_plan_json"
  | "blastgraph_report_json"
  | "pdf_text_only";

export interface PdfInspectionResult {
  kind: PdfExtractionKind;
  filename: string;
  pdfVersion: string;
  pageCount: number;
  streamCount: number;
  decodedStreamCount: number;
  rawByteLength: number;
  extractedText: string;
  jsonText?: string;
  jsonBytes?: Uint8Array;
  detectedResources: string[];
  detectedCidrs: string[];
  detectedIamSignals: string[];
  hasSensitiveMarkers: boolean;
  warnings: string[];
}

export const MAX_PDF_INPUT_BYTES = 10 * 1024 * 1024;
const MAX_TOTAL_DECOMPRESSED_BYTES = 15 * 1024 * 1024;
const MAX_STREAMS = 500;

function indexOfAscii(haystack: Uint8Array, needle: string, fromIndex: number): number {
  const nLen = needle.length;
  if (nLen === 0 || fromIndex + nLen > haystack.length) return -1;
  const first = needle.charCodeAt(0);
  outer: for (let i = fromIndex; i <= haystack.length - nLen; i++) {
    if (haystack[i] !== first) continue;
    for (let j = 1; j < nLen; j++) {
      if (haystack[i + j] !== needle.charCodeAt(j)) continue outer;
    }
    return i;
  }
  return -1;
}

function decodeLatin1(bytes: Uint8Array): string {
  return new TextDecoder("latin1").decode(bytes);
}

function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

async function tryInflateStream(raw: Uint8Array): Promise<Uint8Array | null> {
  if (typeof DecompressionStream === "undefined") {
    return null;
  }
  for (const format of ["deflate", "deflate-raw"] as const) {
    try {
      const ds = new DecompressionStream(format);
      const writer = ds.writable.getWriter();
      const copy = new Uint8Array(raw.byteLength);
      copy.set(raw);
      void writer.write(copy).then(() => writer.close()).catch(() => {});
      const resp = new Response(ds.readable);
      const buf = await resp.arrayBuffer();
      if (buf.byteLength > MAX_TOTAL_DECOMPRESSED_BYTES) {
        return null;
      }
      return new Uint8Array(buf);
    } catch {
      // Try next deflate framing
    }
  }
  return null;
}

function unescapePdfLiteral(bytes: Uint8Array): string {
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = "";
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  const outBytes: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const ch = bytes[i];
    if (ch !== 0x5c) {
      outBytes.push(ch);
      continue;
    }
    i++;
    if (i >= bytes.length) break;
    const esc = bytes[i];
    if (esc === 0x6e) outBytes.push(0x0a);
    else if (esc === 0x72) outBytes.push(0x0d);
    else if (esc === 0x74) outBytes.push(0x09);
    else if (esc === 0x62) outBytes.push(0x08);
    else if (esc === 0x66) outBytes.push(0x0c);
    else if (esc === 0x0d || esc === 0x0a) {
      if (esc === 0x0d && bytes[i + 1] === 0x0a) i++;
    } else if (esc >= 0x30 && esc <= 0x37) {
      let oct = String.fromCharCode(esc);
      if (i + 1 < bytes.length && bytes[i + 1] >= 0x30 && bytes[i + 1] <= 0x37) {
        oct += String.fromCharCode(bytes[++i]);
        if (i + 1 < bytes.length && bytes[i + 1] >= 0x30 && bytes[i + 1] <= 0x37) {
          oct += String.fromCharCode(bytes[++i]);
        }
      }
      outBytes.push(Number.parseInt(oct, 8) & 0xff);
    } else {
      outBytes.push(esc);
    }
  }
  return decodeUtf8(new Uint8Array(outBytes));
}

function decodePdfHexString(hexText: string): string {
  const clean = hexText.replace(/[^0-9a-fA-F]/g, "");
  const padded = clean.length % 2 === 1 ? `${clean}0` : clean;
  const bytes = new Uint8Array(padded.length / 2);
  for (let i = 0; i < padded.length; i += 2) {
    bytes[i / 2] = Number.parseInt(padded.slice(i, i + 2), 16);
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = "";
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  return decodeUtf8(bytes);
}

function extractTextFromContentStream(streamBytes: Uint8Array): string {
  const raw = decodeLatin1(streamBytes);
  if (!/(?:\bBT\b|\bTj\b|\bTJ\b|\bTd\b|\bTD\b)/.test(raw)) {
    return "";
  }
  const chunks: string[] = [];
  let i = 0;
  let inArray = false;
  while (i < raw.length) {
    const ch = raw[i];
    if (ch === "(") {
      let depth = 1;
      const start = i + 1;
      i++;
      while (i < raw.length && depth > 0) {
        if (raw[i] === "\\") {
          i += 2;
          continue;
        }
        if (raw[i] === "(") depth++;
        else if (raw[i] === ")") depth--;
        i++;
      }
      const slice = streamBytes.slice(start, Math.max(start, i - 1));
      chunks.push(unescapePdfLiteral(slice));
      continue;
    }
    if (ch === "<" && raw[i + 1] !== "<") {
      const close = raw.indexOf(">", i + 1);
      if (close !== -1) {
        chunks.push(decodePdfHexString(raw.slice(i + 1, close)));
        i = close + 1;
        continue;
      }
    }
    if (ch === "[") {
      inArray = true;
      i++;
      continue;
    }
    if (ch === "]") {
      inArray = false;
      chunks.push(" ");
      i++;
      continue;
    }
    if (!inArray && (raw.startsWith("Td", i) || raw.startsWith("TD", i) || raw.startsWith("T*", i) || raw.startsWith("ET", i))) {
      const prev = i > 0 ? raw[i - 1] : " ";
      const next = raw[i + 2] ?? " ";
      if (/\s/.test(prev) && /[\s\r\n]/.test(next)) {
        chunks.push("\n");
      }
    }
    i++;
  }
  return chunks.join("").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
}

function extractBalancedJsonObjects(text: string): Record<string, unknown>[] {
  const found: Record<string, unknown>[] = [];
  let idx = 0;
  while (idx < text.length && found.length < 8) {
    const start = text.indexOf("{", idx);
    if (start === -1) break;
    let depth = 0;
    let inString = false;
    let escaped = false;
    let end = -1;
    for (let i = start; i < text.length; i++) {
      const ch = text[i];
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inString = false;
        }
        continue;
      }
      if (ch === '"') {
        inString = true;
      } else if (ch === "{") {
        depth++;
      } else if (ch === "}") {
        depth--;
        if (depth === 0) {
          end = i;
          break;
        }
      }
    }
    if (end === -1) break;
    const candidate = text.slice(start, end + 1);
    if (candidate.length >= 24) {
      try {
        const parsed = JSON.parse(candidate) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          found.push(parsed as Record<string, unknown>);
        }
      } catch {
        // Ignore non-JSON brace blocks
      }
    }
    idx = end + 1;
  }
  return found;
}

function classifyParsedJson(
  obj: Record<string, unknown>,
): "terraform_plan_json" | "blastgraph_report_json" | null {
  if (
    Array.isArray(obj.resource_changes) ||
    (typeof obj.format_version === "string" &&
      ("planned_values" in obj || "configuration" in obj || "resource_changes" in obj))
  ) {
    return "terraform_plan_json";
  }
  if (
    ("findings" in obj && "graph" in obj && "remediation" in obj) ||
    ("report" in obj && "manifest" in obj)
  ) {
    return "blastgraph_report_json";
  }
  return null;
}

export async function inspectUploadedPdf(
  filename: string,
  bytes: Uint8Array,
): Promise<PdfInspectionResult> {
  if (bytes.byteLength === 0) {
    throw new Error(`PDF file '${filename}' is empty (0 bytes).`);
  }
  if (bytes.byteLength > MAX_PDF_INPUT_BYTES) {
    throw new Error(
      `PDF file '${filename}' (${bytes.byteLength.toLocaleString()} bytes) exceeds 10 MiB offline safety cap.`,
    );
  }
  const head = decodeLatin1(bytes.slice(0, 16));
  const pdfIdx = head.indexOf("%PDF-");
  if (pdfIdx === -1) {
    throw new Error(`File '${filename}' does not start with a valid %PDF- signature.`);
  }
  const verMatch = head.slice(pdfIdx).match(/%PDF-(\d\.\d)/);
  const pdfVersion = verMatch ? verMatch[1] : "1.x";

  const fullLatin1 = decodeLatin1(bytes);
  const pageMatches = fullLatin1.match(/\/Type\s*\/Page\b(?!s)/g);
  const pageCount = Math.max(1, pageMatches ? pageMatches.length : 1);

  const warnings: string[] = [];
  const textParts: string[] = [];
  const rawCandidateTexts: string[] = [];

  let streamCount = 0;
  let decodedStreamCount = 0;
  let totalDecodedBytes = 0;
  let cursor = 0;

  while (cursor < bytes.length && streamCount < MAX_STREAMS) {
    const sPos = indexOfAscii(bytes, "stream", cursor);
    if (sPos === -1) break;
    const prevByte = sPos > 0 ? bytes[sPos - 1] : 0x0a;
    const afterStart = sPos + 6;
    const isCrLf = bytes[afterStart] === 0x0d && bytes[afterStart + 1] === 0x0a;
    const isLf = bytes[afterStart] === 0x0a;
    const validPre = prevByte === 0x3e || prevByte === 0x20 || prevByte === 0x0a || prevByte === 0x0d;
    if (!validPre || (!isCrLf && !isLf)) {
      cursor = afterStart;
      continue;
    }

    const dataStart = afterStart + (isCrLf ? 2 : 1);
    const ePos = indexOfAscii(bytes, "endstream", dataStart);
    if (ePos === -1) break;
    streamCount++;

    let dataEnd = ePos;
    if (dataEnd > dataStart && bytes[dataEnd - 1] === 0x0a) dataEnd--;
    if (dataEnd > dataStart && bytes[dataEnd - 1] === 0x0d) dataEnd--;

    const dictWindow = decodeLatin1(bytes.slice(Math.max(0, sPos - 420), sPos));
    const isFlate = /\/Filter\s*(?:\[\s*)?\/Fl(?:ateDecode)?\b/.test(dictWindow);
    const rawSlice = bytes.slice(dataStart, dataEnd);

    let decoded: Uint8Array = rawSlice;
    if (isFlate) {
      const inflated = await tryInflateStream(rawSlice);
      if (inflated && totalDecodedBytes + inflated.byteLength <= MAX_TOTAL_DECOMPRESSED_BYTES) {
        decoded = inflated;
        decodedStreamCount++;
        totalDecodedBytes += inflated.byteLength;
      } else if (!inflated) {
        warnings.push(`Stream #${streamCount} FlateDecode could not be decompressed cleanly.`);
      }
    } else {
      decodedStreamCount++;
    }

    const decodedUtf8 = decodeUtf8(decoded);
    if (decodedUtf8.includes("{")) {
      rawCandidateTexts.push(decodedUtf8);
    }
    const contentText = extractTextFromContentStream(decoded);
    if (contentText) {
      textParts.push(contentText);
    }
    cursor = ePos + 9;
  }

  if (textParts.length === 0 && fullLatin1.includes("(")) {
    const inlineText = extractTextFromContentStream(bytes);
    if (inlineText) textParts.push(inlineText);
  }

  const extractedText = textParts.join("\n").trim();
  const scanSources = [...rawCandidateTexts, extractedText, fullLatin1.includes("{") ? fullLatin1 : ""].filter(
    Boolean,
  );

  for (const src of scanSources) {
    const objs = extractBalancedJsonObjects(src);
    for (const obj of objs) {
      const kind = classifyParsedJson(obj);
      if (kind) {
        const jsonText = JSON.stringify(obj, null, 2);
        const jsonBytes = new TextEncoder().encode(jsonText);
        if (jsonBytes.byteLength > 5 * 1024 * 1024) {
          throw new Error("Extracted JSON payload from PDF exceeds 5 MiB analysis limit.");
        }
        return {
          kind,
          filename,
          pdfVersion,
          pageCount,
          streamCount,
          decodedStreamCount,
          rawByteLength: bytes.byteLength,
          extractedText: extractedText || jsonText.slice(0, 4000),
          jsonText,
          jsonBytes,
          detectedResources: [],
          detectedCidrs: [],
          detectedIamSignals: [],
          hasSensitiveMarkers: false,
          warnings,
        };
      }
    }
  }

  const corpus = extractedText || fullLatin1;
  const detectedResources = Array.from(
    new Set(corpus.match(/\baws_[a-z0-9_]+(?:\.[a-zA-Z0-9_-]+)?\b/g) ?? []),
  ).slice(0, 50);
  const detectedCidrs = Array.from(
    new Set(corpus.match(/\b(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}\b|::\/0\b/g) ?? []),
  ).slice(0, 25);
  const iamMatches = corpus.match(/\b(?:sts:AssumeRole|iam:PassRole|AdministratorAccess|PowerUserAccess|\*:\*)\b/g) ?? [];
  const detectedIamSignals = Array.from(new Set(iamMatches)).slice(0, 20);
  const hasSensitiveMarkers = /\b(?:password|secret_key|private_key|api_key|access_token)\b/i.test(corpus);

  if (!extractedText) {
    warnings.push(
      "No uncompressed or FlateDecode text operators found (PDF may be scanned raster images or encrypted).",
    );
  }

  return {
    kind: "pdf_text_only",
    filename,
    pdfVersion,
    pageCount,
    streamCount,
    decodedStreamCount,
    rawByteLength: bytes.byteLength,
    extractedText: extractedText.slice(0, 12000),
    detectedResources,
    detectedCidrs,
    detectedIamSignals,
    hasSensitiveMarkers,
    warnings,
  };
}
