export interface Env {
  DB: D1Database;
  FILES: R2Bucket;
  SCAN_QUEUE: Queue<ScanMessage>;
  ASSETS?: Fetcher;
  API_TOKEN?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  VT_API_KEY?: string;
  ALLOWED_ORIGIN?: string;
  MAX_UPLOAD_BYTES?: string;
}

interface ScanMessage {
  scanId: string;
  objectKey: string;
}

interface IOCRecord {
  id: number;
  type: string;
  value: string;
  source: string;
  severity: string;
  created_at: string;
}

const API_PREFIX = "/api/v1";
const DEFAULT_UPLOAD_LIMIT = 20 * 1024 * 1024;
class BadRequest extends Error {}

const SEVERITY_RANK: Record<string, number> = {
  critical: 5, high: 4, medium: 3, low: 2, informational: 1, unknown: 0
};

function json(data: unknown, status = 200, headers: HeadersInit = {}): Response {
  const outputHeaders = new Headers(headers);
  outputHeaders.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(data), { status, headers: outputHeaders });
}

function safeEqual(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  return diff === 0;
}

function corsHeaders(request: Request, env: Env): Headers {
  const origin = request.headers.get("Origin") ?? "";
  const allowed = env.ALLOWED_ORIGIN ?? "*";
  const headers = new Headers({
    "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
    "access-control-allow-headers": "Authorization,Content-Type",
    "access-control-max-age": "86400",
    "vary": "Origin"
  });
  if (allowed === "*" || origin === allowed) headers.set("access-control-allow-origin", allowed === "*" ? "*" : origin);
  return headers;
}

async function authorized(request: Request, env: Env): Promise<boolean> {
  const bearer = request.headers.get("Authorization") ?? "";
  if (env.API_TOKEN && bearer.startsWith("Bearer ") && safeEqual(bearer.slice(7), env.API_TOKEN)) return true;

  const assertion = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!assertion || !env.CF_ACCESS_TEAM_DOMAIN || !env.CF_ACCESS_AUD) return false;
  const parts = assertion.split(".");
  if (parts.length !== 3) return false;
  try {
    const decode = (part: string) => { const normalized = part.replace(/-/g, "+").replace(/_/g, "/"); return JSON.parse(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4))) as Record<string, unknown>; };
    const header = decode(parts[0]);
    const claims = decode(parts[1]);
    const teamDomain = env.CF_ACCESS_TEAM_DOMAIN.replace("https://", "").replace("http://", "").replaceAll("/", "");
    const issuer = `https://${teamDomain}`;
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const now = Math.floor(Date.now() / 1000);
    if (header.alg !== "RS256" || claims.iss !== issuer || !audiences.includes(env.CF_ACCESS_AUD)) return false;
    if (typeof claims.exp !== "number" || claims.exp <= now || (typeof claims.nbf === "number" && claims.nbf > now)) return false;
    const keysResponse = await fetch(`${issuer}/cdn-cgi/access/certs`);
    if (!keysResponse.ok) return false;
    const keySet = await keysResponse.json() as { keys?: JsonWebKey[] };
    const jwk = keySet.keys?.find(key => (key as JsonWebKey & { kid?: string }).kid === header.kid);
    if (!jwk) return false;
    const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const signaturePart = parts[2].replace(/-/g, "+").replace(/_/g, "/");
    const signature = Uint8Array.from(atob(signaturePart + "=".repeat((4 - signaturePart.length % 4) % 4)), char => char.charCodeAt(0));
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, signingInput);
  } catch {
    return false;
  }
}

function normalizeIOC(raw: string, requestedType = "auto"): { type: string; value: string } {
  const value = raw.trim();
  if (!value) throw new BadRequest("Indicator value is required");
  const type = requestedType.toLowerCase();
  const hashes: Record<string, RegExp> = {
    md5: /^[a-f\d]{32}$/i, sha1: /^[a-f\d]{40}$/i, sha256: /^[a-f\d]{64}$/i
  };
  if (type === "auto" || type === "hash") {
    for (const name of Object.keys(hashes)) if (hashes[name].test(value)) return { type: name, value: value.toLowerCase() };
    if (type === "hash") throw new BadRequest("Invalid MD5, SHA-1, or SHA-256 hash");
    if (/^https?:\/\//i.test(value)) return normalizeIOC(value, "url");
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return normalizeIOC(value, "email");
    if (/^[\d.]+$/.test(value) || value.includes(":")) return normalizeIOC(value, "ip");
    const knownFileExtension = new Set(["exe","dll","sys","scr","com","bat","cmd","ps1","vbs","js","jse","hta","msi","jar","py","sh","bin","elf","pdf","doc","docx","xls","xlsx","ppt","pptx","zip","7z","rar","gz","tar","png","jpg","jpeg","gif","txt"]);
    // Suffixes that are both a file extension and a top-level domain
  // ("com", "zip", "sh", "py"): a bare "example.com" is far more
  // likely to be a domain than a DOS executable, so try the domain first.
  if (/^[a-z\d.-]+$/i.test(value) && value.includes(".") && (!knownFileExtension.has(value.split(".").pop()!.toLowerCase()) || ["com", "zip", "sh", "py"].includes(value.split(".").pop()!.toLowerCase()))) return normalizeIOC(value, "domain");
    return normalizeIOC(value, "filename");
  }
  if (hashes[type]) {
    if (!hashes[type].test(value)) throw new BadRequest(`Invalid ${type} hash`);
    return { type, value: value.toLowerCase() };
  }
  if (type === "url") {
    let parsed: URL;
    try { parsed = new URL(value); } catch { throw new BadRequest("Invalid URL"); }
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) throw new BadRequest("Only credential-free HTTP and HTTPS URLs are supported");
    parsed.hash = "";
    return { type, value: parsed.toString() };
  }
  if (type === "domain") {
    const domain = value.replace(/\.$/, "").toLowerCase();
    if (domain.length > 253 || !/^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?)(?:\.(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?))*$/i.test(domain)) throw new BadRequest("Invalid domain");
    return { type, value: domain };
  }
  if (type === "ip") {
    // Strict IPv4 validation; IPv6 is validated by URL's standards-based parser.
    const parts = value.split(".");
    const ipv4 = parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255);
    let ipv6 = false;
    if (value.includes(":")) {
      try { new URL(`http://[${value}]/`); ipv6 = true; } catch { ipv6 = false; }
    }
    if (!ipv4 && !ipv6) throw new BadRequest("Invalid IP address");
    return { type, value: ipv4 ? parts.map(Number).join(".") : value.toLowerCase() };
  }
  if (type === "email") {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) throw new BadRequest("Invalid email address");
    return { type, value: value.toLowerCase() };
  }
  if (type === "filename") {
    if (/[\\/\0]/.test(value) || value === "." || value === "..") throw new BadRequest("Filename indicator must be a filename, not a path");
    return { type, value: value.toLowerCase() };
  }
  throw new BadRequest("Unsupported indicator type");
}

function highestSeverity(matches: IOCRecord[]): string {
  return matches.reduce((best, item) =>
    (SEVERITY_RANK[item.severity] ?? 0) > (SEVERITY_RANK[best] ?? 0) ? item.severity : best, "unknown");
}

async function digestHex(algorithm: "SHA-1" | "SHA-256", bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest(algorithm, bytes);
  return [...new Uint8Array(digest)].map(value => value.toString(16).padStart(2, "0")).join("");
}

function inspectBytes(bytes: Uint8Array, filename: string): { fileType: string; entropy: number; findings: Array<{code:string;severity:string;detail:string}> } {
  const starts = (...values: number[]) => values.every((value, index) => bytes[index] === value);
  const ascii = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, Math.min(bytes.length, 512))).trimStart().toLowerCase();
  let fileType = "unknown";
  if (starts(0x4d,0x5a)) fileType = "pe";
  else if (starts(0x7f,0x45,0x4c,0x46)) fileType = "elf";
  else if (starts(0xcf,0xfa,0xed,0xfe) || starts(0xfe,0xed,0xfa,0xcf) || starts(0xca,0xfe,0xba,0xbe)) fileType = "mach-o";
  else if (ascii.startsWith("%pdf-")) fileType = "pdf";
  else if (starts(0x50,0x4b,0x03,0x04) || starts(0x50,0x4b,0x05,0x06)) fileType = "zip";
  else if (starts(0x1f,0x8b)) fileType = "gzip";
  else if (starts(0x37,0x7a,0xbc,0xaf,0x27,0x1c)) fileType = "7z";
  else if (starts(0x52,0x61,0x72,0x21,0x1a,0x07)) fileType = "rar";
  else if (starts(0xd0,0xcf,0x11,0xe0,0xa1,0xb1,0x1a,0xe1)) fileType = "ole";
  else if (starts(0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a)) fileType = "png";
  else if (starts(0xff,0xd8,0xff)) fileType = "jpeg";
  else if (ascii.startsWith("gif87a") || ascii.startsWith("gif89a")) fileType = "gif";
  else if (ascii.startsWith("#!")) fileType = "script";
  else if (ascii.startsWith("<!doctype html") || ascii.startsWith("<html")) fileType = "html";

  const counts = new Uint32Array(256);
  for (const byte of bytes) counts[byte]++;
  let entropy = 0;
  if (bytes.length) {
    for (const count of counts) {
      if (!count) continue;
      const probability = count / bytes.length;
      entropy -= probability * Math.log2(probability);
    }
  }
  const findings: Array<{code:string;severity:string;detail:string}> = [];
  if (["pe","elf","mach-o"].includes(fileType)) findings.push({ code:"executable_format", severity:"low", detail:`File signature identifies a ${fileType} executable format.` });
  if (entropy >= 7.2 && bytes.length >= 4096) findings.push({ code:"high_entropy", severity:"medium", detail:"High byte entropy may indicate compression, encryption, or packing; it is not proof of malware." });
  const extension = filename.includes(".") ? filename.split(".").pop()!.toLowerCase() : "";
  const expected: Record<string,string[]> = { exe:["pe"],dll:["pe"],sys:["pe"],scr:["pe"],pdf:["pdf"],zip:["zip"],gz:["gzip"],png:["png"],jpg:["jpeg"],jpeg:["jpeg"],gif:["gif"],elf:["elf"] };
  if (expected[extension] && !expected[extension].includes(fileType)) findings.push({ code:"extension_mismatch", severity:"high", detail:`The .${extension} extension does not match the detected ${fileType} file signature.` });
  return { fileType, entropy: Number(entropy.toFixed(4)), findings };
}

function severityRank(severity: string): number {
  return SEVERITY_RANK[severity] ?? 0;
}

function publicScan(scan: Record<string, unknown>): Record<string, unknown> {
  const publicFields = { ...scan };
  const quarantined = typeof publicFields.quarantine_key === "string";
  delete publicFields.object_key;
  delete publicFields.quarantine_key;
  return { ...publicFields, quarantined };
}

async function getScan(db: D1Database, id: string): Promise<Record<string, unknown> | null> {
  return await db.prepare("SELECT * FROM scans WHERE id = ?").bind(id).first<Record<string, unknown>>();
}

function parseCSV(text: string): Array<Record<string, string>> {
  text = text.replace(/^\uFEFF/, "");
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') { field += '"'; index++; }
      else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"' && field.length === 0) quoted = true;
    else if (char === ",") { row.push(field.trim()); field = ""; }
    else if (char === "\n") { row.push(field.trim()); rows.push(row); row = []; field = ""; }
    else if (char !== "\r") field += char;
  }
  if (quoted) throw new BadRequest("CSV contains an unterminated quoted field");
  if (field.length || row.length) { row.push(field.trim()); rows.push(row); }
  if (!rows.length) return [];
  const headers = rows.shift()!.map(value => value.toLowerCase());
  return rows.filter(values => values.some(value => value.trim())).map(values => {
    const item: Record<string, string> = {};
    headers.forEach((header, index) => { item[header] = values[index] ?? ""; });
    return item;
  });
}

function parseIOCImport(filename: string, content: string): Array<Record<string, unknown>> {
  const extension = filename.toLowerCase().split(".").pop() ?? "";
  if (extension === "csv") {
    return parseCSV(content).map(row => ({
      value: row.value || row.indicator || "",
      type: row.type || "auto",
      source: row.source || filename,
      severity: row.severity || "unknown"
    }));
  }
  if (extension === "json" || extension === "stix") {
    const parsed = JSON.parse(content) as unknown;
    if (!parsed || typeof parsed !== "object") throw new BadRequest("IOC JSON must contain an object or array");
    const object = parsed as Record<string, unknown>;
    const entries = Array.isArray(parsed)
      ? parsed
      : ("value" in object || "indicator" in object)
        ? [object]
        : (object.indicators ?? object.objects ?? object.items ?? []);
    if (!Array.isArray(entries)) throw new BadRequest("JSON indicators or STIX objects must be an array");
    return entries.filter(item => item && typeof item === "object").map(item => {
      const record = item as Record<string, unknown>;
      let value = record.value ?? record.indicator;
      let type = String(record.type ?? "auto");
      const pattern = String(record.pattern ?? "");
      if (!value && pattern) {
        const rules: Array<[RegExp,string]> = [
          [/file:hashes\.(?:'SHA-256'|SHA-256)\s*=\s*'([^']+)'/i,"sha256"],
          [/file:hashes\.(?:'SHA-1'|SHA-1)\s*=\s*'([^']+)'/i,"sha1"],
          [/file:hashes\.MD5\s*=\s*'([^']+)'/i,"md5"],
          [/domain-name:value\s*=\s*'([^']+)'/i,"domain"],
          [/url:value\s*=\s*'([^']+)'/i,"url"],
          [/ipv[46]-addr:value\s*=\s*'([^']+)'/i,"ip"],
          [/email-addr:value\s*=\s*'([^']+)'/i,"email"]
        ];
        for (const [expression, detectedType] of rules) {
          const match = pattern.match(expression);
          if (match) { value = match[1]; type = detectedType; break; }
        }
      }
      return {
        value: value == null ? "" : String(value),
        type,
        source: String(record.source ?? record.name ?? filename),
        severity: String(record.severity ?? "unknown")
      };
    });
  }
  return content.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith("#"))
    .map(value => ({ value, type: "auto", source: filename, severity: "unknown" }));
}

async function handleRequest(request: Request, env: Env): Promise<Response> {
  const cors = corsHeaders(request, env);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  const url = new URL(request.url);
  const path = url.pathname.startsWith(API_PREFIX) ? url.pathname.slice(API_PREFIX.length) || "/" : url.pathname;

  if (path === "/health" && request.method === "GET") {
    const result = await env.DB.prepare("SELECT COUNT(*) AS count FROM iocs").first<{ count: number }>();
    return json({ status: "ok", service: "VT Inspector Cloud API", version: "1.0.0", ioc_count: result?.count ?? 0 }, 200, cors);
  }
  if (!url.pathname.startsWith(API_PREFIX)) return env.ASSETS ? env.ASSETS.fetch(request) : json({ error: "Not found" }, 404, cors);
  if (!await authorized(request, env)) return json({ error: "Unauthorized" }, 401, cors);

  try {
    if (path === "/audit" && request.method === "GET") {
      const requestedLimit = Number(url.searchParams.get("limit") ?? 50);
      if (!Number.isInteger(requestedLimit)) throw new BadRequest("Invalid audit limit");
      const limit = Math.min(200, Math.max(1, requestedLimit));
      const rows = await env.DB.prepare("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?").bind(limit).all();
      return json({ items: rows.results }, 200, cors);
    }

    if (path === "/stats" && request.method === "GET") {
      const [iocs, scans, detections, pending] = await Promise.all([
        env.DB.prepare("SELECT COUNT(*) AS count FROM iocs").first<{count:number}>(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM scans").first<{count:number}>(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM scans WHERE verdict = 'malicious'").first<{count:number}>(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM scans WHERE status IN ('queued','running')").first<{count:number}>()
      ]);
      return json({ ioc_count: iocs?.count ?? 0, scan_count: scans?.count ?? 0, detections: detections?.count ?? 0, active_scans: pending?.count ?? 0 }, 200, cors);
    }

    if (path === "/iocs" && request.method === "GET") {
      const requestedLimit = Number(url.searchParams.get("limit") ?? 100);
      const requestedOffset = Number(url.searchParams.get("offset") ?? 0);
      if (!Number.isInteger(requestedLimit) || !Number.isInteger(requestedOffset) || requestedOffset < 0) throw new BadRequest("Invalid pagination parameters");
      const limit = Math.min(500, Math.max(1, requestedLimit));
      const offset = requestedOffset;
      const type = url.searchParams.get("type");
      const search = url.searchParams.get("search");
      let query = "SELECT * FROM iocs";
      const clauses: string[] = [];
      const values: (string | number)[] = [];
      if (type) { clauses.push("type = ?"); values.push(type); }
      if (search) { clauses.push("value LIKE ?"); values.push(`%${search.slice(0, 120)}%`); }
      if (clauses.length) query += " WHERE " + clauses.join(" AND ");
      query += " ORDER BY created_at DESC LIMIT ? OFFSET ?";
      values.push(limit, offset);
      const rows = await env.DB.prepare(query).bind(...values).all<IOCRecord>();
      return json({ items: rows.results, limit, offset }, 200, cors);
    }

    if (path === "/iocs" && request.method === "POST") {
      const body = await request.json() as Record<string, unknown>;
      if (!body || typeof body !== "object" || Array.isArray(body)) throw new BadRequest("IOC request must be a JSON object");
      const normalized = normalizeIOC(String(body.value ?? ""), String(body.type ?? "auto"));
      const source = String(body.source ?? "manual").slice(0, 200);
      const severity = String(body.severity ?? "unknown").toLowerCase();
      if (!(severity in SEVERITY_RANK)) throw new BadRequest("Invalid severity");
      const result = await env.DB.prepare(
        "INSERT INTO iocs (type,value,source,severity) VALUES (?,?,?,?) ON CONFLICT(type,value) DO UPDATE SET source=excluded.source,severity=excluded.severity,updated_at=CURRENT_TIMESTAMP"
      ).bind(normalized.type, normalized.value, source, severity).run();
      const row = await env.DB.prepare("SELECT * FROM iocs WHERE type=? AND value=?").bind(normalized.type, normalized.value).first<{id:number}>();
      await env.DB.prepare("INSERT INTO audit_events (event_type,resource_type,resource_id,details_json) VALUES (?,?,?,?)").bind("ioc.upserted","ioc",String(row?.id ?? ""),JSON.stringify({ type: normalized.type })).run();
      return json({ saved: true, changed: result.meta.changes > 0, ioc: row }, 201, cors);
    }

    if (path === "/iocs/import" && request.method === "POST") {
      let items: Array<Record<string, unknown>>;
      if ((request.headers.get("Content-Type") ?? "").includes("multipart/form-data")) {
        const form = await request.formData();
        const file = form.get("file");
        if (!(file instanceof File)) throw new BadRequest("Multipart field 'file' is required");
        if (file.size < 1 || file.size > 5 * 1024 * 1024) throw new BadRequest("IOC import files must be between 1 byte and 5 MiB");
        items = parseIOCImport(file.name, await file.text());
      } else {
        const body = await request.json() as { items?: Array<Record<string, unknown>> };
        if (!body || typeof body !== "object" || Array.isArray(body) || !Array.isArray(body.items)) throw new BadRequest("Import requires an items array or multipart file");
        items = body.items;
      }
      if (!Array.isArray(items) || items.length < 1 || items.length > 1000 || items.some(item => !item || typeof item !== "object")) throw new BadRequest("Import requires 1-1000 IOC objects");
      const statements: D1PreparedStatement[] = [];
      const errors: Array<{index:number;error:string}> = [];
      for (let index = 0; index < items.length; index++) {
        try {
          const item = items[index];
          const normalized = normalizeIOC(String(item.value ?? ""), String(item.type ?? "auto"));
          const severity = String(item.severity ?? "unknown").toLowerCase();
          if (!(severity in SEVERITY_RANK)) throw new BadRequest("Invalid severity");
          statements.push(env.DB.prepare("INSERT INTO iocs (type,value,source,severity) VALUES (?,?,?,?) ON CONFLICT(type,value) DO UPDATE SET source=excluded.source,severity=excluded.severity")
            .bind(normalized.type, normalized.value, String(item.source ?? "import").slice(0, 200), severity));
        } catch (error) {
          errors.push({ index, error: error instanceof Error ? error.message : "Invalid IOC" });
        }
      }
      for (let start = 0; start < statements.length; start += 100) await env.DB.batch(statements.slice(start, start + 100));
      await env.DB.prepare("INSERT INTO audit_events (event_type,resource_type,resource_id,details_json) VALUES (?,?,?,?)")
        .bind("ioc.imported","ioc",null,JSON.stringify({ accepted: statements.length, rejected: errors.length })).run();
      return json({ imported: statements.length, rejected: errors.length, errors }, 201, cors);
    }

    if (path === "/iocs/lookup" && request.method === "GET") {
      const normalized = normalizeIOC(url.searchParams.get("value") ?? "", url.searchParams.get("type") ?? "auto");
      const row = await env.DB.prepare("SELECT * FROM iocs WHERE type=? AND value=?").bind(normalized.type, normalized.value).first();
      return json({ matched: Boolean(row), ioc: row }, 200, cors);
    }

    const iocMatch = path.match(/^\/iocs\/(\d+)$/);
    if (iocMatch && request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM iocs WHERE id=?").bind(Number(iocMatch[1])).run();
      await env.DB.prepare("INSERT INTO audit_events (event_type,resource_type,resource_id,details_json) VALUES (?,?,?,?)").bind("ioc.deleted","ioc",iocMatch[1],JSON.stringify({})).run();
      return json({ deleted: true }, 200, cors);
    }

    if (path === "/scans" && request.method === "POST") {
      const declaredLength = Number(request.headers.get("Content-Length") ?? 0);
      const configuredLimit = Number(env.MAX_UPLOAD_BYTES ?? DEFAULT_UPLOAD_LIMIT);
      const uploadLimit = Number.isFinite(configuredLimit) ? Math.max(1024, Math.min(100 * 1024 * 1024, configuredLimit)) : DEFAULT_UPLOAD_LIMIT;
      if (declaredLength > uploadLimit + 64 * 1024) return json({ error: "Upload exceeds configured size limit" }, 413, cors);
      const form = await request.formData();
      const file = form.get("file");
      if (!(file instanceof File)) return json({ error: "Multipart field 'file' is required" }, 400, cors);
      if (file.size < 1 || file.size > uploadLimit) return json({ error: `File must be between 1 byte and ${uploadLimit} bytes` }, 413, cors);
      const scanId = crypto.randomUUID();
      const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 180) || "upload.bin";
      const objectKey = `scans/${scanId}/${safeName}`;
      const bytes = await file.arrayBuffer();
      await env.FILES.put(objectKey, bytes, { httpMetadata: { contentType: "application/octet-stream" } });
      try {
        await env.DB.batch([
          env.DB.prepare("INSERT INTO scans (id,filename,object_key,size_bytes,status,verdict) VALUES (?,?,?,?,?,?)")
            .bind(scanId, safeName, objectKey, file.size, "queued", "pending"),
          env.DB.prepare("INSERT INTO audit_events (event_type,resource_type,resource_id,details_json) VALUES (?,?,?,?)")
            .bind("scan.queued","scan",scanId,JSON.stringify({ filename: safeName, size_bytes: file.size }))
        ]);
        await env.SCAN_QUEUE.send({ scanId, objectKey });
      } catch (error) {
        await env.FILES.delete(objectKey).catch(cleanupError => console.error("Failed to remove unqueued scan object", cleanupError));
        await env.DB.prepare("UPDATE scans SET status='failed',verdict='error',error_message=?,completed_at=CURRENT_TIMESTAMP WHERE id=?").bind("Unable to queue scan", scanId).run();
        await env.DB.prepare("INSERT INTO audit_events (event_type,resource_type,resource_id,details_json) VALUES (?,?,?,?)").bind("scan.queue_failed","scan",scanId,JSON.stringify({ reason: "queue dispatch failed" })).run();
        throw error;
      }
      return json({ scan_id: scanId, filename: safeName, size_bytes: file.size, status: "queued" }, 202, cors);
    }

    if (path === "/scans" && request.method === "GET") {
      const requestedLimit = Number(url.searchParams.get("limit") ?? 25);
      if (!Number.isInteger(requestedLimit)) throw new BadRequest("Invalid scan history limit");
      const limit = Math.min(100, Math.max(1, requestedLimit));
      const rows = await env.DB.prepare("SELECT id,filename,size_bytes,status,verdict,severity,quarantine_key IS NOT NULL AS quarantined,created_at,completed_at FROM scans ORDER BY created_at DESC LIMIT ?")
        .bind(limit).all();
      return json({ items: rows.results }, 200, cors);
    }

    if (path === "/quarantine" && request.method === "GET") {
      const rows = await env.DB.prepare("SELECT id,filename,size_bytes,verdict,severity,quarantined_at,created_at FROM scans WHERE quarantine_key IS NOT NULL ORDER BY quarantined_at DESC LIMIT 200").all();
      return json({ items: rows.results }, 200, cors);
    }

    const quarantineRoute = path.match(/^\/quarantine\/([a-f\d-]+)(?:\/(download))?$/i);
    if (quarantineRoute && request.method === "GET" && quarantineRoute[2] === "download") {
      const scan = await getScan(env.DB, quarantineRoute[1]);
      if (!scan || typeof scan.quarantine_key !== "string") return json({ error: "Quarantined file not found" }, 404, cors);
      const object = await env.FILES.get(scan.quarantine_key);
      if (!object) return json({ error: "Quarantine object is missing" }, 404, cors);
      const filename = String(scan.filename ?? "quarantined-file").replace(/["\\]/g, "_");
      return new Response(object.body, {
        headers: {
          "content-type": "application/octet-stream",
          "content-disposition": `attachment; filename="${filename}"`,
          "x-content-type-options": "nosniff",
          "cache-control": "no-store"
        }
      });
    }
    if (quarantineRoute && request.method === "DELETE" && !quarantineRoute[2]) {
      const scan = await getScan(env.DB, quarantineRoute[1]);
      if (!scan || typeof scan.quarantine_key !== "string") return json({ error: "Quarantined file not found" }, 404, cors);
      await env.FILES.delete(scan.quarantine_key);
      await env.DB.prepare("UPDATE scans SET quarantine_key=NULL,quarantined_at=NULL WHERE id=?").bind(quarantineRoute[1]).run();
      await env.DB.prepare("INSERT INTO audit_events (event_type,resource_type,resource_id,details_json) VALUES (?,?,?,?)")
        .bind("quarantine.purged","scan",quarantineRoute[1],JSON.stringify({})).run();
      return json({ purged: true, scan_id: quarantineRoute[1] }, 200, cors);
    }

    const deleteScan = path.match(/^\/scans\/([a-f\d-]+)$/i);
    if (deleteScan && request.method === "DELETE") {
      const existing = await getScan(env.DB, deleteScan[1]);
      if (!existing) return json({ error: "Scan not found" }, 404, cors);
      await env.DB.prepare("UPDATE scans SET status='deleted',verdict='error' WHERE id=?").bind(deleteScan[1]).run();
      if (typeof existing.object_key === "string") await env.FILES.delete(existing.object_key);
      if (typeof existing.quarantine_key === "string") await env.FILES.delete(existing.quarantine_key);
      await env.DB.prepare("DELETE FROM scan_results WHERE scan_id=?").bind(deleteScan[1]).run();
      await env.DB.prepare("INSERT INTO audit_events (event_type,resource_type,resource_id,details_json) VALUES (?,?,?,?)")
        .bind("scan.deleted","scan",deleteScan[1],JSON.stringify({})).run();
      return json({ deleted: true, scan_id: deleteScan[1] }, 200, cors);
    }

    const scanRoute = path.match(/^\/scans\/([a-f\d-]+)(?:\/(report))?$/i);
    if (scanRoute && request.method === "GET") {
      const scan = await getScan(env.DB, scanRoute[1]);
      if (!scan) return json({ error: "Scan not found" }, 404, cors);
      if (scanRoute[2] === "report") {
        const results = await env.DB.prepare("SELECT * FROM scan_results WHERE scan_id=?").bind(scanRoute[1]).all<Record<string, unknown>>();
        const decoded = results.results.map(row => ({
          ...row,
          matches: JSON.parse(String(row.matches_json ?? "[]")),
          findings: JSON.parse(String(row.findings_json ?? "[]"))
        }));
        return json({ scan: publicScan(scan), results: decoded }, 200, cors);
      }
      const result = await env.DB.prepare("SELECT * FROM scan_results WHERE scan_id=?").bind(scanRoute[1]).first<Record<string, unknown>>();
      const decoded = result ? {
        ...result,
        matches: JSON.parse(String(result.matches_json ?? "[]")),
        findings: JSON.parse(String(result.findings_json ?? "[]"))
      } : null;
      return json({ ...publicScan(scan), result: decoded }, 200, cors);
    }

    if (path === "/intelligence/virustotal" && request.method === "POST") {
      if (!env.VT_API_KEY) return json({ error: "VirusTotal integration is not configured" }, 503, cors);
      const body = await request.json() as { type?: string; indicator?: string };
      if (!body || typeof body !== "object" || Array.isArray(body)) throw new BadRequest("VirusTotal lookup requires a JSON object");
      const kind = String(body.type ?? "").toLowerCase();
      let indicator = String(body.indicator ?? "").trim();
      if (!indicator || indicator.length > 4096 || !["hash","sha256","sha1","md5","url","ip","domain"].includes(kind)) throw new BadRequest("Supported lookup types: hash, sha256, sha1, md5, url, ip, domain");
      let endpoint: string;
      if (kind === "url") {
        indicator = normalizeIOC(indicator, "url").value;
        const bytes = new TextEncoder().encode(indicator);
        const encoded = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        endpoint = `urls/${encoded}`;
      } else if (kind === "ip") {
        indicator = normalizeIOC(indicator, "ip").value;
        endpoint = `ip_addresses/${encodeURIComponent(indicator)}`;
      } else if (kind === "domain") {
        indicator = normalizeIOC(indicator, "domain").value;
        endpoint = `domains/${encodeURIComponent(indicator)}`;
      }
      else {
        const hash = indicator.toLowerCase();
        const validHash = kind === "hash"
          ? /^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})$/.test(hash)
          : kind === "md5"
          ? /^[a-f\d]{32}$/.test(hash)
          : kind === "sha1"
            ? /^[a-f\d]{40}$/.test(hash)
            : kind === "sha256"
              ? /^[a-f\d]{64}$/.test(hash)
              : /^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})$/.test(hash);
        if (!validHash) throw new BadRequest("Invalid file hash");
        endpoint = `files/${hash}`;
      }
      let response: Response;
      try {
        response = await fetch(`https://www.virustotal.com/api/v3/${endpoint}`, {
          headers: { "x-apikey": env.VT_API_KEY },
          signal: AbortSignal.timeout(10000)
        });
      } catch {
        return json({ error: "VirusTotal request failed or timed out" }, 502, cors);
      }
      if (response.status === 404) return json({ error: "Indicator not found by VirusTotal" }, 404, cors);
      if (response.status === 429) return json({ error: "VirusTotal rate limit exceeded" }, 429, cors);
      if (response.status === 401 || response.status === 403) return json({ error: "VirusTotal rejected the configured API key or access" }, 502, cors);
      if (!response.ok) return json({ error: `VirusTotal request failed (${response.status})` }, 502, cors);
      return json(await response.json(), 200, cors);
    }

    return json({ error: "Not found" }, 404, cors);
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unexpected server error";
    const status = error instanceof BadRequest || error instanceof SyntaxError ? 400 : 500;
    if (status === 500) console.error("VT Inspector API request failed", error);
    return json({ error: status === 500 ? "Internal server error" : message }, status, cors);
  }
}

async function processScan(message: ScanMessage, env: Env): Promise<void> {
  const scan = await getScan(env.DB, message.scanId);
  if (!scan || scan.status === "deleted" || scan.status === "completed") return;
  await env.DB.prepare("UPDATE scans SET status='running',started_at=CURRENT_TIMESTAMP WHERE id=?").bind(message.scanId).run();
  const object = await env.FILES.get(message.objectKey);
  if (!object) throw new Error("Uploaded object is missing");
  const bytes = await object.arrayBuffer();
  const [sha1, sha256] = await Promise.all([digestHex("SHA-1", bytes), digestHex("SHA-256", bytes)]);
  const filename = String(scan.filename ?? "").toLowerCase();
  const inspection = inspectBytes(new Uint8Array(bytes), filename);
  const matches = await env.DB.prepare(
    "SELECT * FROM iocs WHERE (type='sha1' AND value=?) OR (type='sha256' AND value=?) OR (type='filename' AND value=?)"
  ).bind(sha1, sha256, filename).all<IOCRecord>();
  const verdict = matches.results.length ? "malicious" : inspection.findings.some(item => item.severity === "high" || item.severity === "medium") ? "suspicious" : "no_match";
  const candidates = [...matches.results.map(item => item.severity), ...inspection.findings.map(item => item.severity)];
  const severity = candidates.reduce((best, item) => severityRank(item) > severityRank(best) ? item : best, "unknown");
  const current = await getScan(env.DB, message.scanId);
  if (!current || current.status === "deleted") return;
  const quarantineKey = verdict === "malicious" || verdict === "suspicious"
    ? `quarantine/${message.scanId}/${String(scan.filename ?? "upload.bin")}`
    : null;
  if (quarantineKey) {
    await env.FILES.put(quarantineKey, bytes, {
      httpMetadata: { contentType: "application/octet-stream" },
      customMetadata: { scanId: message.scanId, verdict, severity }
    });
  }
  await env.DB.batch([
    env.DB.prepare("INSERT OR REPLACE INTO scan_results (scan_id,sha1,sha256,file_type,entropy,matches_json,findings_json,files_scanned,detections) VALUES (?,?,?,?,?,?,?,?,?)")
      .bind(message.scanId, sha1, sha256, inspection.fileType, inspection.entropy, JSON.stringify(matches.results), JSON.stringify(inspection.findings), 1, matches.results.length),
    env.DB.prepare("UPDATE scans SET status='completed',verdict=?,severity=?,quarantine_key=?,quarantined_at=CASE WHEN ? IS NULL THEN NULL ELSE CURRENT_TIMESTAMP END,completed_at=CURRENT_TIMESTAMP,error_message=NULL WHERE id=?")
      .bind(verdict, severity, quarantineKey, quarantineKey, message.scanId)
  ]);
  await env.FILES.delete(message.objectKey).catch(error => console.error("Scan completed but source object cleanup failed", message.scanId, error));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      console.error("VT Inspector Worker request failed", error);
      return json({ error: "Internal server error" }, 500);
    }
  },
  async queue(batch: MessageBatch<ScanMessage>, env: Env): Promise<void> {
    if (batch.queue === "vt-inspector-scan-dead-letter") {
      for (const message of batch.messages) {
        await env.DB.prepare("UPDATE scans SET status='failed',verdict='error',error_message='Scan job exhausted retry attempts',completed_at=CURRENT_TIMESTAMP WHERE id=? AND status != 'deleted'").bind(message.body.scanId).run();
        message.ack();
      }
      return;
    }
    for (const message of batch.messages) {
      try {
        await processScan(message.body, env);
        message.ack();
      } catch (error) {
        console.error("VT Inspector scan job failed", message.body.scanId, error);
        message.retry();
      }
    }
  }
};
