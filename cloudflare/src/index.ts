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
    const decode = (part: string) => JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as Record<string, unknown>;
    const header = decode(parts[0]);
    const claims = decode(parts[1]);
    const issuer = `https://${env.CF_ACCESS_TEAM_DOMAIN.replace(/^https?:\\/\\//, "").replace(/\\/$/, "")}`;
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
    const signature = Uint8Array.from(atob(parts[2].replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, signingInput);
  } catch {
    return false;
  }
}

function normalizeIOC(raw: string, requestedType = "auto"): { type: string; value: string } {
  const value = raw.trim();
  if (!value) throw new Error("Indicator value is required");
  const type = requestedType.toLowerCase();
  const hashes: Record<string, RegExp> = {
    md5: /^[a-f\d]{32}$/i, sha1: /^[a-f\d]{40}$/i, sha256: /^[a-f\d]{64}$/i
  };
  if (type === "auto") {
    for (const name of Object.keys(hashes)) if (hashes[name].test(value)) return { type: name, value: value.toLowerCase() };
    if (/^https?:\/\//i.test(value)) return normalizeIOC(value, "url");
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return normalizeIOC(value, "email");
    if (/^[\d.]+$/.test(value) || value.includes(":")) return normalizeIOC(value, "ip");
    if (/^[a-z\d.-]+$/i.test(value) && value.includes(".")) return normalizeIOC(value, "domain");
    return normalizeIOC(value, "filename");
  }
  if (hashes[type]) {
    if (!hashes[type].test(value)) throw new Error(`Invalid ${type} hash`);
    return { type, value: value.toLowerCase() };
  }
  if (type === "url") {
    const parsed = new URL(value);
    if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Only HTTP and HTTPS URLs are supported");
    return { type, value: parsed.toString() };
  }
  if (type === "domain") {
    const domain = value.replace(/\.$/, "").toLowerCase();
    if (domain.length > 253 || !/^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?)(?:\.(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?))*$/i.test(domain)) throw new Error("Invalid domain");
    return { type, value: domain };
  }
  if (type === "ip") {
    // Strict IPv4 validation; IPv6 is validated by URL's standards-based parser.
    const parts = value.split(".");
    const ipv4 = parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255);
    const ipv6 = value.includes(":") && /^[a-f\d:]+$/i.test(value) && value.split(":").length >= 3;
    if (!ipv4 && !ipv6) throw new Error("Invalid IP address");
    return { type, value: value.toLowerCase() };
  }
  if (type === "email") {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) throw new Error("Invalid email address");
    return { type, value: value.toLowerCase() };
  }
  if (type === "filename") {
    if (/[\\/\0]/.test(value) || value === "." || value === "..") throw new Error("Filename indicator must be a filename, not a path");
    return { type, value: value.toLowerCase() };
  }
  throw new Error("Unsupported indicator type");
}

function highestSeverity(matches: IOCRecord[]): string {
  return matches.reduce((best, item) =>
    (SEVERITY_RANK[item.severity] ?? 0) > (SEVERITY_RANK[best] ?? 0) ? item.severity : best, "unknown");
}

async function digestHex(algorithm: "SHA-1" | "SHA-256", bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest(algorithm, bytes);
  return [...new Uint8Array(digest)].map(value => value.toString(16).padStart(2, "0")).join("");
}

async function getScan(db: D1Database, id: string): Promise<Record<string, unknown> | null> {
  return await db.prepare("SELECT * FROM scans WHERE id = ?").bind(id).first<Record<string, unknown>>();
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
      const limit = Math.min(500, Math.max(1, Number(url.searchParams.get("limit") ?? 100)));
      const offset = Math.max(0, Number(url.searchParams.get("offset") ?? 0));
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
      const normalized = normalizeIOC(String(body.value ?? ""), String(body.type ?? "auto"));
      const source = String(body.source ?? "manual").slice(0, 200);
      const severity = String(body.severity ?? "unknown").toLowerCase();
      if (!(severity in SEVERITY_RANK)) throw new Error("Invalid severity");
      const result = await env.DB.prepare(
        "INSERT INTO iocs (type,value,source,severity) VALUES (?,?,?,?) ON CONFLICT(type,value) DO UPDATE SET source=excluded.source,severity=excluded.severity"
      ).bind(normalized.type, normalized.value, source, severity).run();
      const row = await env.DB.prepare("SELECT * FROM iocs WHERE type=? AND value=?").bind(normalized.type, normalized.value).first();
      return json({ saved: true, changed: result.meta.changes > 0, ioc: row }, 201, cors);
    }

    if (path === "/iocs/import" && request.method === "POST") {
      const body = await request.json() as { items?: Array<Record<string, unknown>> };
      if (!Array.isArray(body.items) || body.items.length < 1 || body.items.length > 1000) throw new Error("Import requires 1-1000 IOC items");
      const statements = body.items.map(item => {
        const normalized = normalizeIOC(String(item.value ?? ""), String(item.type ?? "auto"));
        const severity = String(item.severity ?? "unknown").toLowerCase();
        if (!(severity in SEVERITY_RANK)) throw new Error("Invalid severity in import");
        return env.DB.prepare("INSERT INTO iocs (type,value,source,severity) VALUES (?,?,?,?) ON CONFLICT(type,value) DO UPDATE SET source=excluded.source,severity=excluded.severity")
          .bind(normalized.type, normalized.value, String(item.source ?? "import").slice(0, 200), severity);
      });
      await env.DB.batch(statements);
      return json({ imported: statements.length }, 201, cors);
    }

    const iocMatch = path.match(/^\/iocs\/(\d+)$/);
    if (iocMatch && request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM iocs WHERE id=?").bind(Number(iocMatch[1])).run();
      return json({ deleted: true }, 200, cors);
    }

    if (path === "/scans" && request.method === "POST") {
      const declaredLength = Number(request.headers.get("Content-Length") ?? 0);
      const uploadLimit = Math.max(1024, Math.min(100 * 1024 * 1024, Number(env.MAX_UPLOAD_BYTES ?? DEFAULT_UPLOAD_LIMIT)));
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
        await env.DB.prepare("INSERT INTO scans (id,filename,object_key,size_bytes,status,verdict) VALUES (?,?,?,?,?,?)")
          .bind(scanId, safeName, objectKey, file.size, "queued", "pending").run();
        await env.SCAN_QUEUE.send({ scanId, objectKey });
      } catch (error) {
        await env.FILES.delete(objectKey);
        await env.DB.prepare("UPDATE scans SET status='failed',error_message=? WHERE id=?").bind("Unable to queue scan", scanId).run().catch(() => undefined);
        throw error;
      }
      return json({ scan_id: scanId, filename: safeName, size_bytes: file.size, status: "queued" }, 202, cors);
    }

    if (path === "/scans" && request.method === "GET") {
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") ?? 25)));
      const rows = await env.DB.prepare("SELECT id,filename,size_bytes,status,verdict,severity,created_at,completed_at FROM scans ORDER BY created_at DESC LIMIT ?")
        .bind(limit).all();
      return json({ items: rows.results }, 200, cors);
    }

    const scanRoute = path.match(/^\/scans\/([a-f\d-]+)(?:\/(report))?$/i);
    if (scanRoute && request.method === "GET") {
      const scan = await getScan(env.DB, scanRoute[1]);
      if (!scan) return json({ error: "Scan not found" }, 404, cors);
      if (scanRoute[2] === "report") {
        const results = await env.DB.prepare("SELECT * FROM scan_results WHERE scan_id=?").bind(scanRoute[1]).all();
        return json({ scan, results: results.results }, 200, cors);
      }
      const result = await env.DB.prepare("SELECT * FROM scan_results WHERE scan_id=?").bind(scanRoute[1]).first();
      return json({ ...scan, result }, 200, cors);
    }

    if (path === "/intelligence/virustotal" && request.method === "POST") {
      if (!env.VT_API_KEY) return json({ error: "VirusTotal integration is not configured" }, 503, cors);
      const body = await request.json() as { type?: string; indicator?: string };
      const kind = String(body.type ?? "");
      const indicator = String(body.indicator ?? "").trim();
      if (!indicator || !["hash","sha256","sha1","md5","url","ip","domain"].includes(kind)) throw new Error("Supported lookup types: hash, sha256, sha1, md5, url, ip, domain");
      let endpoint: string;
      if (kind === "url") {
        const bytes = new TextEncoder().encode(indicator);
        const encoded = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        endpoint = `urls/${encoded}`;
      } else if (kind === "ip") endpoint = `ip_addresses/${encodeURIComponent(indicator)}`;
      else if (kind === "domain") endpoint = `domains/${encodeURIComponent(indicator)}`;
      else {
        const hash = indicator.toLowerCase();
        if (!/^[a-f\d]{32,64}$/.test(hash)) throw new Error("Invalid file hash");
        endpoint = `files/${hash}`;
      }
      const response = await fetch(`https://www.virustotal.com/api/v3/${endpoint}`, { headers: { "x-apikey": env.VT_API_KEY } });
      if (response.status === 404) return json({ error: "Indicator not found by VirusTotal" }, 404, cors);
      if (response.status === 429) return json({ error: "VirusTotal rate limit exceeded" }, 429, cors);
      if (response.status === 401 || response.status === 403) return json({ error: "VirusTotal rejected the configured API key or access" }, 502, cors);
      if (!response.ok) return json({ error: `VirusTotal request failed (${response.status})` }, 502, cors);
      return json(await response.json(), 200, cors);
    }

    return json({ error: "Not found" }, 404, cors);
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unexpected server error";
    return json({ error: message }, 400, cors);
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
  const matches = await env.DB.prepare(
    "SELECT * FROM iocs WHERE (type='sha1' AND value=?) OR (type='sha256' AND value=?) OR (type='filename' AND value=?)"
  ).bind(sha1, sha256, filename).all<IOCRecord>();
  const verdict = matches.results.length ? "malicious" : "no_match";
  const severity = highestSeverity(matches.results);
  await env.DB.batch([
    env.DB.prepare("INSERT OR REPLACE INTO scan_results (scan_id,sha1,sha256,matches_json,files_scanned,detections) VALUES (?,?,?,?,1,?)")
      .bind(message.scanId, sha1, sha256, JSON.stringify(matches.results), matches.results.length),
    env.DB.prepare("UPDATE scans SET status='completed',verdict=?,severity=?,completed_at=CURRENT_TIMESTAMP,error_message=NULL WHERE id=?")
      .bind(verdict, severity, message.scanId)
  ]);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unexpected server error";
      return json({ error: message }, 500);
    }
  },
  async queue(batch: MessageBatch<ScanMessage>, env: Env): Promise<void> {
    for (const message of batch.messages) {
      try {
        await processScan(message.body, env);
        message.ack();
      } catch {
        message.retry();
      }
    }
  }
};
