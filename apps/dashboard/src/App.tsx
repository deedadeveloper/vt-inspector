import { FormEvent, useState } from "react";
import "./style.css";

const API = (import.meta.env.VITE_API_URL || "/api/v1").replace(/\/$/, "");
const API_TOKEN = import.meta.env.VITE_API_TOKEN;

type LookupResult = {
  matched: boolean;
  ioc: {
    type: string;
    value: string;
    source: string;
    severity: string;
  } | null;
};

export default function App() {
  const [indicator, setIndicator] = useState("");
  const [kind, setKind] = useState("auto");
  const [result, setResult] = useState<LookupResult | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!indicator.trim()) return;
    setLoading(true);
    setResult(null);
    setError("");

    try {
      const params = new URLSearchParams({ type: kind, value: indicator.trim() });
      const response = await fetch(`${API}/iocs/lookup?${params.toString()}`, {
        headers: {
          Accept: "application/json",
          ...(API_TOKEN ? { Authorization: `Bearer ${API_TOKEN}` } : {}),
        }
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || data.detail || "The lookup failed.");
      setResult(data as LookupResult);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unexpected lookup error.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="shell">
      <header>
        <div className="brand">VT<span>INSPECTOR</span></div>
        <div className="status">THREAT INTELLIGENCE PLATFORM</div>
      </header>

      <section className="hero">
        <p className="eyebrow">THREAT INTELLIGENCE / IOC ANALYSIS</p>
        <h1>Know what you're looking at.</h1>
        <p>Check indicators against your curated threat intelligence database.</p>

        <form className="search" onSubmit={inspect}>
          <select aria-label="Indicator type" value={kind} onChange={event => setKind(event.target.value)}>
            <option value="auto">Auto-detect / Hash</option>
            <option value="sha256">SHA-256</option>
            <option value="sha1">SHA-1</option>
            <option value="md5">MD5</option>
            <option value="url">URL</option>
            <option value="domain">Domain</option>
            <option value="ip">IP Address</option>
            <option value="email">Email</option>
            <option value="filename">Filename</option>
          </select>
          <input
            aria-label="Indicator"
            value={indicator}
            onChange={event => setIndicator(event.target.value)}
            placeholder="Enter an indicator..."
          />
          <button type="submit" disabled={loading || !indicator.trim()}>
            {loading ? "Checking..." : "Inspect"}
          </button>
        </form>

        {error && <div className="result error" role="alert">{error}</div>}
        {result && (
          <section className={`result ${result.matched ? "detected" : "not-detected"}`} aria-live="polite">
            <h2>{result.matched ? "Indicator match found" : "No local match"}</h2>
            {result.matched && result.ioc ? (
              <dl>
                <div><dt>Indicator</dt><dd>{result.ioc.value}</dd></div>
                <div><dt>Type</dt><dd>{result.ioc.type}</dd></div>
                <div><dt>Severity</dt><dd>{result.ioc.severity}</dd></div>
                <div><dt>Source</dt><dd>{result.ioc.source}</dd></div>
              </dl>
            ) : (
              <p>No matching record exists in the current IOC database. This does not establish that an indicator is safe.</p>
            )}
          </section>
        )}
      </section>

      <section className="features">
        <article><b>IOC DATABASE</b><p>Normalize, import, search, and manage threat indicators.</p></article>
        <article><b>FILE ANALYSIS</b><p>Hash and inspect uploaded files with queued processing.</p></article>
        <article><b>THREAT INTELLIGENCE</b><p>Request VirusTotal enrichment when you choose.</p></article>
      </section>

      <footer>VT INSPECTOR · EXPLAINABLE INDICATOR MATCHING</footer>
    </main>
  );
}
