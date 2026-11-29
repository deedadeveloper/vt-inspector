import { useState } from "react";
import "./style.css";

const API = import.meta.env.VITE_API_URL || "http://localhost:8000";

export default function App() {
  const [indicator, setIndicator] = useState("");
  const [kind, setKind] = useState("hash");
  const [result, setResult] = useState("");
  const [loading, setLoading] = useState(false);

  async function inspect() {
    setLoading(true);
    setResult("");

    try {
      const response = await fetch(
        `${API}/iocs/match/${kind}/${encodeURIComponent(indicator)}`
      );
      const data = await response.json();

      if (!response.ok) throw new Error(data.detail || "Request failed");

      setResult(JSON.stringify(data, null, 2));
    } catch (error) {
      setResult(String(error));
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="shell">
      <header>
        <div className="brand">VT<span>INSPECTOR</span></div>
        <div className="status">IOC INTELLIGENCE PLATFORM</div>
      </header>

      <section className="hero">
        <p className="eyebrow">THREAT INTELLIGENCE / LOCAL ANALYSIS</p>
        <h1>Know what you're looking at.</h1>
        <p>Inspect indicators against your local threat intelligence database.</p>

        <div className="search">
          <select value={kind} onChange={e => setKind(e.target.value)}>
            <option value="hash">Hash</option>
            <option value="url">URL</option>
            <option value="domain">Domain</option>
            <option value="ip">IP Address</option>
          </select>
          <input
            value={indicator}
            onChange={e => setIndicator(e.target.value)}
            placeholder="Enter an indicator..."
          />
          <button disabled={loading || !indicator.trim()} onClick={inspect}>
            {loading ? "Checking..." : "Inspect"}
          </button>
        </div>

        {result && <pre className="result">{result}</pre>}
      </section>

      <section className="features">
        <article><b>IOC DATABASE</b><p>Local indicator matching</p></article>
        <article><b>FILE SCANNER</b><p>Hash-based inspection</p></article>
        <article><b>INTELLIGENCE</b><p>VirusTotal enrichment</p></article>
      </section>

      <footer>VT INSPECTOR · ZERO SILENT FAILURES</footer>
    </main>
  );
}
