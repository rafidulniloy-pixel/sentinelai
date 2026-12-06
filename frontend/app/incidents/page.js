"use client";
// Incident page: alerts grouped by a shared IP / account, with a timeline and one combined score.
// Reads /api/incidents (server proxy, see app/api/incidents/route.js). Polls every 5 s.
import { useEffect, useState } from "react";
import { useLang, LangToggle } from "../live/lang"; // copy lang.js to app/live/lang.js (or fix this path)
import "./incidents.css";

const BN_UI = {
  title: "ঘটনা (ইনসিডেন্ট)",
  sub: "একই আইপি বা অ্যাকাউন্টের সতর্কতাগুলো একসাথে",
  empty: "এখনও কোনো ঘটনা নেই",
  alerts: "সতর্কতা",
  hits: "বার",
  demo: "ডেমো",
};
const EN_UI = {
  title: "Incidents",
  sub: "Alerts that share an IP or account, grouped together",
  empty: "No incidents yet",
  alerts: "alerts",
  hits: "hits",
  demo: "DEMO",
};

function band(score) {
  if (score >= 71) return "high";
  if (score >= 31) return "medium";
  return "low";
}

function hhmm(iso) {
  if (!iso) return "";
  const m = String(iso).match(/(\d{2}:\d{2})/);
  return m ? m[1] : iso;
}

export default function IncidentsPage() {
  const [lang, setLang] = useLang();
  const [data, setData] = useState({ incidents: [] });
  const [error, setError] = useState("");
  const ui = lang === "bn" ? BN_UI : EN_UI;

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const res = await fetch("/api/incidents", { cache: "no-store" });
        const body = await res.json();
        if (!alive) return;
        if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
        setData(body);
        setError("");
      } catch (e) {
        if (alive) setError(e.message || "failed to load");
      }
    };
    load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  return (
    <main className="inc-page" lang={lang}>
      <header className="inc-head">
        <div>
          <h1>{ui.title}</h1>
          <p>{ui.sub}</p>
        </div>
        <LangToggle lang={lang} onChange={setLang} />
      </header>

      {error && <div className="inc-error" role="alert">{error}</div>}
      {!error && data.incidents.length === 0 && <div className="inc-empty">{ui.empty}</div>}

      <ul className="inc-list">
        {data.incidents.map((inc) => (
          <li key={inc.incident_id} className={`inc-card ${band(inc.risk_score)}`}>
            <div className="inc-top">
              <div className="inc-score" aria-label={`score ${inc.risk_score}`}>{inc.risk_score}</div>
              <div className="inc-meta">
                <div className="inc-types">{inc.attack_types.join(" + ")}</div>
                <div className="inc-ids">
                  #{inc.incident_id} · {inc.alert_count} {ui.alerts} · {inc.identifiers.join("  ")}
                </div>
              </div>
            </div>
            <ol className="inc-timeline">
              {inc.timeline.map((a) => (
                <li key={a.id}>
                  <span className="t">{hhmm(a.detected_at)}</span>
                  <span className="a">
                    {lang === "bn" && a.title_bn ? a.title_bn : a.attack_type}
                    {a.demo && <em className="demo">{ui.demo}</em>}
                  </span>
                  <span className="s">{a.risk_score}{a.hits > 1 ? ` · ×${a.hits} ${ui.hits}` : ""}</span>
                </li>
              ))}
            </ol>
          </li>
        ))}
      </ul>
    </main>
  );
}
