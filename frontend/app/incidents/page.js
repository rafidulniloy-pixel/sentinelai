"use client";
// SentinelAI — Incidents
//
// "use client" MUST stay on line 1, above every comment. Move it below a
// comment and Next.js treats this as a server component, which fails.
//
// Many alerts, one attack. The backend (incidents.py -> eval/correlate.py)
// groups alerts that share an attacker (the same IP address or account) and
// happen close together in time. This page shows the result: how many alerts
// came in, how many real incidents they add up to, and each incident's
// step-by-step timeline.
//
// Security notes:
//   * Every request carries the login token (authFetch below). Without a
//     valid token the user is sent back to the login page.
//   * Alert text comes from log files, which an attacker can write into
//     (for example a username like <script>...). React escapes everything
//     placed inside {...}, so it is shown as plain text, never run as code.
//     Do not switch any of it to dangerouslySetInnerHTML.

import { useCallback, useEffect, useState } from "react";
import NavBar from "../NavBar";
import "./incidents.css";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

// How far apart two alerts may be and still count as the same incident.
// The backend accepts 1 to 1440 minutes.
const WINDOWS = [
  { minutes: 15, label: "15 min" },
  { minutes: 60, label: "1 hour" },
  { minutes: 360, label: "6 hours" },
];

const LEVEL_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const LEVEL_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

// Adds the login token to a request. With no token, or a rejected one
// (401/403), it sends the user to the login page and returns a promise that
// never settles, so the caller simply stops instead of showing an error.
function authFetch(path) {
  const token = typeof window !== "undefined" ? localStorage.getItem("token") : null;
  if (!token) {
    window.location.href = "/";
    return new Promise(() => {});
  }
  return fetch(`${API}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  }).then((res) => {
    if (res.status === 401 || res.status === 403) {
      localStorage.removeItem("token");
      window.location.href = "/";
      return new Promise(() => {});
    }
    return res;
  });
}

// Times are shown exactly as they appear in the log, with no time-zone
// conversion, so they line up with the raw log lines an analyst checks.
function parts(iso) {
  if (!iso || typeof iso !== "string") return null;
  const m = iso.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})/);
  return m ? { y: m[1], mo: Number(m[2]), d: Number(m[3]), hh: m[4], mm: m[5] } : null;
}

function when(iso) {
  const p = parts(iso);
  if (!p) return "—";
  return `${p.d} ${MONTHS[p.mo - 1] || "?"} ${p.y}, ${p.hh}:${p.mm}`;
}

function clockOnly(iso) {
  const p = parts(iso);
  return p ? `${p.hh}:${p.mm}` : "—";
}

function sameDay(a, b) {
  return typeof a === "string" && typeof b === "string" && a.slice(0, 10) === b.slice(0, 10);
}

function span(seconds) {
  if (!seconds || seconds < 60) return "under a minute";
  const mins = Math.round(seconds / 60);
  if (mins < 60) return `${mins} min`;
  const h = Math.floor(mins / 60);
  const r = mins % 60;
  return r ? `${h} h ${r} min` : `${h} h`;
}

export default function Incidents() {
  const [windowMin, setWindowMin] = useState(60);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [offline, setOffline] = useState(false);
  const [openId, setOpenId] = useState(null);

  const load = useCallback(async (minutes) => {
    setLoading(true);
    try {
      const res = await authFetch(`/incidents?window_minutes=${minutes}`);
      const body = await res.json();
      setData(body);
      setOffline(false);
    } catch (err) {
      setOffline(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(windowMin); }, [load, windowMin]);

  const summary = data?.summary || {};
  const incidents = Array.isArray(data?.incidents) ? [...data.incidents] : [];

  // Most serious first, then highest risk, then most recent.
  incidents.sort((a, b) =>
    (LEVEL_ORDER[a.level] ?? 9) - (LEVEL_ORDER[b.level] ?? 9) ||
    (b.risk ?? 0) - (a.risk ?? 0) ||
    String(b.first_seen || "").localeCompare(String(a.first_seen || ""))
  );

  function chooseWindow(minutes) {
    if (minutes === windowMin) return;
    setOpenId(null);
    setWindowMin(minutes);
  }

  return (
    <>
      <NavBar />
      <main className="inc">
        <header className="inc-top">
          <div>
            <h1 className="inc-title">Incidents</h1>
            <p className="inc-lede">
              Alerts that share an attacker (the same IP address or account)
              and happen close together are grouped into one incident, so the
              analyst reviews attacks instead of alert rows.
            </p>
          </div>

          <div className="inc-window" role="group" aria-label="Grouping window">
            <span className="inc-window-k">Group alerts within</span>
            {WINDOWS.map((w) => (
              <button
                key={w.minutes}
                type="button"
                className={`inc-chip${w.minutes === windowMin ? " on" : ""}`}
                aria-pressed={w.minutes === windowMin}
                onClick={() => chooseWindow(w.minutes)}
                disabled={loading}
              >
                {w.label}
              </button>
            ))}
          </div>
        </header>

        {offline && (
          <div className="inc-note inc-note--bad">
            Cannot reach the detection engine. Start the backend and reload.
          </div>
        )}

        {data?.error && (
          <div className="inc-note inc-note--bad">
            {data.error}{data.detail ? ` (${data.detail})` : ""}
          </div>
        )}

        {/* ------------------------------------------------- the numbers */}
        <section className="inc-stats" aria-label="Alert reduction">
          <div className="inc-stat">
            <span className="inc-stat-v">{summary.alerts ?? 0}</span>
            <span className="inc-stat-k">alerts raised</span>
          </div>
          <div className="inc-arrow" aria-hidden="true">→</div>
          <div className="inc-stat">
            <span className="inc-stat-v">{summary.incidents ?? 0}</span>
            <span className="inc-stat-k">incidents to review</span>
          </div>
          <div className="inc-stat inc-stat--win">
            <span className="inc-stat-v">{Math.round(summary.reduction_percent ?? 0)}%</span>
            <span className="inc-stat-k">fewer items for the analyst</span>
          </div>
        </section>

        <p className="inc-foot">
          How much grouping helps depends on the data. Alerts from many
          unrelated attackers stay separate; one attacker working through
          several steps collapses into a single incident.
          {summary.skipped_alerts_without_time > 0 &&
            ` ${summary.skipped_alerts_without_time} alert(s) had no time and were left out.`}
        </p>

        {/* ------------------------------------------------------ list */}
        {loading && !data ? (
          <div className="inc-empty">Loading incidents…</div>
        ) : incidents.length === 0 && !offline ? (
          <div className="inc-empty">
            <b>No incidents yet.</b>
            Upload logs, then press <b>Run Detection</b> on the Dashboard.
          </div>
        ) : (
          <ul className={`inc-list${loading ? " is-loading" : ""}`}>
            {incidents.map((inc) => {
              const open = openId === inc.id;
              const level = LEVEL_ORDER[inc.level] !== undefined ? inc.level : "low";
              const first = inc.first_seen;
              const last = inc.last_seen;
              const timeline = Array.isArray(inc.timeline) ? inc.timeline : [];
              const count = inc.alert_count ?? timeline.length;

              return (
                <li key={inc.id} className={`inc-card inc-card--${level}${open ? " is-open" : ""}`}>
                  <button
                    type="button"
                    className="inc-head"
                    aria-expanded={open}
                    onClick={() => setOpenId(open ? null : inc.id)}
                  >
                    <span className={`inc-badge inc-badge--${level}`}>{LEVEL_LABEL[level]}</span>

                    <span className="inc-main">
                      <span className="inc-name">{inc.title}</span>
                      <span className="inc-meta">
                        {when(first)}
                        {last && last !== first
                          ? ` → ${sameDay(first, last) ? clockOnly(last) : when(last)}`
                          : ""}
                        {" · "}{span(inc.duration_seconds)}
                        {" · "}{count} alert{count === 1 ? "" : "s"}
                      </span>
                      <span className="inc-tags">
                        {(inc.ips || []).map((ip) => (
                          <span key={`ip-${ip}`} className="inc-tag inc-tag--ip">{ip}</span>
                        ))}
                        {(inc.users || []).map((u) => (
                          <span key={`u-${u}`} className="inc-tag">account {u}</span>
                        ))}
                      </span>
                    </span>

                    <span className="inc-risk">
                      <b>{inc.risk}</b>
                      <small>risk</small>
                    </span>
                    <span className="inc-caret" aria-hidden="true">▾</span>
                  </button>

                  {open && (
                    <div className="inc-body">
                      {inc.risk_explanation && (
                        <p className="inc-why">
                          <span>Why this risk:</span> {inc.risk_explanation}
                        </p>
                      )}
                      <ol className="inc-timeline">
                        {timeline.map((step, i) => {
                          const [main, ...extra] = String(step.reason || "").split(" | ");
                          return (
                            <li key={i} className="inc-step">
                              <span className="inc-step-t">{when(step.ts)}</span>
                              <span className="inc-step-d">{step.detector}</span>
                              <span className="inc-step-r">
                                {main}
                                {extra.length > 0 && (
                                  <small>{extra.join(" · ")}</small>
                                )}
                              </span>
                            </li>
                          );
                        })}
                      </ol>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </main>
    </>
  );
}
