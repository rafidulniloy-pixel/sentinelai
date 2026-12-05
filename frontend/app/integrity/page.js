"use client";
// SentinelAI — Evidence Integrity
//
// "use client" MUST stay on line 1, above every comment. Move it below a
// comment and Next.js treats this as a server component, which fails with
//   Element type is invalid... but got: object
//
// Reads the hash chain from the backend and lets you verify it, record new
// alerts into it, and publish a seal.

import { useCallback, useEffect, useState } from "react";
import NavBar from "../NavBar";
import "./integrity.css";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

// Every /integrity endpoint needs the login token. This helper adds it to
// each request. With no token, or a rejected one (401/403), it sends the user
// back to the login page and returns a promise that never settles, so the
// code that called it simply stops instead of showing a false "offline" error.
function authFetch(path, options = {}) {
  const token = typeof window !== "undefined" ? localStorage.getItem("token") : null;
  if (!token) {
    window.location.href = "/";
    return new Promise(() => {});
  }
  return fetch(`${API}${path}`, {
    ...options,
    headers: { ...(options.headers || {}), Authorization: `Bearer ${token}` },
  }).then((res) => {
    if (res.status === 401 || res.status === 403) {
      localStorage.removeItem("token");
      window.location.href = "/";
      return new Promise(() => {});
    }
    return res;
  });
}

// How long each node takes to light up during the sweep. Keep in step with
// the 55ms in integrity.css, or the animation and the counter drift apart.
const STEP_MS = 55;
const SWEEP_TAIL_MS = 550;
const SWEEP_MAX_MS = 2200;

function clock(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return "—";
  return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
}

function longDate(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d)) return "";
  return d.toLocaleDateString("en-GB", {
    day: "numeric", month: "long", year: "numeric",
  });
}

const WAX = (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none"
       stroke="currentColor" strokeWidth="2" aria-hidden="true">
    <circle cx="12" cy="12" r="7" />
    <path d="M12 8v8M8.5 10.5h7" />
  </svg>
);

export default function IntegrityPage() {
  const [status, setStatus] = useState(null);
  const [entries, setEntries] = useState([]);
  const [phase, setPhase] = useState("idle");   // idle | checking | ok | bad
  const [busy, setBusy] = useState(false);
  const [counter, setCounter] = useState(0);
  const [note, setNote] = useState(null);       // { text, bad }
  const [offline, setOffline] = useState(false);

  /* ------------------------------------------------------------ loading */

  const load = useCallback(async () => {
    try {
      const [s, e] = await Promise.all([
        authFetch("/integrity/status").then((r) => r.json()),
        authFetch("/integrity/entries?limit=25").then((r) => r.json()),
      ]);
      setStatus(s);
      setEntries(e.entries || []);
      setPhase(s.total_entries === 0 ? "idle" : s.ok ? "ok" : "bad");
      setOffline(false);
      return s;
    } catch (err) {
      setOffline(true);
      return null;
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  /* ------------------------------------------------------------ actions */

  // Verify walks the chain on the server, but we hold the result back until
  // the sweep finishes so you can watch the check travel down the records.
  async function verify() {
    if (busy) return;
    setBusy(true);
    setNote(null);
    setPhase("checking");
    setCounter(0);

    const total = status?.total_entries || entries.length || 1;
    const shown = Math.max(entries.length, 1);
    const sweep = Math.min(shown * STEP_MS + SWEEP_TAIL_MS, SWEEP_MAX_MS);

    // count up while the sweep runs
    const tickEvery = Math.max(16, Math.floor(sweep / Math.max(total, 1)));
    let seen = 0;
    const ticker = setInterval(() => {
      seen += 1;
      setCounter(Math.min(seen, total));
      if (seen >= total) clearInterval(ticker);
    }, tickEvery);

    const started = Date.now();
    let result = null;
    try {
      result = await authFetch("/integrity/verify", { method: "POST" })
        .then((r) => r.json());
    } catch (err) {
      clearInterval(ticker);
      setOffline(true);
      setPhase(status?.ok ? "ok" : "idle");
      setBusy(false);
      return;
    }

    const wait = Math.max(0, sweep - (Date.now() - started));
    setTimeout(async () => {
      clearInterval(ticker);
      setCounter(total);
      await load();
      setPhase(result.ok ? "ok" : "bad");
      setBusy(false);
    }, wait);
  }

  async function syncAlerts() {
    if (busy) return;
    setBusy(true);
    setNote(null);
    try {
      const r = await authFetch("/integrity/sync", { method: "POST" })
        .then((x) => x.json());
      await load();
      setNote({
        text: r.added
          ? `${r.added} new alert${r.added === 1 ? "" : "s"} added to the chain.`
          : "Every alert is already in the chain.",
        bad: false,
      });
    } catch (err) {
      setOffline(true);
    }
    setBusy(false);
  }

  async function publishSeal() {
    if (busy) return;
    setBusy(true);
    setNote(null);
    try {
      const res = await authFetch("/integrity/seal", { method: "POST" });
      const r = await res.json();
      if (!res.ok) {
        setNote({ text: r.detail || "Could not publish a seal.", bad: true });
      } else {
        await load();
        setNote({
          text: `Seal ${r.seal} published over ${r.entries_covered} records. Save it somewhere outside this system.`,
          bad: false,
        });
      }
    } catch (err) {
      setOffline(true);
    }
    setBusy(false);
  }

  /* ------------------------------------------------------------ derived */

  const total = status?.total_entries ?? 0;
  const brokenSeq = status?.broken_at?.seq ?? null;

  // entries arrive newest first, so the break sits this far down the spine
  const breakIndex = brokenSeq == null
    ? -1
    : entries.findIndex((e) => e.seq === brokenSeq);

  const breakAt = breakIndex < 0 || entries.length === 0
    ? "40%"
    : `${Math.round(((breakIndex + 0.5) / entries.length) * 100)}%`;

  function recClass(e, i) {
    let c = "ig-rec";
    if (e.event_type === "seal") c += " ig-rec--seal";
    if (brokenSeq != null) {
      if (e.seq === brokenSeq) c += " ig-rec--severed";
      else if (breakIndex >= 0 && i > breakIndex) c += " ig-rec--doubt";
      else if (phase === "ok" || phase === "bad") c += " ig-rec--checked";
    } else if (phase === "ok") {
      c += " ig-rec--checked";
    }
    return c;
  }

  const verdictClass =
    phase === "ok" ? "ig-verdict--ok"
    : phase === "bad" ? "ig-verdict--bad"
    : "ig-verdict--idle";

  /* ------------------------------------------------------------- render */

  return (
    <>
      <NavBar />
      <main className="ig">
        <header className="ig-top">
          <div>
            <h1 className="ig-title">Evidence integrity</h1>
            <p className="ig-lede">
              Each record carries a fingerprint of the one before it. Change or
              delete any record and every record after it stops matching.
            </p>
          </div>

          <div className="ig-tools">
            <button type="button" className="ig-btn" onClick={syncAlerts} disabled={busy}>
              Record new alerts
            </button>
            <button type="button" className="ig-btn" onClick={publishSeal} disabled={busy}>
              Publish seal
            </button>
            <button type="button" className="ig-btn ig-btn--go" onClick={verify} disabled={busy}>
              {phase === "checking" ? "Checking…" : "Verify chain"}
            </button>
          </div>
        </header>

        {offline && (
          <div className="ig-note ig-note--bad">
            Cannot reach the detection engine. Start the backend and reload.
          </div>
        )}

        {note && (
          <div className={`ig-note${note.bad ? " ig-note--bad" : ""}`}>{note.text}</div>
        )}

        {/* ---------------------------------------------------- verdict */}
        <section className={`ig-verdict ${verdictClass}`}>
          {phase === "checking" ? (
            <h2 className="ig-word">
              <span className="ig-counting">{counter}</span> / {total}
              <small>
                Recomputing each fingerprint and checking it against the record
                before it.
              </small>
            </h2>
          ) : phase === "ok" ? (
            <h2 className="ig-word">
              Intact
              <small>
                All <b>{total}</b> records are chained in order and unchanged
                since they were written. Nothing has been edited or removed.
              </small>
            </h2>
          ) : phase === "bad" ? (
            <h2 className="ig-word">
              Broken
              <small>
                The chain fails at record <b>#{brokenSeq}</b>. Everything
                written before that point can no longer be trusted.
              </small>
            </h2>
          ) : (
            <h2 className="ig-word">
              Empty
              <small>
                No records are chained yet. Press <b>Record new alerts</b> to
                protect the alerts you already have.
              </small>
            </h2>
          )}

          <div className="ig-readout">
            <div className="ig-cell">
              <span className="ig-cell-v">{total}</span>
              <span className="ig-cell-k">records in chain</span>
            </div>
            <div className="ig-cell">
              <span className="ig-cell-v">{status?.alerts_recorded ?? 0}</span>
              <span className="ig-cell-k">alerts protected</span>
            </div>
            <div className="ig-cell">
              <span className="ig-cell-v">
                {status?.head_hash ? status.head_hash.slice(0, 8) : "—"}
              </span>
              <span className="ig-cell-k">chain head</span>
            </div>
            <div className="ig-cell">
              <span className="ig-cell-v">{clock(status?.checked_at)}</span>
              <span className="ig-cell-k">last verified</span>
            </div>
          </div>

          {phase === "bad" && status?.broken_at && (
            <div className="ig-break">
              <div className="ig-break-h">
                Record #{status.broken_at.seq} does not match its fingerprint
              </div>
              <p>
                <code>{status.broken_at.summary}</code>
                {status.broken_at.created_at && ` — written ${longDate(status.broken_at.created_at)} at ${clock(status.broken_at.created_at)}`}
              </p>
              <p>{status.reason}. Compare the chain head against your last
                published seal to find out how much was rewritten.</p>
            </div>
          )}
        </section>

        {/* ------------------------------------------------------- seal */}
        {status?.last_seal ? (
          <div className="ig-seal">
            <span className="ig-seal-wax">{WAX}</span>
            <div className="ig-seal-main">
              <div className="ig-seal-v">{status.last_seal.seal}</div>
              <div className="ig-seal-sub">
                Published {longDate(status.last_seal.created_at)}, covering{" "}
                {status.last_seal.entries_covered} records
              </div>
            </div>
            <p className="ig-seal-why">
              <b>Keep this code somewhere else.</b> The chain proves the records
              agree with each other. The seal proves they are the original
              records, because an attacker who rebuilds the database cannot
              reach a code you already emailed or printed.
            </p>
          </div>
        ) : total > 0 ? (
          <div className="ig-seal">
            <span className="ig-seal-wax">{WAX}</span>
            <div className="ig-seal-main">
              <div className="ig-seal-v">No seal yet</div>
              <div className="ig-seal-sub">
                Press Publish seal to lock in the current chain
              </div>
            </div>
            <p className="ig-seal-why">
              <b>A seal is the chain head, published outside this system.</b> On
              its own the chain only proves the records agree with each other. A
              seal you have already sent somewhere else proves they are the
              original records.
            </p>
          </div>
        ) : null}

        {/* ------------------------------------------------------ chain */}
        <div className="ig-chain-head">
          The chain <span>newest first</span>
        </div>

        {entries.length === 0 ? (
          <div className="ig-blank">
            <p>Nothing is chained yet.</p>
            <span>
              Your alerts exist but are not protected. Press Record new alerts to
              write them into the ledger.
            </span>
          </div>
        ) : (
          <div
            className={
              "ig-chain" +
              (phase === "checking" ? " ig-chain--checking" : "") +
              (phase === "bad" && breakIndex >= 0 ? " ig-chain--bad" : "")
            }
            style={{ "--break-at": breakAt }}
          >
            {entries.map((e, i) => (
              <div key={e.seq} className={recClass(e, i)} style={{ "--i": i }}>
                <div className="ig-rec-line">
                  <span className="ig-seq">#{e.seq}</span>
                  {e.event_type === "seal" && (
                    <span className="ig-tag ig-tag--seal">seal</span>
                  )}
                  {e.event_type === "detection_run" && (
                    <span className="ig-tag ig-tag--run">detection run</span>
                  )}
                  <span className="ig-what">{e.summary}</span>
                  <span className="ig-when">{clock(e.created_at)}</span>
                </div>
                <div className="ig-link">
                  <b>{e.prev_hash}</b>
                  <em>&rarr;</em>
                  <i>{e.hash}</i>
                </div>
              </div>
            ))}

            <div className="ig-genesis">genesis &nbsp; 0000000000000000</div>
          </div>
        )}
      </main>
    </>
  );
}