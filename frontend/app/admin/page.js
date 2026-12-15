"use client";
// SentinelAI — Admin
//
// "use client" MUST stay on line 1, above every comment. Move it below a
// comment and Next.js treats this as a server component, which fails.
//
// Who may use this SentinelAI installation. An administrator can:
//   * create an account for a colleague (self-registration is closed),
//   * make someone an administrator or an analyst,
//   * disable an account (their open sessions end at once) or enable it,
//   * set a new password for a colleague who forgot theirs,
//   * see a record of every admin action, including refused attempts.
//
// Security notes:
//   * The real protection is on the SERVER (backend/admin.py checks the
//     role on every request). This page only decides what to show. An
//     analyst who opens /admin directly sees "Administrators only" and the
//     server refuses every admin request with 403.
//   * Names and emails are shown inside {...}, which React escapes, so a
//     name like <script> is shown as text, never run. Do not switch any of
//     it to dangerouslySetInnerHTML.
//   * Passwords are never shown again after they are set and never stored
//     in the browser.

import { useCallback, useEffect, useState } from "react";
import NavBar from "../NavBar";
import "./admin.css";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

const ACTION_LABEL = {
  create_user: "created account",
  change_role: "changed role",
  disable_user: "disabled account",
  enable_user: "enabled account",
  reset_password: "reset password",
  promote_to_admin: "made administrator",
  admin_access_denied: "was refused access to Admin",
};

// Sends a request with the login token. A missing or rejected token (401)
// means the session is over: go to the login page. 403 is returned to the
// caller, because here it means "you are not an administrator".
async function api(path, options = {}) {
  const token = typeof window !== "undefined" ? localStorage.getItem("token") : null;
  if (!token) {
    window.location.href = "/";
    return new Promise(() => {});
  }
  const res = await fetch(`${API}${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
    },
  });
  if (res.status === 401) {
    localStorage.removeItem("token");
    window.location.href = "/";
    return new Promise(() => {});
  }
  return res;
}

// FastAPI sends a plain message as a string and form problems as a list.
async function errorText(res, fallback) {
  try {
    const data = await res.json();
    if (typeof data.detail === "string") return data.detail;
    if (Array.isArray(data.detail) && data.detail[0]) {
      return String(data.detail[0].msg || fallback).replace(/^Value error, /, "");
    }
  } catch {
    /* not JSON */
  }
  return fallback;
}

// A strong random password made in the browser (Web Crypto, not Math.random).
// Letters that look alike (0/O, 1/l/I) are left out so it is easy to read out.
function makePassword(length = 16) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*?";
  const out = [];
  const buf = new Uint32Array(1);
  while (out.length < length) {
    crypto.getRandomValues(buf);
    // Skip values that would make some characters more likely than others.
    if (buf[0] >= Math.floor(0x100000000 / chars.length) * chars.length) continue;
    out.push(chars[buf[0] % chars.length]);
  }
  return out.join("");
}

function passwordProblem(pw) {
  if (pw.length < 8) return "Password must be at least 8 characters.";
  if (new TextEncoder().encode(pw).length > 72) {
    return "Password is too long: at most 72 bytes (about 72 English or 24 Bangla letters).";
  }
  return null;
}

function when(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

export default function AdminPage() {
  const [me, setMe] = useState(null);
  const [allowed, setAllowed] = useState(null);   // null = checking
  const [users, setUsers] = useState([]);
  const [audit, setAudit] = useState([]);
  const [offline, setOffline] = useState(false);
  const [notice, setNotice] = useState(null);     // { type: "ok" | "err", text }
  const [busyId, setBusyId] = useState(null);
  const [confirmId, setConfirmId] = useState(null);
  const [resetId, setResetId] = useState(null);
  const [resetPw, setResetPw] = useState("");

  // New-account form
  const [form, setForm] = useState({ full_name: "", email: "", role: "analyst", password: "" });
  const [showPw, setShowPw] = useState(false);
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    try {
      const meRes = await api("/auth/me");
      const meData = await meRes.json();
      setMe(meData);
      if (meData.role !== "admin") {
        setAllowed(false);
        return;
      }
      const [uRes, aRes] = await Promise.all([api("/admin/users"), api("/admin/audit?limit=50")]);
      if (uRes.status === 403 || aRes.status === 403) {
        setAllowed(false);
        return;
      }
      setUsers(await uRes.json());
      setAudit(await aRes.json());
      setAllowed(true);
      setOffline(false);
    } catch {
      setOffline(true);
    }
  }, []);

  // First load. The data arrives asynchronously, after the page has drawn.
  useEffect(() => {
    let alive = true;
    Promise.resolve().then(() => { if (alive) load(); });
    return () => { alive = false; };
  }, [load]);

  function say(type, text) {
    setNotice({ type, text });
  }

  async function createUser(e) {
    e.preventDefault();
    setNotice(null);
    if (!form.full_name.trim() || !form.email.trim()) {
      say("err", "Please fill in the name and email.");
      return;
    }
    const problem = passwordProblem(form.password);
    if (problem) {
      say("err", problem);
      return;
    }
    setCreating(true);
    try {
      const res = await api("/admin/users", { method: "POST", body: JSON.stringify(form) });
      if (!res.ok) {
        say("err", await errorText(res, "Could not create the account."));
        return;
      }
      const made = await res.json();
      say("ok", `Account created for ${made.email} (${made.role}). Give them the password in person, not by email or chat.`);
      setForm({ full_name: "", email: "", role: "analyst", password: "" });
      setShowPw(false);
      await load();
    } catch {
      say("err", "Cannot reach the server. Is the backend running?");
    } finally {
      setCreating(false);
    }
  }

  async function change(user, patch, doneText) {
    setNotice(null);
    setBusyId(user.id);
    try {
      const res = await api(`/admin/users/${user.id}`, { method: "PATCH", body: JSON.stringify(patch) });
      if (!res.ok) {
        say("err", await errorText(res, "The change was refused."));
        return;
      }
      say("ok", doneText);
      await load();
    } catch {
      say("err", "Cannot reach the server. Is the backend running?");
    } finally {
      setBusyId(null);
      setConfirmId(null);
    }
  }

  async function resetPassword(user) {
    setNotice(null);
    const problem = passwordProblem(resetPw);
    if (problem) {
      say("err", problem);
      return;
    }
    setBusyId(user.id);
    try {
      const res = await api(`/admin/users/${user.id}/reset-password`, {
        method: "POST",
        body: JSON.stringify({ new_password: resetPw }),
      });
      if (!res.ok) {
        say("err", await errorText(res, "The password was not changed."));
        return;
      }
      say("ok", `New password set for ${user.email}. They have been signed out everywhere.`);
      setResetId(null);
      setResetPw("");
      await load();   // if you reset your own password, this sends you to login
    } catch {
      say("err", "Cannot reach the server. Is the backend running?");
    } finally {
      setBusyId(null);
    }
  }

  const admins = users.filter((u) => u.role === "admin" && u.is_active).length;
  const analysts = users.filter((u) => u.role !== "admin" && u.is_active).length;
  const disabled = users.filter((u) => !u.is_active).length;

  return (
    <>
      <NavBar />
      <main className="adm">
        <header className="adm-top">
          <div>
            <h1 className="adm-title">Admin</h1>
            <p className="adm-lede">
              Decide who can use this SentinelAI. Self-registration is closed:
              only an administrator can create accounts. Every change here is
              recorded below.
            </p>
          </div>
          {me && (
            <div className="adm-me">
              Signed in as <b>{me.email}</b>
              <span className={`adm-role adm-role--${me.role === "admin" ? "admin" : "analyst"}`}>
                {me.role === "admin" ? "Administrator" : "Analyst"}
              </span>
            </div>
          )}
        </header>

        {offline && (
          <div className="adm-note adm-note--err">
            Cannot reach the backend. Start it and reload this page.
          </div>
        )}

        {allowed === null && !offline && <div className="adm-empty">Checking your access…</div>}

        {allowed === false && (
          <div className="adm-locked">
            <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
              <rect x="4" y="11" width="16" height="10" rx="2" />
              <path d="M8 11V7a4 4 0 0 1 8 0v4" />
            </svg>
            <b>Administrators only</b>
            <span>
              Your account is an analyst account. The server refused access to
              this page, and the attempt was recorded. Ask an administrator if
              you need a change.
            </span>
          </div>
        )}

        {allowed && (
          <>
            {notice && (
              <div className={`adm-note adm-note--${notice.type}`} role="status">
                {notice.text}
              </div>
            )}

            <section className="adm-stats" aria-label="Accounts">
              <div className="adm-stat"><span className="adm-stat-v">{users.length}</span><span className="adm-stat-k">accounts</span></div>
              <div className="adm-stat"><span className="adm-stat-v">{admins}</span><span className="adm-stat-k">administrators</span></div>
              <div className="adm-stat"><span className="adm-stat-v">{analysts}</span><span className="adm-stat-k">analysts</span></div>
              <div className="adm-stat"><span className="adm-stat-v">{disabled}</span><span className="adm-stat-k">disabled</span></div>
            </section>

            {/* ------------------------------------------- new account */}
            <section className="adm-panel">
              <h2 className="adm-h2">Add a colleague</h2>
              <form className="adm-form" onSubmit={createUser}>
                <label className="adm-field">
                  <span>Full name</span>
                  <input
                    type="text"
                    maxLength={100}
                    value={form.full_name}
                    onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                    placeholder="Colleague's name"
                    required
                  />
                </label>
                <label className="adm-field">
                  <span>Email</span>
                  <input
                    type="email"
                    value={form.email}
                    onChange={(e) => setForm({ ...form, email: e.target.value })}
                    placeholder="name@company.com"
                    required
                  />
                </label>
                <label className="adm-field">
                  <span>Role</span>
                  <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                    <option value="analyst">Analyst — uses SentinelAI</option>
                    <option value="admin">Administrator — also manages accounts</option>
                  </select>
                </label>
                <label className="adm-field adm-field--pw">
                  <span>First password</span>
                  <div className="adm-pw">
                    <input
                      type={showPw ? "text" : "password"}
                      value={form.password}
                      onChange={(e) => setForm({ ...form, password: e.target.value })}
                      placeholder="At least 8 characters"
                      autoComplete="new-password"
                      required
                    />
                    <button type="button" className="adm-btn adm-btn--ghost" onClick={() => setShowPw(!showPw)}>
                      {showPw ? "Hide" : "Show"}
                    </button>
                    <button
                      type="button"
                      className="adm-btn adm-btn--ghost"
                      onClick={() => { setForm({ ...form, password: makePassword() }); setShowPw(true); }}
                    >
                      Generate
                    </button>
                  </div>
                </label>
                <button className="adm-btn adm-btn--main" type="submit" disabled={creating}>
                  {creating ? "Creating…" : "Create account"}
                </button>
              </form>
            </section>

            {/* ---------------------------------------------- accounts */}
            <section className="adm-panel">
              <h2 className="adm-h2">Accounts</h2>
              <div className="adm-tablewrap">
                <table className="adm-table">
                  <thead>
                    <tr>
                      <th>Person</th>
                      <th>Role</th>
                      <th>Status</th>
                      <th>Created</th>
                      <th aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((u) => {
                      const isMe = me && u.id === me.id;
                      const busy = busyId === u.id;
                      const isAdmin = u.role === "admin";
                      return (
                        <tr key={u.id} className={u.is_active ? "" : "is-off"}>
                          <td>
                            <span className="adm-name">{u.full_name}{isMe && <em> (you)</em>}</span>
                            <span className="adm-email">{u.email}</span>
                          </td>
                          <td>
                            <span className={`adm-role adm-role--${isAdmin ? "admin" : "analyst"}`}>
                              {isAdmin ? "Administrator" : "Analyst"}
                            </span>
                          </td>
                          <td>
                            <span className={`adm-state ${u.is_active ? "on" : "off"}`}>
                              {u.is_active ? "Active" : "Disabled"}
                            </span>
                          </td>
                          <td className="adm-when">{when(u.created_at)}</td>
                          <td className="adm-actions">
                            {resetId === u.id ? (
                              <span className="adm-reset">
                                <input
                                  type="text"
                                  value={resetPw}
                                  onChange={(e) => setResetPw(e.target.value)}
                                  placeholder="New password"
                                  autoComplete="new-password"
                                  aria-label={`New password for ${u.email}`}
                                />
                                <button type="button" className="adm-btn adm-btn--ghost" onClick={() => setResetPw(makePassword())}>Generate</button>
                                <button type="button" className="adm-btn adm-btn--main" disabled={busy} onClick={() => resetPassword(u)}>Save</button>
                                <button type="button" className="adm-btn adm-btn--ghost" onClick={() => { setResetId(null); setResetPw(""); }}>Cancel</button>
                              </span>
                            ) : (
                              <>
                                <button
                                  type="button"
                                  className="adm-btn adm-btn--ghost"
                                  disabled={busy || isMe || !u.is_active}
                                  title={isMe ? "You cannot change your own role" : ""}
                                  onClick={() => change(
                                    u,
                                    { role: isAdmin ? "analyst" : "admin" },
                                    `${u.email} is now ${isAdmin ? "an analyst" : "an administrator"}.`,
                                  )}
                                >
                                  {isAdmin ? "Make analyst" : "Make admin"}
                                </button>
                                <button
                                  type="button"
                                  className="adm-btn adm-btn--ghost"
                                  disabled={busy}
                                  onClick={() => { setResetId(u.id); setResetPw(""); setConfirmId(null); }}
                                >
                                  Reset password
                                </button>
                                {u.is_active ? (
                                  confirmId === u.id ? (
                                    <button
                                      type="button"
                                      className="adm-btn adm-btn--danger"
                                      disabled={busy}
                                      onClick={() => change(u, { is_active: false }, `${u.email} is disabled and signed out.`)}
                                    >
                                      Confirm disable
                                    </button>
                                  ) : (
                                    <button
                                      type="button"
                                      className="adm-btn adm-btn--ghost adm-btn--warn"
                                      disabled={busy || isMe}
                                      title={isMe ? "You cannot disable your own account" : ""}
                                      onClick={() => setConfirmId(u.id)}
                                    >
                                      Disable
                                    </button>
                                  )
                                ) : (
                                  <button
                                    type="button"
                                    className="adm-btn adm-btn--ghost"
                                    disabled={busy}
                                    onClick={() => change(u, { is_active: true }, `${u.email} can sign in again.`)}
                                  >
                                    Enable
                                  </button>
                                )}
                              </>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <p className="adm-foot">
                Accounts are disabled, never deleted, so the activity record
                stays complete. You cannot disable or demote yourself, and the
                last administrator can never be removed.
              </p>
            </section>

            {/* ---------------------------------------------- activity */}
            <section className="adm-panel">
              <h2 className="adm-h2">Recent admin activity</h2>
              {audit.length === 0 ? (
                <div className="adm-empty">Nothing recorded yet.</div>
              ) : (
                <ol className="adm-log">
                  {audit.map((a) => (
                    <li key={a.id} className={a.action === "admin_access_denied" ? "is-denied" : ""}>
                      <span className="adm-log-t">{when(a.at)}</span>
                      <span className="adm-log-m">
                        <b>{a.actor_email}</b> {ACTION_LABEL[a.action] || a.action}
                        {a.target_email ? <> · <b>{a.target_email}</b></> : null}
                        {a.detail && <small>{a.detail}</small>}
                      </span>
                    </li>
                  ))}
                </ol>
              )}
            </section>
          </>
        )}
      </main>
    </>
  );
}
