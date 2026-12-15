"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export default function NavBar() {
  const router = useRouter();
  const pathname = usePathname();

  // Show the Admin button only to administrators. This is only about what to
  // SHOW: the server checks the role again on every /admin request, so hiding
  // or un-hiding this button cannot give anyone admin power.
  const [isAdmin, setIsAdmin] = useState(false);
  useEffect(() => {
    const token = localStorage.getItem("token");
    if (!token) return;
    fetch(`${API}/auth/me`, { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => (res.ok ? res.json() : null))
      .then((me) => setIsAdmin(Boolean(me && me.role === "admin")))
      .catch(() => setIsAdmin(false));
  }, []);

  function logout() {
    localStorage.removeItem("token");
    router.push("/");
  }

  return (
    <nav className="nav">
      <div className="navbrand" onClick={() => router.push("/dashboard")}>
        <span className="m">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="#04121a" strokeWidth="2.4">
            <path d="M12 2 4 5v6c0 5 3.5 8 8 11 4.5-3 8-6 8-11V5l-8-3Z" />
          </svg>
        </span>
        SentinelAI
      </div>

      <div className="navlinks">
        <button
          className={`navlink ${pathname === "/dashboard" ? "on" : ""}`}
          onClick={() => router.push("/dashboard")}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <rect x="3" y="3" width="7" height="9" rx="1.5" />
            <rect x="14" y="3" width="7" height="5" rx="1.5" />
            <rect x="14" y="12" width="7" height="9" rx="1.5" />
            <rect x="3" y="16" width="7" height="5" rx="1.5" />
          </svg>
          Dashboard
        </button>

        <button
          className={`navlink ${pathname === "/upload" ? "on" : ""}`}
          onClick={() => router.push("/upload")}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M12 16V4m0 0 4 4m-4-4-4 4" />
            <path d="M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
          </svg>
          Upload logs
        </button>
        <button
          className={`navlink ${pathname === "/live" ? "on" : ""}`}
          onClick={() => router.push("/live")}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M3 12h4l3-8 4 16 3-8h4" />
          </svg>
                  Live
        </button>

        <button
          className={`navlink ${pathname === "/incidents" ? "on" : ""}`}
          onClick={() => router.push("/incidents")}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="m12 3 9 5-9 5-9-5 9-5Z" />
            <path d="m3 13 9 5 9-5" />
          </svg>
          Incidents
        </button>

        <button
          className={`navlink ${pathname === "/integrity" ? "on" : ""}`}
          onClick={() => router.push("/integrity")}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7L12 5" />
            <path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7L12 19" />
          </svg>
          Integrity
        </button>

        {isAdmin && (
          <button
            className={`navlink ${pathname === "/admin" ? "on" : ""}`}
            onClick={() => router.push("/admin")}
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
              <circle cx="9" cy="8" r="3.5" />
              <path d="M2.5 20a6.5 6.5 0 0 1 13 0" />
              <path d="M19 8v6M16 11h6" />
            </svg>
            Admin
          </button>
        )}
      </div>

      <div className="navright">
        <span className="navstatus"><span className="dot" />System online</span>
        <button className="navlink" onClick={logout}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
            <path d="m16 17 5-5-5-5M21 12H9" />
          </svg>
          Log out
        </button>
      </div>
    </nav>
  );
}