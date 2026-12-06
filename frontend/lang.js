// Bangla / English toggle for the Live page. Drop into frontend/app/live/.
// Backend adds title_bn, explain_bn, action_bn to every alert (bangla_templates.py).
// Bangla text is a DRAFT until a native speaker reviews it - alert.bn_reviewed shows the state.
"use client";

import { useEffect, useState } from "react";

const KEY = "sentinel_lang";

export function useLang() {
  const [lang, setLang] = useState("en");

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(KEY);
      if (saved === "bn" || saved === "en") setLang(saved);
    } catch (_) {
      /* storage can be blocked; default to English */
    }
  }, []);

  const change = (next) => {
    setLang(next);
    try {
      window.localStorage.setItem(KEY, next);
    } catch (_) {}
  };

  return [lang, change];
}

// pick(alert, "title", lang) -> Bangla text if asked for AND present, else the English field.
// English fallbacks: title -> attack_type, explain -> evidence (a string), action -> alert.action.
export function pick(alert, field, lang) {
  if (lang === "bn" && alert[`${field}_bn`]) return alert[`${field}_bn`];
  if (field === "title") return alert.attack_type;
  if (field === "action") return alert.action || alert.recommendation || "";
  if (field === "explain") {
    const ev = alert.evidence;
    return typeof ev === "string" ? ev : ev ? JSON.stringify(ev) : "";
  }
  return "";
}

export function LangToggle({ lang, onChange }) {
  return (
    <div className="lang-toggle" role="group" aria-label="Language">
      <button type="button" className={lang === "en" ? "active" : ""} aria-pressed={lang === "en"}
        onClick={() => onChange("en")}>EN</button>
      <button type="button" className={lang === "bn" ? "active" : ""} aria-pressed={lang === "bn"}
        onClick={() => onChange("bn")}>বাংলা</button>
    </div>
  );
}

// Small badge to show while the Bangla text is still a draft.
export function DraftBadge({ alert, lang }) {
  if (lang !== "bn" || alert.bn_reviewed) return null;
  return <span className="bn-draft">খসড়া / draft</span>;
}
