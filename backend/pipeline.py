"""
pipeline.py - the ONE object live.py talks to. It connects the team's modules
(ingest_guard, data_theft, ai_fusion, bangla_templates, incidents, live_store)
without touching the 7 detection rules.

    request side   screen()         ingest_guard.check -> (good, rejected)
                   observe()        remembers recent events, runs data_theft
    alert side     process_alert()  ai_fusion -> bangla -> incidents -> DB queue
    ops            tick(), run_background(), status(), reset()

Every add-on step on the alert side is wrapped: if one fails the alert still
goes out and `addon_errors` goes up (visible in GET /ingest/status).
"""

import asyncio
import logging
import time
from collections import Counter, deque
from datetime import datetime, timedelta, timezone

from ai_fusion import score_alert
from bangla_templates import localise_alert
from data_theft import DataTheftDetector
from incidents import IncidentTracker
from ingest_guard import TIME_FMT, IngestGuard
from live_store import risk_band

log = logging.getLogger("sentinel.pipeline")


class LivePipeline:
    def __init__(self, guard=None, model_fn=None, store=None, tracker=None, theft=None,
                 emitter=None, probe=None, window_minutes=60, retain_incidents=timedelta(hours=24)):
        self.guard = guard or IngestGuard()
        self.model_fn = model_fn          # model_fn(features) -> (score 0-100, [driver names]) or None
        self.store = store                # live_store.AlertStore or None
        self.tracker = tracker or IncidentTracker()
        self.theft = theft or DataTheftDetector()
        self.emitter = emitter            # fn(alert): hand a data-theft alert to live.py's broadcast
        self.probe = probe                # fn() -> {"running":bool,"ws_clients":int,"queue_size":int|None}
        self.window_minutes = window_minutes
        self.retain_incidents = retain_incidents
        self._win = deque(maxlen=200_000)  # (event datetime, event) of accepted events, for AI features
        self._latest = None
        self._fusion = {}                  # alert id -> {"rule","fused","ai"}
        self._started = time.time()
        self._batch_t0 = time.perf_counter()
        self.rejects = Counter()
        self.last_event_at = None
        self.counters = dict(received=0, accepted=0, rejected=0, processed=0, alerts=0,
                             theft_alerts=0, addon_errors=0)

    # -- request side ---------------------------------------------------------
    def screen(self, events, key):
        """Run the guard. Raises fastapi.HTTPException (401/413/422/429/503) like the guard does."""
        self._batch_t0 = time.perf_counter()
        self.counters["received"] += len(events) if isinstance(events, list) else 0
        good, rejected = self.guard.check(key, events)
        self.counters["accepted"] += len(good)
        self.counters["rejected"] += len(rejected)
        for r in rejected:
            self.rejects[r["reason"]] += 1
        if good:
            self.last_event_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        return good, rejected

    def observe(self, good):
        """Call with the accepted events (before or after the engine). Returns data-theft alerts."""
        self._remember(good)
        out = []
        for ev in good:
            try:
                alert = self.theft.add(ev)
            except Exception:
                self.counters["addon_errors"] += 1
                log.exception("data_theft failed on one event")
                continue
            if alert:
                self.counters["theft_alerts"] += 1
                if ev.get("demo"):
                    alert["demo"] = True          # data_theft.py does not copy the demo label
                alert = self.process_alert(alert)
                out.append(alert)
                if self.emitter:
                    try:
                        self.emitter(alert)
                    except Exception:
                        self.counters["addon_errors"] += 1
                        log.exception("emitter failed")
        return out

    def mark_processed(self, n):
        self.counters["processed"] += n

    def _remember(self, good):
        for ev in good:
            try:
                dt = datetime.strptime(ev["event_time"], TIME_FMT)
            except (KeyError, ValueError, TypeError):
                continue
            self._win.append((dt, ev))
            if self._latest is None or dt > self._latest:
                self._latest = dt
        if self._latest is not None:
            cutoff = self._latest - timedelta(minutes=self.window_minutes)
            while self._win and self._win[0][0] < cutoff:
                self._win.popleft()

    # -- alert side -----------------------------------------------------------
    def process_alert(self, alert):
        """Call for every alert live.py is about to broadcast (new AND repeat).
        Returns a new dict: broadcast THIS one, not the original."""
        work = dict(alert)
        if not work.get("id"):
            work["id"] = f"{work.get('attack_type')}|{work.get('source_ip')}|{work.get('username')}"
        work.setdefault("detection_latency_ms", round((time.perf_counter() - self._batch_t0) * 1000, 1))

        try:
            self._fuse(work)
        except Exception:
            self.counters["addon_errors"] += 1
            log.exception("fusion failed; alert sent with its rule score")
            work.setdefault("rule_score", int(work.get("risk_score", 0)))
        try:
            work["risk_level"] = risk_band(int(work.get("risk_score", 0)))
            work = localise_alert(work, "bn")          # always add Bangla fields; the page chooses
            work["bn_reviewed"] = False                # flip after a native speaker signs off
        except Exception:
            self.counters["addon_errors"] += 1
            log.exception("bangla step failed")
        try:
            inc = self.tracker.add(work)
            work["incident_score"] = inc.risk_score
        except Exception:
            self.counters["addon_errors"] += 1
            log.exception("incident step failed")
        if self.store is not None:
            try:
                self.store.add(work)
            except Exception:
                self.counters["addon_errors"] += 1
                log.exception("store queue failed")
        self.counters["alerts"] += 1
        return work

    def _fuse(self, work):
        """Escalation-only AI fusion. The model re-runs when the rule score changes or the
        repeat counter reaches 1, 2, 4, 8 ...; in between the cached result is reused."""
        aid = work["id"]
        rule = int(work.get("risk_score", 0))
        hits = int(work.get("hits") or 1)
        cached = self._fusion.get(aid)
        if self.model_fn is None:
            work["rule_score"] = rule
            work.setdefault("ai", None)
            return
        if cached is None or cached["rule"] != rule or (hits & (hits - 1)) == 0:
            score_alert(work, [e for _, e in self._win], self.model_fn)   # sets rule_score, risk_score, ai
            if len(self._fusion) > 5000:
                self._fusion.clear()
            self._fusion[aid] = {"rule": rule, "fused": int(work["risk_score"]), "ai": work.get("ai")}
        else:
            work["rule_score"] = rule
            work["risk_score"] = max(rule, cached["fused"])
            work["ai"] = cached["ai"]

    # -- ops ------------------------------------------------------------------
    def tick(self):
        """Flush queued alerts to the DB and forget very old incidents."""
        n = self.store.flush() if self.store is not None else 0
        if self._latest is not None:
            try:
                self.tracker.expire(self._latest - self.retain_incidents + self.tracker.window)
            except Exception:
                self.counters["addon_errors"] += 1
        return n

    async def run_background(self, interval=2.0):
        """asyncio.create_task(pipeline.run_background()) at app startup."""
        while True:
            await asyncio.sleep(interval)
            try:
                await asyncio.to_thread(self.tick)
            except Exception:
                log.exception("background tick failed")

    def reset(self):
        """Call from the existing POST /ingest/reset handler."""
        self.tracker.reset()
        self.theft = DataTheftDetector()
        self._win.clear()
        self._latest = None
        self._fusion.clear()
        self.rejects.clear()
        for k in self.counters:
            self.counters[k] = 0

    def require_key(self, key):
        self.guard._check_key(key)          # raises HTTPException 503/401

    def status(self):
        c = self.counters
        probe = {}
        if self.probe:
            try:
                probe = self.probe() or {}
            except Exception:
                probe = {"probe_error": True}
        waiting = probe.get("queue_size")
        if waiting is None:
            waiting = max(0, c["accepted"] - c["processed"])
        return {
            "engine": "running" if probe.get("running", True) else "stopped",
            "uptime_s": int(time.time() - self._started),
            "events_received": c["received"],
            "events_accepted": c["accepted"],
            "events_rejected": c["rejected"],
            "events_processed": c["processed"],
            "events_waiting": waiting,
            "alerts_emitted": c["alerts"],
            "alerts_saved": getattr(self.store, "saved", 0) if self.store else 0,
            "alerts_pending_save": self.store.pending() if self.store else 0,
            "db_errors": getattr(self.store, "errors", 0) if self.store else 0,
            "addon_errors": c["addon_errors"],
            "incidents": len(self.tracker.incidents),
            "ai_model": "on" if self.model_fn else "off",
            "ws_clients": probe.get("ws_clients"),
            "last_event_at": self.last_event_at,
            "reject_reasons": dict(self.rejects),
        }
