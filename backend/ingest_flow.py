"""
ingest_flow.py - the whole POST /ingest/stream flow in one function, so the handler in
live.py shrinks to a single call. You supply two small functions from live.py:

    engine_process(good_events) -> list[alert dict]
        Feed the accepted events to the existing engine (the 7 rules) and return the alerts
        that were created OR updated (repeat counter went up) by this batch.
    broadcast(alert) -> None
        Whatever live.py already does to send one alert to the WebSocket clients
        (including its own dedupe bookkeeping).

Handler in live.py becomes:

    @router.post("/ingest/stream")
    async def ingest_stream(body: dict, x_ingest_key: str = Header(default="")):
        return run_ingest(pipeline, body, x_ingest_key, engine_process, broadcast)

Order inside: guard -> remember events (AI features) -> engine -> enrich each alert
(fusion, Bangla, incident, DB queue) -> broadcast -> data-theft detector -> broadcast.
If the engine raises, the events are NOT marked processed and the error propagates (500),
so a retry is possible. A failing add-on never stops an alert (see pipeline.process_alert).
"""
import logging

from api_glue import extract_events

log = logging.getLogger("sentinel.flow")


def run_ingest(pipeline, body, key, engine_process, broadcast=None):
    good, rejected = pipeline.screen(extract_events(body), key)   # raises 401/413/422/429/503
    pipeline._remember(good)                                       # so AI features see this batch
    fired = engine_process(good) if good else []

    sent = 0
    for alert in fired or []:
        enriched = pipeline.process_alert(alert)
        sent += 1
        if broadcast:
            try:
                broadcast(enriched)
            except Exception:
                pipeline.counters["addon_errors"] += 1
                log.exception("broadcast failed for one alert")

    # data theft: observe() enriches and (if pipeline.emitter is set) emits; broadcast here instead
    emitter, pipeline.emitter = pipeline.emitter, None
    try:
        theft = pipeline.observe(good)
    finally:
        pipeline.emitter = emitter
    for alert in theft:
        sent += 1
        if broadcast:
            try:
                broadcast(alert)
            except Exception:
                pipeline.counters["addon_errors"] += 1
                log.exception("broadcast failed for a data-theft alert")

    pipeline.mark_processed(len(good))
    return {"accepted": len(good), "rejected": rejected, "alerts": sent}
