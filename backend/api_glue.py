"""
api_glue.py - new HTTP endpoints plus a helper for the existing POST /ingest/stream.

    from api_glue import install, screen_events
    install(app, pipeline)

New routes
    GET /ingest/status        engine running?, events processed, events waiting   (public: counts only)
    GET /ingest/rejected      what the guard blocked and why                      (needs X-Ingest-Key)
    GET /incidents            incidents, highest score first                      (needs X-Ingest-Key)
    GET /incidents/{id}       one incident with its timeline                      (needs X-Ingest-Key)

In the existing ingest handler:
    good, rejected = screen_events(pipeline, body, x_ingest_key)
"""

from fastapi import APIRouter, Header, HTTPException


def extract_events(body):
    """Accept {"events": [...]} (what replay.py sends) or a bare list."""
    if isinstance(body, list):
        return body
    if isinstance(body, dict) and "events" in body:
        return body["events"]
    raise HTTPException(422, 'send {"events": [...]}')


def screen_events(pipeline, body, key):
    """Guard one request. Raises HTTPException 401/413/422/429/503 as the guard decides."""
    return pipeline.screen(extract_events(body), key)


def build_router(pipeline):
    router = APIRouter()

    @router.get("/ingest/status")
    def ingest_status():
        return pipeline.status()

    @router.get("/ingest/rejected")
    def ingest_rejected(limit: int = 100, x_ingest_key: str = Header(default="")):
        pipeline.require_key(x_ingest_key)
        return {"counts": dict(pipeline.rejects), "recent": pipeline.guard.audit[-max(1, min(limit, 1000)):]}

    @router.get("/incidents")
    def incidents(min_alerts: int = 1, x_ingest_key: str = Header(default="")):
        pipeline.require_key(x_ingest_key)
        return {"incidents": pipeline.tracker.list(min_alerts=min_alerts)}

    @router.get("/incidents/{incident_id}")
    def incident(incident_id: int, x_ingest_key: str = Header(default="")):
        pipeline.require_key(x_ingest_key)
        inc = pipeline.tracker.get(incident_id)
        if inc is None:
            raise HTTPException(404, "incident not found")
        return inc

    return router


def install(app, pipeline):
    app.include_router(build_router(pipeline))
    return app
