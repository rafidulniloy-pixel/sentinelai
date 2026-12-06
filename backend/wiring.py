"""
wiring.py - builds the LivePipeline from your app's pieces and environment variables.

main.py:
    from wiring import build_pipeline
    from api_glue import install
    from database import SessionLocal          # your session factory (name may differ)
    from models import Alert

    pipeline = build_pipeline(SessionLocal, Alert)
    install(app, pipeline)

    @app.on_event("startup")                    # or your lifespan handler
    async def _start():
        import asyncio
        asyncio.create_task(pipeline.run_background())

Environment
    INGEST_API_KEY      required (the guard answers 503 without it, on purpose)
    STORE_DEMO_ALERTS   "0" = do not save demo/replay alerts to the DB (default: save, marked [DEMO])
    USE_AI_ENGINE       "1" = try to load ai_engine.py through ai_model_adapter.from_ai_engine()
Pass model_fn=... to build_pipeline() to use a specific model instead.
"""
import logging
import os

from ai_model_adapter import from_ai_engine
from live_store import AlertStore, check_columns
from pipeline import LivePipeline

log = logging.getLogger("sentinel.wiring")


def build_pipeline(session_factory=None, Alert=None, model_fn=None, strict_columns=True, **kw):
    store = None
    if session_factory is not None:
        report = check_columns(Alert)
        if not report["ok"]:
            msg = (f"models.Alert does not match what live_store needs: missing={report['missing']}, "
                   f"required_but_unfilled={report['required_but_unfilled']}. "
                   "Fix models.py, or pass extra_defaults/column changes to AlertStore.")
            if strict_columns:
                raise RuntimeError(msg)
            log.warning(msg)
        else:
            store = AlertStore(session_factory, Model=Alert,
                               store_demo=os.environ.get("STORE_DEMO_ALERTS", "1") != "0")
            log.info("alert store on (optional columns present: %s)", report["optional_present"])
    else:
        log.warning("no database given: alerts will not be saved")

    if model_fn is None and os.environ.get("USE_AI_ENGINE") == "1":
        try:
            model_fn = from_ai_engine()
            log.info("AI model loaded from ai_engine")
        except Exception as exc:
            log.warning("AI model not loaded (%s). Running rule-only.", exc)

    if not os.environ.get("INGEST_API_KEY"):
        log.warning("INGEST_API_KEY is not set: ingest will answer 503 until it is")
    return LivePipeline(model_fn=model_fn, store=store, **kw)
