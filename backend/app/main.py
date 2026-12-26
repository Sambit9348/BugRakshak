from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api.auth import router as auth_router
from app.api.logs import router as logs_router
from app.api.simulator import router as simulator_router
from app.core.config import settings
from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models.user import User, UserRole


def seed_default_users() -> None:
    db = SessionLocal()
    try:
        if settings.SEED_ADMIN_EMAIL and settings.SEED_ADMIN_PASSWORD:
            if not db.query(User).filter(User.email == settings.SEED_ADMIN_EMAIL).first():
                db.add(
                    User(
                        email=settings.SEED_ADMIN_EMAIL,
                        hashed_password=hash_password(settings.SEED_ADMIN_PASSWORD),
                        role=UserRole.ADMIN,
                    )
                )
        if settings.SEED_VIEWER_EMAIL and settings.SEED_VIEWER_PASSWORD:
            if not db.query(User).filter(User.email == settings.SEED_VIEWER_EMAIL).first():
                db.add(
                    User(
                        email=settings.SEED_VIEWER_EMAIL,
                        hashed_password=hash_password(settings.SEED_VIEWER_PASSWORD),
                        role=UserRole.VIEWER,
                    )
                )
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    from sqlalchemy import inspect, text
    from app.db.session import engine

    inspector = inspect(engine)
    if "log_events" in inspector.get_table_names():
        cols = {c["name"] for c in inspector.get_columns("log_events")}
        if "session_id" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE log_events ADD COLUMN session_id VARCHAR(64) NOT NULL DEFAULT ''"))
    seed_default_users()
    yield


app = FastAPI(title="BugRakshak - Website Bug & Test Case Scanner", version="0.1.0", lifespan=lifespan)

origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(logs_router)
app.include_router(simulator_router)


TRACKER_JS = """(function () {
  var script = document.currentScript;
  if (!script) return;
  var key = script.getAttribute("data-key") || "";
  var origin = new URL(script.src).origin;
  var endpoint = script.getAttribute("data-endpoint") || (origin + "/logs/ingest/public");

  function send(data) {
    try {
      fetch(endpoint + "?key=" + encodeURIComponent(key), {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Tracker-Key": key },
        body: JSON.stringify(data),
        keepalive: true,
        mode: "cors"
      }).catch(function () {});
    } catch (e) {}
  }

  send({
    source_ip: "127.0.0.1",
    method: "GET",
    path: window.location.pathname + window.location.search,
    status_code: 200,
    user_agent: navigator.userAgent,
    payload: JSON.stringify({ url: window.location.href, referrer: document.referrer }),
    event_type: "pageview"
  });

  window.addEventListener("error", function (ev) {
    send({
      source_ip: "127.0.0.1",
      method: "GET",
      path: window.location.pathname,
      status_code: 500,
      user_agent: navigator.userAgent,
      payload: JSON.stringify({ message: ev.message, filename: ev.filename, lineno: ev.lineno }),
      event_type: "client_error"
    });
  });
})();
"""


@app.get("/tracker.js")
def get_tracker_js() -> Response:
    return Response(
        content=TRACKER_JS,
        media_type="application/javascript",
        headers={"Access-Control-Allow-Origin": "*"},
    )


@app.get("/health")
def health():
    return {"status": "ok"}
