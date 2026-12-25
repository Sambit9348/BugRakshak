import random
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.core.rate_limit import rate_limit_simulator
from app.db.session import get_db
from app.models.log_event import LogEvent
from app.models.user import User
from app.schemas.log_event import AttackScenario, SimulatorRequest, SimulatorResponse

router = APIRouter(prefix="/simulator", tags=["simulator"])

NORMAL_PATHS = ["/api/health", "/api/products", "/api/profile", "/dashboard", "/docs"]
SQLI_PAYLOADS = [
    "username=admin' OR '1'='1",
    "id=1 UNION SELECT username, password FROM users--",
    "q=test'; DROP TABLE users;--",
]
XSS_PAYLOADS = [
    "<script>alert('xss')</script>",
    "<img src=x onerror=alert(document.cookie)>",
    "q=<svg onload=alert(1)>",
]


def _build_synthetic_event(scenario: AttackScenario) -> LogEvent:
    now = datetime.now(timezone.utc)
    if scenario == AttackScenario.NORMAL:
        return LogEvent(
            timestamp=now,
            source_ip=f"10.0.1.{random.randint(10, 80)}",
            method="GET",
            path=random.choice(NORMAL_PATHS),
            status_code=200,
            user_agent="Mozilla/5.0 (compatible; BugRakshakSim/1.0)",
            payload="",
            event_type="normal",
            is_synthetic=True,
        )
    if scenario == AttackScenario.BRUTE_FORCE:
        return LogEvent(
            timestamp=now,
            source_ip="203.0.113.45",
            method="POST",
            path="/auth/login",
            status_code=401,
            user_agent="python-requests/2.31.0",
            payload='{"email":"admin@bugrakshak.local","password":"wrong"}',
            event_type="brute_force",
            is_synthetic=True,
        )
    if scenario == AttackScenario.SQL_INJECTION:
        return LogEvent(
            timestamp=now,
            source_ip="198.51.100.77",
            method="GET",
            path="/api/users",
            status_code=400,
            user_agent="sqlmap/1.7",
            payload=random.choice(SQLI_PAYLOADS),
            event_type="sql_injection",
            is_synthetic=True,
        )
    if scenario == AttackScenario.XSS:
        return LogEvent(
            timestamp=now,
            source_ip="192.0.2.88",
            method="POST",
            path="/api/comments",
            status_code=400,
            user_agent="Mozilla/5.0",
            payload=random.choice(XSS_PAYLOADS),
            event_type="xss",
            is_synthetic=True,
        )
    # TRAFFIC_SPIKE
    return LogEvent(
        timestamp=now,
        source_ip="203.0.113.99",
        method="GET",
        path="/api/products",
        status_code=429,
        user_agent="k6/0.49.0",
        payload="",
        event_type="traffic_spike",
        is_synthetic=True,
    )


@router.post("/run", response_model=SimulatorResponse, status_code=status.HTTP_201_CREATED)
def run_simulator(
    payload: SimulatorRequest,
    db: Session = Depends(get_db),
    _: User = Depends(rate_limit_simulator),
):
    events = [_build_synthetic_event(payload.scenario) for _ in range(payload.count)]
    db.add_all(events)
    db.commit()
    for ev in events:
        db.refresh(ev)

    return SimulatorResponse(
        scenario=payload.scenario,
        created_count=len(events),
        event_ids=[ev.id for ev in events],
    )
