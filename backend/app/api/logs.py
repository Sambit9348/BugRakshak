import json
import socket
import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rate_limit import rate_limit_ingest
from app.core.security import get_current_user
from app.db.session import get_db
from app.models.log_event import LogEvent
from app.models.user import User
from app.schemas.log_event import LogBatchIngestRequest, LogEventOut, LogIngestRequest

router = APIRouter(prefix="/logs", tags=["logs"])


@router.post("/ingest", response_model=LogEventOut, status_code=status.HTTP_201_CREATED)
def ingest_log(
    payload: LogIngestRequest,
    db: Session = Depends(get_db),
    _: User = Depends(rate_limit_ingest),
):
    event = LogEvent(
        timestamp=payload.timestamp or datetime.now(timezone.utc),
        source_ip=payload.source_ip,
        method=payload.method,
        path=payload.path,
        status_code=payload.status_code,
        user_agent=payload.user_agent,
        payload=payload.payload,
        event_type=payload.event_type,
        is_synthetic=False,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


@router.post("/ingest/batch", response_model=list[LogEventOut], status_code=status.HTTP_201_CREATED)
def ingest_logs_batch(
    payload: LogBatchIngestRequest,
    db: Session = Depends(get_db),
    _: User = Depends(rate_limit_ingest),
):
    events = [
        LogEvent(
            timestamp=item.timestamp or datetime.now(timezone.utc),
            source_ip=item.source_ip,
            method=item.method,
            path=item.path,
            status_code=item.status_code,
            user_agent=item.user_agent,
            payload=item.payload,
            event_type=item.event_type,
            is_synthetic=False,
        )
        for item in payload.events
    ]
    db.add_all(events)
    db.commit()
    for ev in events:
        db.refresh(ev)
    return events


@router.get("", response_model=list[LogEventOut])
def list_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    x_session_id: Optional[str] = Header(default=None),
):
    return (
        db.query(LogEvent)
        .filter(LogEvent.session_id == (x_session_id or ""))
        .order_by(LogEvent.id.desc())
        .limit(limit)
        .all()
    )


@router.options("/ingest/public")
def public_ingest_preflight() -> Response:
    return Response(
        status_code=status.HTTP_204_NO_CONTENT,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-Tracker-Key",
        },
    )


@router.post("/ingest/public", response_model=LogEventOut, status_code=status.HTTP_201_CREATED)
def ingest_public_log(
    payload: LogIngestRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    x_tracker_key: Optional[str] = Header(default=None),
    key: Optional[str] = Query(default=None),
):
    """Public API-key-authenticated ingestion endpoint for universal website tracking."""
    response.headers["Access-Control-Allow-Origin"] = "*"
    provided_key = x_tracker_key or key
    if not settings.PUBLIC_TRACKER_KEY or provided_key != settings.PUBLIC_TRACKER_KEY:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid tracker key")

    forwarded_for = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    client_ip = forwarded_for or (request.client.host if request.client else "127.0.0.1")

    event = LogEvent(
        timestamp=payload.timestamp or datetime.now(timezone.utc),
        source_ip=payload.source_ip or client_ip,
        method=payload.method,
        path=payload.path,
        status_code=payload.status_code,
        user_agent=payload.user_agent or request.headers.get("user-agent", ""),
        payload=payload.payload,
        event_type=payload.event_type,
        is_synthetic=False,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


class UrlTraceRequest(BaseModel):
    url: str


@router.post("/trace-url")
def trace_url(
    body: UrlTraceRequest,
    db: Session = Depends(get_db),
):
    """Fetch any http/https URL, inspect redirects, IP, and security headers, and log it."""
    parsed = urlparse(body.url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=422, detail="Please enter a valid http:// or https:// URL")

    hostname = parsed.hostname or ""
    try:
        resolved_ip = socket.gethostbyname(hostname)
    except OSError:
        resolved_ip = "0.0.0.0"

    start = time.perf_counter()
    try:
        with httpx.Client(follow_redirects=True, timeout=10.0) as client:
            res = client.get(body.url.strip(), headers={"User-Agent": "BugRakshak-Scanner/1.0"})
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail=f"Failed to reach URL: {exc}")

    elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
    redirects = [{"url": str(r.url), "status_code": r.status_code} for r in res.history]
    sec_headers = {
        h: res.headers.get(h)
        for h in (
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
        )
    }

    event = LogEvent(
        timestamp=datetime.now(timezone.utc),
        source_ip=resolved_ip,
        method="GET",
        path=parsed.path or "/",
        status_code=res.status_code,
        user_agent="BugRakshak-Scanner/1.0",
        payload=json.dumps({"url": str(res.url), "elapsed_ms": elapsed_ms}),
        event_type="url_trace",
        is_synthetic=False,
    )
    db.add(event)
    db.commit()

    return {
        "url": body.url.strip(),
        "final_url": str(res.url),
        "status_code": res.status_code,
        "elapsed_ms": elapsed_ms,
        "resolved_ip": resolved_ip,
        "server": res.headers.get("server", "unknown"),
        "redirects": redirects,
        "security_headers": sec_headers,
    }


@router.post("/scan-bugs")
def scan_bugs(
    body: UrlTraceRequest,
    db: Session = Depends(get_db),
    x_session_id: Optional[str] = Header(default=None),
):
    """Run automated bug, security, performance, and HTML test cases against a target URL."""
    import re

    raw_url = body.url.strip()
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=422, detail="Please enter a valid http:// or https:// URL")

    base_url = f"{parsed.scheme}://{parsed.netloc}"
    hostname = parsed.hostname or ""
    try:
        resolved_ip = socket.gethostbyname(hostname)
    except OSError:
        resolved_ip = "0.0.0.0"

    tests: list[dict] = []

    def add_test(tid: str, category: str, name: str, status_val: str, severity: str, details: str):
        tests.append(
            {
                "id": tid,
                "category": category,
                "name": name,
                "status": status_val,
                "severity": severity,
                "details": details,
            }
        )

    start = time.perf_counter()
    try:
        with httpx.Client(follow_redirects=True, timeout=10.0) as client:
            res = client.get(raw_url, headers={"User-Agent": "BugRakshak-Scanner/1.0"})
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
            page_size_kb = round(len(res.content) / 1024, 1)
            redirect_count = len(res.history)

            # 1. HTTP Status
            if 200 <= res.status_code < 400:
                add_test("TC-01", "Availability", "HTTP Status Code", "pass", "info", f"Returned HTTP {res.status_code} ({redirect_count} redirect(s))")
            else:
                add_test("TC-01", "Availability", "HTTP Status Code", "fail", "critical", f"Returned error status HTTP {res.status_code}")

            # 2. DNS & IP Resolution
            if resolved_ip != "0.0.0.0":
                add_test("TC-02", "Availability", "DNS & IP Resolution", "pass", "info", f"Resolved {hostname} -> {resolved_ip}")
            else:
                add_test("TC-02", "Availability", "DNS & IP Resolution", "fail", "high", f"Could not resolve IP for {hostname}")

            # 3. HTTPS check
            if str(res.url).startswith("https://"):
                add_test("TC-03", "Security", "HTTPS Encryption", "pass", "info", "Site is served over HTTPS")
            else:
                add_test("TC-03", "Security", "HTTPS Encryption", "fail", "high", "Site is not using HTTPS")

            # 4. Response Time
            if elapsed_ms <= 1500:
                add_test("TC-04", "Performance", "Page Load Latency", "pass", "info", f"Responded in {elapsed_ms} ms")
            else:
                add_test("TC-04", "Performance", "Page Load Latency", "warn", "medium", f"Slow response: {elapsed_ms} ms (> 1500 ms)")

            # 5. Response Compression
            encoding = res.headers.get("content-encoding", "")
            if any(c in encoding.lower() for c in ("gzip", "br", "zstd", "deflate")):
                add_test("TC-05", "Performance", "Response Compression", "pass", "info", f"Compression enabled ({encoding})")
            else:
                add_test("TC-05", "Performance", "Response Compression", "warn", "low", "No gzip/brotli compression detected")

            # 6. Cache-Control Header
            cache_ctrl = res.headers.get("cache-control")
            if cache_ctrl:
                add_test("TC-06", "Performance", "Cache-Control Header", "pass", "info", f"Cache-Control: {cache_ctrl}")
            else:
                add_test("TC-06", "Performance", "Cache-Control Header", "warn", "low", "Missing Cache-Control header")

            # 7-12. Security Headers
            for idx, (hdr, sev) in enumerate(
                [
                    ("strict-transport-security", "high"),
                    ("content-security-policy", "high"),
                    ("x-frame-options", "medium"),
                    ("x-content-type-options", "medium"),
                    ("referrer-policy", "low"),
                    ("permissions-policy", "low"),
                ],
                start=7,
            ):
                if res.headers.get(hdr):
                    add_test(f"TC-{idx:02d}", "Security", f"Header: {hdr}", "pass", "info", "Header is present")
                else:
                    add_test(f"TC-{idx:02d}", "Security", f"Header: {hdr}", "fail", sev, f"Missing {hdr} header")

            # 13. Server Version Disclosure
            powered_by = res.headers.get("x-powered-by")
            if powered_by:
                add_test("TC-13", "Security", "Server Version Disclosure", "warn", "low", f"Exposes X-Powered-By: {powered_by}")
            else:
                add_test("TC-13", "Security", "Server Version Disclosure", "pass", "info", "No X-Powered-By header exposed")

            # 14-19. HTML, SEO & Accessibility checks
            html = res.text or ""
            if "<title" in html.lower():
                add_test("TC-14", "HTML/SEO", "Page <title> Tag", "pass", "info", "Title tag found")
            else:
                add_test("TC-14", "HTML/SEO", "Page <title> Tag", "fail", "low", "Missing <title> tag")

            if re.search(r'<meta[^>]+name=["\']description["\']', html, flags=re.IGNORECASE):
                add_test("TC-15", "HTML/SEO", "Meta Description", "pass", "info", "Meta description tag found")
            else:
                add_test("TC-15", "HTML/SEO", "Meta Description", "warn", "low", "Missing <meta name='description'> tag")

            if re.search(r'<meta[^>]+name=["\']viewport["\']', html, flags=re.IGNORECASE):
                add_test("TC-16", "HTML/SEO", "Mobile Viewport Meta", "pass", "info", "Viewport meta tag found")
            else:
                add_test("TC-16", "HTML/SEO", "Mobile Viewport Meta", "fail", "medium", "Missing <meta name='viewport'> tag")

            if re.search(r"<h1\b", html, flags=re.IGNORECASE):
                add_test("TC-17", "HTML/SEO", "<h1> Heading Presence", "pass", "info", "Primary <h1> heading found")
            else:
                add_test("TC-17", "HTML/SEO", "<h1> Heading Presence", "warn", "low", "No <h1> heading found on page")

            if re.search(r'<html[^>]+lang=["\'][a-zA-Z-]+["\']', html, flags=re.IGNORECASE):
                add_test("TC-18", "Accessibility", "HTML lang Attribute", "pass", "info", "<html> lang attribute is set")
            else:
                add_test("TC-18", "Accessibility", "HTML lang Attribute", "warn", "low", "Missing lang attribute on <html> tag")

            imgs_without_alt = re.findall(r"<img(?![^>]*\balt=)[^>]*>", html, flags=re.IGNORECASE)
            if not imgs_without_alt:
                add_test("TC-19", "Accessibility", "Image alt Attributes", "pass", "info", "All <img> tags have alt attributes")
            else:
                add_test("TC-19", "Accessibility", "Image alt Attributes", "fail", "low", f"{len(imgs_without_alt)} <img> tag(s) missing alt attribute")

            # 20. Mixed Content Check
            if str(res.url).startswith("https://") and re.search(r'(?:src|href)=["\']http://', html, flags=re.IGNORECASE):
                add_test("TC-20", "Security", "Mixed Content Check", "warn", "medium", "Found http:// resource links on HTTPS page")
            else:
                add_test("TC-20", "Security", "Mixed Content Check", "pass", "info", "No insecure http:// asset references detected")

            # 21. Debug / Stack Trace Leakage
            leak_patterns = ["Traceback (most recent call last)", "SQL syntax", "Fatal error:", "Exception in thread"]
            leaked = [p for p in leak_patterns if p.lower() in html.lower()]
            if not leaked:
                add_test("TC-21", "Security", "Debug / Error Leakage", "pass", "info", "No stack traces or SQL errors exposed")
            else:
                add_test("TC-21", "Security", "Debug / Error Leakage", "fail", "critical", f"Exposed error pattern: {', '.join(leaked)}")

            # 22-23. Sensitive file exposure
            for idx, path in enumerate(["/.env", "/.git/config"], start=22):
                try:
                    probe = client.get(base_url + path, timeout=4.0)
                    if probe.status_code == 200 and len(probe.text.strip()) > 0 and "<html" not in probe.text.lower():
                        add_test(f"TC-{idx:02d}", "Security", f"Exposed {path}", "fail", "critical", f"{path} is publicly accessible (HTTP 200)")
                    else:
                        add_test(f"TC-{idx:02d}", "Security", f"Exposed {path}", "pass", "info", f"{path} is not exposed (HTTP {probe.status_code})")
                except httpx.RequestError:
                    add_test(f"TC-{idx:02d}", "Security", f"Exposed {path}", "pass", "info", f"{path} not reachable")

            # 24. robots.txt Availability
            try:
                robots = client.get(base_url + "/robots.txt", timeout=4.0)
                if robots.status_code == 200:
                    add_test("TC-24", "HTML/SEO", "robots.txt Availability", "pass", "info", "robots.txt is present (HTTP 200)")
                else:
                    add_test("TC-24", "HTML/SEO", "robots.txt Availability", "warn", "low", f"robots.txt returned HTTP {robots.status_code}")
            except httpx.RequestError:
                add_test("TC-24", "HTML/SEO", "robots.txt Availability", "warn", "low", "robots.txt not reachable")

    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail=f"Failed to reach URL: {exc}")

    passed = sum(1 for t in tests if t["status"] == "pass")
    failed = sum(1 for t in tests if t["status"] == "fail")
    warned = sum(1 for t in tests if t["status"] == "warn")
    score = round((passed / len(tests)) * 100) if tests else 0

    db.add(
        LogEvent(
            timestamp=datetime.now(timezone.utc),
            source_ip=resolved_ip,
            method="GET",
            path=parsed.path or "/",
            status_code=res.status_code,
            user_agent="BugRakshak-Scanner/1.0",
            payload=json.dumps({"url": raw_url, "target_ip": resolved_ip, "passed": passed, "failed": failed, "score": score}),
            event_type="bug_scan",
            session_id=x_session_id or "",
            is_synthetic=False,
        )
    )
    db.commit()

    return {
        "url": raw_url,
        "final_url": str(res.url),
        "target_ip": resolved_ip,
        "server": res.headers.get("server", "unknown"),
        "status_code": res.status_code,
        "page_size_kb": page_size_kb,
        "redirect_count": redirect_count,
        "elapsed_ms": elapsed_ms,
        "summary": {"total": len(tests), "passed": passed, "failed": failed, "warned": warned, "score": score},
        "tests": tests,
    }
