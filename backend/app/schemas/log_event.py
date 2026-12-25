from datetime import datetime
from enum import Enum
from ipaddress import ip_address
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class LogIngestRequest(BaseModel):
    timestamp: Optional[datetime] = None
    source_ip: str = Field(..., min_length=3, max_length=45)
    method: str = Field(..., min_length=3, max_length=16)
    path: str = Field(..., min_length=1, max_length=512)
    status_code: int = Field(..., ge=100, le=599)
    user_agent: str = Field(default="", max_length=512)
    payload: str = Field(default="", max_length=4096)
    event_type: str = Field(default="http", min_length=1, max_length=64)

    @field_validator("source_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        ip_address(v)
        return v

    @field_validator("method")
    @classmethod
    def validate_method(cls, v: str) -> str:
        upper = v.upper()
        if upper not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            raise ValueError("Unsupported HTTP method")
        return upper


class LogBatchIngestRequest(BaseModel):
    events: list[LogIngestRequest] = Field(..., min_length=1, max_length=100)


class LogEventOut(BaseModel):
    id: int
    timestamp: datetime
    source_ip: str
    method: str
    path: str
    status_code: int
    user_agent: str
    payload: str
    event_type: str
    is_synthetic: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class AttackScenario(str, Enum):
    NORMAL = "normal"
    BRUTE_FORCE = "brute_force"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    TRAFFIC_SPIKE = "traffic_spike"


class SimulatorRequest(BaseModel):
    scenario: AttackScenario
    count: int = Field(default=5, ge=1, le=50)


class SimulatorResponse(BaseModel):
    scenario: AttackScenario
    created_count: int
    event_ids: list[int]
