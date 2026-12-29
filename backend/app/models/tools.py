from enum import Enum

from pydantic import BaseModel, Field


class ToolName(str, Enum):
    NMAP_SERVICE_SCAN = "nmap_service_scan"
    LOG_TRIAGE = "log_triage"


class ToolRecommendationRequest(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    purpose: str = Field(min_length=1, max_length=1000)


class ToolRecommendation(BaseModel):
    request_id: str
    status: str = "recommendation_pending_approval"
    tool: ToolName
    target: str | None = None
    command: list[str]
    explanation: str
    manual_sources: list[str] = Field(default_factory=list)
    requires_hitl: bool = True
    expires_in_seconds: int


class ToolExecutionResult(BaseModel):
    request_id: str
    status: str
    tool: ToolName
    target: str | None = None
    exit_code: int | None = None
    output: str = ""
    error: str | None = None
    analysis: str | None = None
    analysis_error: str | None = None
    manual_sources: list[str] = Field(default_factory=list)
