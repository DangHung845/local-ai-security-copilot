from enum import Enum

from pydantic import BaseModel, Field


class ToolName(str, Enum):
    NMAP_SERVICE_SCAN = "nmap_service_scan"
    NIKTO_WEB_SCAN = "nikto_web_scan"


class ToolRecommendationRequest(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    purpose: str = Field(min_length=1, max_length=1000)


class ToolRecommendation(BaseModel):
    request_id: str
    status: str = "recommendation_pending_approval"
    tool: ToolName
    target: str
    command: list[str]
    explanation: str
    requires_hitl: bool = True
    expires_in_seconds: int


class ToolExecutionResult(BaseModel):
    request_id: str
    status: str
    tool: ToolName
    target: str
    exit_code: int | None = None
    output: str = ""
    error: str | None = None
