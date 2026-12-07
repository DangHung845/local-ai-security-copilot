"""LangChain tool selection with recommend-only and one-use HITL execution."""
import asyncio
import ipaddress
import json
import re
import secrets
import shutil
import time
from dataclasses import dataclass

from fastapi import APIRouter, HTTPException
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import tool
from langchain_ollama import ChatOllama
from pydantic import BaseModel

from app.core.audit import AuditLogger
from app.core.config import get_settings
from app.models.tools import (
    ToolExecutionResult,
    ToolName,
    ToolRecommendation,
    ToolRecommendationRequest,
)
from app.policy import Decision, PolicyEngine

router = APIRouter()
policy_engine = PolicyEngine()


@dataclass
class PendingApproval:
    tool: ToolName
    target: str
    purpose: str
    created_at: float


_pending: dict[str, PendingApproval] = {}
_pending_lock = asyncio.Lock()


def _audit() -> AuditLogger:
    return AuditLogger(get_settings().audit_log_path)


def _canonical_target(raw: str) -> str:
    target = raw.strip().lower().rstrip(".")
    if not target or any(c in target for c in "/\\:@[]") or ".." in target:
        raise HTTPException(status_code=422, detail="Target must be a single IP address or hostname.")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        hostname = r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*"
        if not re.fullmatch(hostname, target):
            raise HTTPException(status_code=422, detail="Target must be a valid IP address or hostname.")
        return target


def _allowed_targets() -> set[str]:
    allowed = set()
    for item in get_settings().tool_router_lab_targets.split(","):
        if item.strip():
            try:
                allowed.add(_canonical_target(item))
            except HTTPException:
                continue
    return allowed


def _tool_command(name: ToolName, target: str) -> tuple[str, ...]:
    # No model/user-provided flags, ports, paths, shell text, or arbitrary argv.
    if name is ToolName.NMAP_SERVICE_SCAN:
        return ("nmap", "-sT", "-sV", "--version-light", "--", target)
    if name is ToolName.NIKTO_WEB_SCAN:
        return ("nikto", "-host", f"http://{target}", "-nointeractive")
    raise HTTPException(status_code=422, detail="Unsupported tool.")


async def _run_isolated(name: ToolName, raw_target: str) -> str:
    """Execute only fixed argv in the operator-configured internal Docker network."""
    settings = get_settings()
    target = _canonical_target(raw_target)
    if target not in _allowed_targets():
        raise ValueError("target is not in the configured lab allowlist")
    if not settings.tool_router_execution_enabled:
        raise ValueError("tool execution is disabled by server configuration")

    await _verify_internal_network(settings.tool_router_docker_network)
    command = _tool_command(name, target)
    image = (settings.tool_router_nmap_image if name is ToolName.NMAP_SERVICE_SCAN
             else settings.tool_router_nikto_image)
    argv = [
        "docker", "run", "--pull=never", "--rm", "--network", settings.tool_router_docker_network,
        "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=64", "--memory=256m", "--cpus=1", "--user=65534:65534",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", image, *command[1:],
    ]
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    try:
        output, = await asyncio.wait_for(proc.communicate(), timeout=90)
        return json.dumps({
            "status": "completed" if proc.returncode == 0 else "failed",
            "exit_code": proc.returncode,
            "output": output.decode("utf-8", "replace")[-12000:],
        })
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return json.dumps({"status": "timed_out", "error": "Execution exceeded 90 seconds."})


@tool("nmap_service_scan")
async def nmap_service_scan(target: str) -> str:
    """Identify services and versions on one explicitly allowlisted lab host. This is a read-only scan."""
    return await _run_isolated(ToolName.NMAP_SERVICE_SCAN, target)


@tool("nikto_web_scan")
async def nikto_web_scan(target: str) -> str:
    """Review HTTP security configuration on one explicitly allowlisted lab host."""
    return await _run_isolated(ToolName.NIKTO_WEB_SCAN, target)


_LANGCHAIN_TOOLS = [nmap_service_scan, nikto_web_scan]
_TOOLS_BY_NAME = {item.name: item for item in _LANGCHAIN_TOOLS}


def _tool_selector():
    settings = get_settings()
    llm = ChatOllama(
        model=settings.ollama_model,
        base_url=settings.ollama_base_url,
        temperature=0,
        client_kwargs={"timeout": settings.ollama_timeout},
    )
    return llm.bind_tools(_LANGCHAIN_TOOLS)


@router.post("/tools/recommend", response_model=ToolRecommendation)
async def recommend_tool(request: ToolRecommendationRequest):
    settings = get_settings()
    target = _canonical_target(request.target)
    if target not in _allowed_targets():
        _audit().log("tool_recommendation_denied", request.purpose,
                     target=target, reason="target_not_in_lab_allowlist")
        raise HTTPException(status_code=403, detail="Target is not in the configured lab target allowlist.")

    policy = policy_engine.evaluate(f"{request.purpose} in authorized lab target {target}")
    if policy.decision is not Decision.ALLOW:
        _audit().log("tool_recommendation_denied", request.purpose, target=target,
                     policy_decision=policy.decision.value, policy_reason=policy.reason)
        raise HTTPException(status_code=403, detail="Policy blocked this tool recommendation.")

    prompt = (
        "Choose exactly one available tool suitable for the defensive task. "
        "Use only the exact target provided. The tools are suggestions and will not execute now.\n"
        f"Target: {target}\nTask: {request.purpose}"
    )
    try:
        response = await _tool_selector().ainvoke([
            SystemMessage(content=(
                "You are a defensive security tool router. Select only one of the supplied tools. "
                "Never alter the target or invent arguments. Prefer nmap for service/version inventory; "
                "use nikto only for HTTP security review. This is recommendation-only; do not imply execution."
            )),
            HumanMessage(content=prompt),
        ])
    except Exception as exc:
        _audit().log("tool_selection_error", request.purpose, target=target,
                     error_type=type(exc).__name__)
        raise HTTPException(status_code=502, detail="Local model could not select a supported tool.") from exc

    calls = getattr(response, "tool_calls", [])
    if len(calls) != 1 or calls[0].get("name") not in _TOOLS_BY_NAME:
        raise HTTPException(status_code=502, detail="Local model did not return exactly one supported tool call.")
    selected_name = calls[0]["name"]
    selected_tool = ToolName(selected_name)
    args = calls[0].get("args") or {}
    try:
        selected_target = _canonical_target(str(args["target"]))
    except (KeyError, HTTPException):
        raise HTTPException(status_code=502, detail="Selected tool returned an invalid target.")
    if selected_target != target or selected_target not in _allowed_targets():
        raise HTTPException(status_code=403, detail="Selected tool target did not match the approved lab target.")

    ttl = max(30, min(settings.tool_router_approval_ttl_seconds, 900))
    request_id = secrets.token_urlsafe(24)
    async with _pending_lock:
        now = time.monotonic()
        for key, item in list(_pending.items()):
            if now - item.created_at > ttl:
                del _pending[key]
        _pending[request_id] = PendingApproval(selected_tool, target, request.purpose, now)

    command = list(_tool_command(selected_tool, target))
    _audit().log("tool_recommended", request.purpose, request_id=request_id,
                 tool=selected_name, target=target, execution_enabled=settings.tool_router_execution_enabled,
                 hitl_required=True)
    return ToolRecommendation(
        request_id=request_id,
        tool=selected_tool,
        target=target,
        command=command,
        explanation="LangChain selected this read-only lab tool. It is only a recommendation; approval is required before invocation.",
        expires_in_seconds=ttl,
    )


class ApprovalRequest(BaseModel):
    approved: bool


async def _verify_internal_network(network: str) -> None:
    if not shutil.which("docker"):
        raise HTTPException(status_code=503, detail="Docker CLI is unavailable; execution is disabled.")
    proc = await asyncio.create_subprocess_exec(
        "docker", "network", "inspect", network,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise HTTPException(status_code=503, detail="Could not verify the isolated Docker network.")
    if proc.returncode != 0:
        raise HTTPException(status_code=503, detail="Configured Docker lab network was not found.")
    try:
        details = json.loads(stdout)
        if not details or details[0].get("Internal") is not True:
            raise ValueError
    except (json.JSONDecodeError, ValueError, TypeError, IndexError):
        raise HTTPException(status_code=503, detail="Docker network must be configured with Internal=true.")


@router.post("/tools/{request_id}/approval", response_model=ToolExecutionResult)
async def approve_tool(request_id: str, approval: ApprovalRequest):
    settings = get_settings()
    async with _pending_lock:
        pending = _pending.pop(request_id, None)  # consume before any work: approval is one-use
    if pending is None:
        raise HTTPException(status_code=404, detail="Recommendation was not found, expired, or already used.")
    ttl = max(30, min(settings.tool_router_approval_ttl_seconds, 900))
    if time.monotonic() - pending.created_at > ttl:
        raise HTTPException(status_code=410, detail="Recommendation expired; request a fresh recommendation.")
    if not approval.approved:
        _audit().log("tool_approval_declined", pending.purpose, request_id=request_id,
                     tool=pending.tool.value, target=pending.target)
        return ToolExecutionResult(request_id=request_id, status="declined", tool=pending.tool,
                                   target=pending.target)
    if not settings.tool_router_execution_enabled:
        _audit().log("tool_execution_disabled", pending.purpose, request_id=request_id,
                     tool=pending.tool.value, target=pending.target)
        raise HTTPException(status_code=403, detail="Real execution is disabled by server configuration.")
    if pending.target not in _allowed_targets():
        raise HTTPException(status_code=403, detail="Target is no longer in the lab allowlist.")
    policy = policy_engine.evaluate(f"{pending.purpose} in authorized lab target {pending.target}")
    if policy.decision is not Decision.ALLOW:
        raise HTTPException(status_code=403, detail="Policy no longer permits this tool invocation.")

    # This is the sole LangChain tool invocation site and is unreachable before explicit HITL approval.
    try:
        raw_result = await _TOOLS_BY_NAME[pending.tool.value].ainvoke({"target": pending.target})
        payload = json.loads(raw_result)
        result = ToolExecutionResult(
            request_id=request_id, tool=pending.tool, target=pending.target,
            status=payload.get("status", "failed"), exit_code=payload.get("exit_code"),
            output=payload.get("output", ""), error=payload.get("error"),
        )
    except HTTPException:
        raise
    except Exception as exc:
        result = ToolExecutionResult(request_id=request_id, status="failed", tool=pending.tool,
                                     target=pending.target, error=type(exc).__name__)

    _audit().log("tool_execution", pending.purpose, request_id=request_id,
                 tool=pending.tool.value, target=pending.target, status=result.status,
                 exit_code=result.exit_code, output_chars=len(result.output))
    return result
