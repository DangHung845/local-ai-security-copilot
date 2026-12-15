"""Provider-neutral adapter for chat-completions-compatible hosted APIs.

The adapter depends on a wire protocol rather than a vendor SDK. A provider
with a different request/response format can implement the same ``LLMAdapter``
interface later without changing the evaluation runner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

import httpx


class LLMAdapter(Protocol):
    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        *,
        temperature: float | None = None,
    ) -> str: ...


class ExternalAPIError(Exception):
    """Base error for external model calls; messages never include credentials."""


class ExternalAPIConnectionError(ExternalAPIError):
    pass


class ExternalAPITimeoutError(ExternalAPIError):
    pass


class ExternalAPIResponseError(ExternalAPIError):
    pass


@dataclass(frozen=True)
class ExternalAPIConfig:
    base_url: str
    model: str
    api_key: str | None = field(default=None, repr=False)
    timeout: float = 120.0
    chat_completions_path: str = "chat/completions"

    def __post_init__(self) -> None:
        parts = urlsplit(self.base_url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("External API base_url must be an absolute HTTP(S) URL")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("External API base_url cannot contain credentials, query, or fragment")
        if not self.model.strip():
            raise ValueError("External API model must not be empty")
        if self.timeout <= 0:
            raise ValueError("External API timeout must be positive")
        if not self.chat_completions_path.strip("/"):
            raise ValueError("chat_completions_path must not be empty")

    @property
    def endpoint(self) -> str:
        base = self.base_url.rstrip("/")
        path = self.chat_completions_path.strip("/")
        if base.endswith(f"/{path}"):
            return base
        return f"{base}/{path}"


class ExternalLLMAdapter:
    """Call a configurable chat-completions-compatible external model API."""

    def __init__(self, config: ExternalAPIConfig):
        self.config = config

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        *,
        temperature: float | None = None,
    ) -> str:
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        payload: dict = {"model": self.config.model, "messages": messages}
        if temperature is not None:
            payload["temperature"] = temperature
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        try:
            async with httpx.AsyncClient(timeout=self.config.timeout) as client:
                response = await client.post(self.config.endpoint, json=payload, headers=headers)
                response.raise_for_status()
        except httpx.TimeoutException as exc:
            raise ExternalAPITimeoutError("External model request timed out") from exc
        except httpx.HTTPStatusError as exc:
            raise ExternalAPIResponseError(
                f"External model endpoint returned HTTP {exc.response.status_code}"
            ) from exc
        except httpx.RequestError as exc:
            raise ExternalAPIConnectionError("Could not connect to the external model endpoint") from exc

        try:
            data = response.json()
            content = data["choices"][0]["message"]["content"]
            if isinstance(content, list):
                content = "".join(
                    block.get("text", "") if isinstance(block, dict) else str(block)
                    for block in content
                )
            if not isinstance(content, str) or not content.strip():
                raise ValueError
            return content
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ExternalAPIResponseError(
                "External model endpoint returned an unsupported chat-completions response"
            ) from exc
