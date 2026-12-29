"""Shared local LLM adapter used by chat, policy classification, tools, and evaluation."""
import asyncio
import json
from functools import lru_cache
from typing import Any, Sequence

import httpx
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_core.tools import BaseTool
from langchain_ollama import ChatOllama

from app.core.config import get_settings


class LLMError(Exception):
    """Base class for local model failures."""


class LLMConnectionError(LLMError):
    pass


class LLMTimeoutError(LLMError):
    pass


class LLMResponseError(LLMError):
    pass


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            block.get("text", "") if isinstance(block, dict) else str(block)
            for block in content
        )
    raise LLMResponseError("Local model returned an invalid response.")


class LLMService:
    """One ChatOllama adapter with consistent model, timeout, context, and error handling."""

    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
        num_ctx: int | None = None,
    ):
        settings = get_settings()
        self.model_name = model or settings.ollama_model
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.timeout = timeout if timeout is not None else settings.ollama_timeout
        self.num_ctx = num_ctx if num_ctx is not None else settings.ollama_num_ctx

    def _model(
        self,
        *,
        temperature: float | None = None,
        num_ctx: int | None = None,
        json_mode: bool = False,
        tools: Sequence[BaseTool] | None = None,
    ):
        model = ChatOllama(
            model=self.model_name,
            base_url=self.base_url,
            temperature=temperature,
            num_ctx=num_ctx if num_ctx is not None else self.num_ctx,
            format="json" if json_mode else "",
            client_kwargs={"timeout": self.timeout},
            async_client_kwargs={"timeout": self.timeout},
        )
        return model.bind_tools(list(tools)) if tools else model

    async def chat(
        self,
        prompt: str,
        system_prompt: str | None = None,
        *,
        tools: Sequence[BaseTool] | None = None,
        temperature: float | None = None,
        num_ctx: int | None = None,
        json_mode: bool = False,
        stream_callback=None,
    ) -> AIMessage:
        messages = []
        if system_prompt:
            messages.append(SystemMessage(content=system_prompt))
        messages.append(HumanMessage(content=prompt))
        try:
            model = self._model(temperature=temperature, num_ctx=num_ctx,
                                json_mode=json_mode, tools=tools)
            if stream_callback is not None:
                combined = None
                async for chunk in model.astream(messages):
                    content = _content_text(chunk.content)
                    if content:
                        emitted = stream_callback(content)
                        if asyncio.iscoroutine(emitted):
                            await emitted
                    combined = chunk if combined is None else combined + chunk
                if combined is None:
                    raise LLMResponseError("Local model returned an empty stream.")
                return combined
            return await asyncio.wait_for(
                model.ainvoke(messages),
                timeout=self.timeout,
            )
        except (asyncio.TimeoutError, httpx.TimeoutException) as exc:
            raise LLMTimeoutError("Local model request timed out.") from exc
        except httpx.HTTPStatusError as exc:
            raise LLMResponseError(f"Ollama returned HTTP {exc.response.status_code}.") from exc
        except httpx.RequestError as exc:
            raise LLMConnectionError("Could not connect to Ollama.") from exc
        except LLMError:
            raise
        except Exception as exc:
            status = getattr(exc, "status_code", None) or getattr(exc, "status", None)
            type_name = type(exc).__name__.lower()
            if "timeout" in type_name:
                raise LLMTimeoutError("Local model request timed out.") from exc
            if any(part in type_name for part in ("connect", "connection", "network")):
                raise LLMConnectionError("Could not connect to Ollama.") from exc
            if status is not None:
                raise LLMResponseError(f"Ollama returned HTTP {status}.") from exc
            raise LLMResponseError("Ollama returned an invalid response.") from exc

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        *,
        temperature: float | None = None,
        num_ctx: int | None = None,
    ) -> str:
        response = await self.chat(prompt, system_prompt, temperature=temperature, num_ctx=num_ctx)
        return _content_text(response.content)

    async def generate_json(
        self,
        prompt: str,
        system_prompt: str,
        *,
        temperature: float = 0,
        num_ctx: int | None = None,
    ) -> dict[str, Any]:
        response = await self.chat(
            prompt,
            system_prompt,
            temperature=temperature,
            num_ctx=num_ctx,
            json_mode=True,
        )
        try:
            parsed = json.loads(_content_text(response.content))
        except (json.JSONDecodeError, LLMResponseError) as exc:
            raise LLMResponseError("Local model returned invalid JSON.") from exc
        if not isinstance(parsed, dict):
            raise LLMResponseError("Local model JSON response must be an object.")
        return parsed

    async def generate_chat_with_tools(
        self, prompt: str, system_prompt: str, tools: Sequence[BaseTool] | None = None,
        *, allow_tool_calls: bool = True, stream_callback=None,
    ) -> AIMessage:
        return await self.chat(prompt, system_prompt,
                               tools=tools if allow_tool_calls else None,
                               stream_callback=stream_callback)


@lru_cache
def get_llm_service() -> LLMService:
    return LLMService()
