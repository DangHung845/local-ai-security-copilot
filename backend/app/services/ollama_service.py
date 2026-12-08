"""Compatibility imports for callers of the former OllamaService module."""
from app.services.llm_service import (
    LLMError as OllamaError,
    LLMConnectionError as OllamaConnectionError,
    LLMResponseError as OllamaResponseError,
    LLMTimeoutError as OllamaTimeoutError,
    LLMService as OllamaService,
)
