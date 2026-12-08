"""Cached retrieval access shared by API routes."""
from functools import lru_cache

from app.core.config import get_settings
from app.rag.factory import build_retriever


@lru_cache
def get_status_and_retriever():
    return build_retriever(get_settings())


def get_retriever():
    return get_status_and_retriever()[0]


def reload_retriever() -> None:
    """Clear the cache after ingestion without restarting the API."""
    get_status_and_retriever.cache_clear()
