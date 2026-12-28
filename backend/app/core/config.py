from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Mặc định localhost; nếu Ollama chạy ở Windows host (WSL), đặt OLLAMA_BASE_URL trong .env
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_timeout: float = 120.0
    ollama_num_ctx: int = 8192
    audit_log_path: str = "logs/audit.jsonl"
    api_keys: str = ""
    database_url: str = "postgresql://localhost:5432/local_ai_security_copilot"
    frontend_origins: str = "http://localhost:5173"
    chat_history_messages: int = 12

    # Tool execution is opt-in. Only exact, operator-configured lab targets can be scanned.
    tool_router_execution_enabled: bool = False
    tool_router_lab_targets: str = ""
    tool_router_docker_network: str = "security-lab"
    tool_router_nmap_image: str = "instrumentisto/nmap:7.95"
    tool_router_log_triage_image: str = "local-ai-security-logtriage:1"
    tool_router_approval_ttl_seconds: int = 300

    rag_enabled: bool = True
    rag_index_path: str = "data/rag_index.json"
    rag_embed_model: str = "bge-m3"
    rag_embed_query_prefix: str = ""
    rag_embed_doc_prefix: str = ""
    rag_embed_keep_alive: str | None = "30m"
    rag_embed_num_gpu: int | None = None
    rag_use_embeddings: bool = True
    rag_top_k: int = 4
    rag_min_semantic: float = 0.5
    rag_min_coverage: float = 0.3
    rag_candidate_pool: int = 50
    rag_max_per_source: int = 2
    rag_chroma_dir: str = "data/chroma"
    rag_chroma_collection: str = "security_knowledge"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
