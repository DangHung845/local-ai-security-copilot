from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.chat import router as chat_router
from app.api.routes.detection import router as detection_router
from app.api.routes.rag import router as rag_router
from app.api.routes.tools import router as tools_router
from app.core.config import get_settings

app = FastAPI(
    title="Local AI Security Copilot",
    description="A local AI-powered cybersecurity assistant.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in get_settings().frontend_origins.split(",") if origin.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)


@app.get("/health")
async def health():
    return {"status": "ok"}


app.include_router(
    chat_router,
    prefix="/api/v1",
    tags=["Chat"],
)

app.include_router(
    rag_router,
    prefix="/api/v1",
    tags=["RAG"],
)

app.include_router(
    detection_router,
    prefix="/api/v1",
    tags=["Detection"],
)

app.include_router(
    tools_router,
    prefix="/api/v1",
    tags=["Tools"],
)
