from fastapi import FastAPI

from app.api.routes.chat import router as chat_router
from app.api.routes.detection import router as detection_router
from app.api.routes.rag import router as rag_router
from app.api.routes.tools import router as tools_router

app = FastAPI(
    title="Local AI Security Copilot",
    description="A local AI-powered cybersecurity assistant.",
    version="0.1.0",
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
