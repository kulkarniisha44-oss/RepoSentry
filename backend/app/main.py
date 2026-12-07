
from fastapi import FastAPI

from app.api.history_routes import router as history_router
from app.api.routes import router as analysis_router
from app.core.config import get_settings

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=settings.app_description,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.include_router(analysis_router)
app.include_router(history_router)


@app.get(
    "/health",
    tags=["System"],
    summary="Check application health",
)
def health_check() -> dict[str, str]:
    """Return the current application health status."""
    return {
        "status": "healthy",
        "application": settings.app_name,
        "version": settings.app_version,
    }
