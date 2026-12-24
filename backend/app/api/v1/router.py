"""Aggregates all v1 routes."""

from fastapi import APIRouter

from app.api.v1.endpoints import (
    aasf,
    auth,
    browser_profiles,
    chat,
    health,
    info,
    ledger,
    neia,
    security_monitoring,
    tome,
    tome_search,
    umcs,
    webhooks,
)

api_router = APIRouter()
api_router.include_router(info.router)
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(browser_profiles.router)
api_router.include_router(chat.router)
api_router.include_router(aasf.router)
api_router.include_router(ledger.router)
api_router.include_router(security_monitoring.router)
api_router.include_router(umcs.router)
api_router.include_router(tome.router)
api_router.include_router(tome_search.router)
api_router.include_router(neia.router)
api_router.include_router(webhooks.router)
