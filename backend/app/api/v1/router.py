"""Aggregates all v1 routes."""

from fastapi import APIRouter

from app.api.v1.endpoints import auth, health, info

api_router = APIRouter()
api_router.include_router(info.router)
api_router.include_router(health.router)
api_router.include_router(auth.router)
