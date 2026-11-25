"""Shared Pydantic response schemas."""

from pydantic import BaseModel


class DeleteResponse(BaseModel):
    """Standard response payload for resource deletion endpoints."""

    deleted: bool = True
    id: int
