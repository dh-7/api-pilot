"""Smoke tests for ApiPilot initial skeleton."""

import httpx
from httpx import ASGITransport

from api_pilot.main import app


async def test_health_endpoint() -> None:
    """Verify the /health endpoint responds with HTTP 200 and expected fields."""
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["app"] == "ApiPilot"
    assert payload["llm_mode"] in {"mock", "openai_compatible"}
