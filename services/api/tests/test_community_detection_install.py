"""An unavailable install must never report a tenant rule was enabled.

Requests traverse the production ASGI application and its permission dependency.
Only authentication is supplied as a fixture; no database is substituted. This
route has no persistence or engine write path, which is why it must fail closed.
The client does not run the application lifespan or exercise external services.
"""

from __future__ import annotations

import uuid

import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints import community
from app.core.config import settings
from app.main import create_application
from fastapi.testclient import TestClient

DETECTION_ID = "install-unavailable-regression"
INSTALL_PATH = f"/api/v1/community/detections/{DETECTION_ID}/install"


@pytest.fixture
def install_client(monkeypatch):
    monkeypatch.setattr(settings, "AISOC_DEMO_MODE", False)
    monkeypatch.setitem(
        community._community_detections,
        DETECTION_ID,
        {
            "id": DETECTION_ID,
            "name": "Install availability regression",
            "status": "approved",
            "install_count": 0,
            "sigma_yaml": "title: Install availability regression\n",
        },
    )
    app = create_application()
    user = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        role="threat_hunter",
        email="rule-reviewer@example.test",
        resolved_permissions=frozenset({"rules:write"}),
    )
    app.dependency_overrides[get_current_user] = lambda: user
    client = TestClient(app, raise_server_exceptions=False)
    yield client, user
    client.close()
    app.dependency_overrides.clear()


def test_install_reports_unavailability_without_incrementing_count(install_client):
    client, _ = install_client

    for _ in range(2):
        response = client.post(INSTALL_PATH)
        assert response.status_code == 501
        assert response.json()["detail"] == "Community detection installation is not available. No rule was installed."
        assert community._community_detections[DETECTION_ID]["install_count"] == 0


def test_unknown_detection_remains_not_found(install_client):
    client, _ = install_client

    response = client.post("/api/v1/community/detections/unknown-install-rule/install")

    assert response.status_code == 404
    assert community._community_detections[DETECTION_ID]["install_count"] == 0


def test_install_still_requires_rule_write_permission(install_client):
    client, user = install_client
    user.resolved_permissions = frozenset()

    response = client.post(INSTALL_PATH)

    assert response.status_code == 403
    assert community._community_detections[DETECTION_ID]["install_count"] == 0


def test_rule_content_can_still_be_reviewed(install_client):
    client, _ = install_client

    response = client.get(f"/api/v1/community/detections/{DETECTION_ID}")

    assert response.status_code == 200
    assert response.json()["sigma_yaml"] == "title: Install availability regression\n"
    assert response.json()["install_count"] == 0
