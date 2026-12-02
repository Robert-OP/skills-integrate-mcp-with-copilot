import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from app import activities, app


client = TestClient(app)


def setup_function():
    for activity in activities.values():
        activity["participants"] = list(dict.fromkeys(activity["participants"]))


def test_activity_list_is_public():
    response = client.get("/activities")

    assert response.status_code == 200
    assert "Chess Club" in response.json()


def test_signup_requires_teacher_login():
    response = client.post(
        "/activities/Chess Club/signup",
        params={"email": "unauthorized@example.com"},
    )

    assert response.status_code == 401
    assert "unauthorized@example.com" not in activities["Chess Club"]["participants"]


def test_teacher_can_signup_and_unregister():
    login = client.post(
        "/login",
        json={"username": "admin", "password": "Mergington2026!"},
    )

    assert login.status_code == 200
    assert login.cookies.get("admin_session")

    signup = client.post(
        "/activities/Chess Club/signup",
        params={"email": "teacher-signup@example.com"},
    )
    assert signup.status_code == 200
    assert "teacher-signup@example.com" in activities["Chess Club"]["participants"]

    unregister = client.delete(
        "/activities/Chess Club/unregister",
        params={"email": "teacher-signup@example.com"},
    )
    assert unregister.status_code == 200
    assert "teacher-signup@example.com" not in activities["Chess Club"]["participants"]


def test_logout_removes_admin_access():
    client.post(
        "/login",
        json={"username": "admin", "password": "Mergington2026!"},
    )
    logout = client.post("/logout")
    assert logout.status_code == 200

    signup = client.post(
        "/activities/Chess Club/signup",
        params={"email": "after-logout@example.com"},
    )
    assert signup.status_code == 401
