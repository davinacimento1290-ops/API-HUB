import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main


@pytest.fixture
def client():
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    main.Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[main.get_db] = override_get_db
    try:
        with TestClient(main.app) as test_client:
            yield test_client
    finally:
        main.app.dependency_overrides.clear()
        main.Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_account_register_login_me_and_logout(client):
    payload = {"email": "test@example.com", "password": "strong-passphrase-123"}

    created = client.post("/v1/auth/register", json=payload)
    assert created.status_code == 201
    registration = created.json()
    assert registration["token_type"] == "Bearer"
    assert registration["access_token"].startswith("mbx_")
    assert registration["user"]["email"] == "test@example.com"

    duplicate = client.post("/v1/auth/register", json=payload)
    assert duplicate.status_code == 409

    token = registration["access_token"]
    headers = {"Authorization": "Bearer " + token}
    profile = client.get("/v1/auth/me", headers=headers)
    assert profile.status_code == 200
    assert profile.json()["email"] == "test@example.com"

    wrong_password = client.post(
        "/v1/auth/login",
        json={"email": "test@example.com", "password": "wrong-password"},
    )
    assert wrong_password.status_code == 401

    logged_in = client.post("/v1/auth/login", json=payload)
    assert logged_in.status_code == 200
    second_token = logged_in.json()["access_token"]
    assert second_token != token

    logged_out = client.post("/v1/auth/logout", headers=headers)
    assert logged_out.status_code == 200
    assert client.get("/v1/auth/me", headers=headers).status_code == 401
    assert client.get(
        "/v1/auth/me",
        headers={"Authorization": "Bearer " + second_token},
    ).status_code == 200


def test_account_registration_rejects_weak_password_and_bad_email(client):
    weak = client.post(
        "/v1/auth/register",
        json={"email": "valid@example.com", "password": "short"},
    )
    assert weak.status_code == 422

    bad_email = client.post(
        "/v1/auth/register",
        json={"email": "not-an-email", "password": "strong-passphrase-123"},
    )
    assert bad_email.status_code == 422


def test_account_me_requires_bearer_token(client):
    assert client.get("/v1/auth/me").status_code == 401

def test_account_login_throttles_repeated_failures(client):
    payload = {"email": "limit@example.com", "password": "strong-passphrase-123"}
    assert client.post("/v1/auth/register", json=payload).status_code == 201

    wrong = {"email": "limit@example.com", "password": "incorrect-password"}
    for _ in range(7):
        assert client.post("/v1/auth/login", json=wrong).status_code == 401

    limited = client.post("/v1/auth/login", json=wrong)
    assert limited.status_code == 429
