import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main


@pytest.fixture
def test_session_factory():
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    main.Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        main.Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def client(test_session_factory):
    def override_get_db():
        db = test_session_factory()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[main.get_db] = override_get_db
    with TestClient(main.app) as test_client:
        yield test_client
    main.app.dependency_overrides.clear()


@pytest.fixture
def admin_client(client):
    main.app.dependency_overrides[main.require_admin] = lambda: None
    yield client
    main.app.dependency_overrides.pop(main.require_admin, None)


def test_public_metadata_and_health(client):
    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["version"] == "1.2.0"
    assert root.json()["docs"] == "/docs"
    assert client.get("/health").json()["status"] == "ok"


def test_admin_routes_require_token(client):
    response = client.get("/v1/projects")
    assert response.status_code == 401


def test_project_api_and_key_lifecycle(admin_client):
    created = admin_client.post(
        "/v1/projects",
        json={"name": "Projeto de Teste", "slug": "projeto-teste", "description": "Teste automatizado"},
    )
    assert created.status_code == 201
    project_id = created.json()["id"]

    listed = admin_client.get("/v1/projects")
    assert listed.status_code == 200
    assert any(item["id"] == project_id for item in listed.json())

    duplicate = admin_client.post(
        "/v1/projects",
        json={"name": "Outro nome", "slug": "projeto-teste"},
    )
    assert duplicate.status_code == 409

    updated = admin_client.patch(
        f"/v1/projects/{project_id}",
        json={"description": "Descrição atualizada", "active": False},
    )
    assert updated.status_code == 200
    assert updated.json()["description"] == "Descrição atualizada"
    assert updated.json()["active"] is False

    api = admin_client.post(
        f"/v1/projects/{project_id}/apis",
        json={"name": "Consulta de status", "method": "GET", "path": "/status", "description": "Endpoint de teste"},
    )
    assert api.status_code == 201
    api_id = api.json()["id"]

    apis = admin_client.get(f"/v1/projects/{project_id}/apis")
    assert apis.status_code == 200
    assert any(item["id"] == api_id for item in apis.json())

    deleted_api = admin_client.delete(f"/v1/apis/{api_id}")
    assert deleted_api.status_code == 204
    assert admin_client.get(f"/v1/projects/{project_id}/apis").json() == []

    key = admin_client.post(
        f"/v1/projects/{project_id}/keys",
        json={"label": "Chave de teste"},
    )
    assert key.status_code == 201
    key_data = key.json()
    key_id = key_data["id"]
    assert key_data["api_key"].startswith("ah_")

    keys = admin_client.get(f"/v1/projects/{project_id}/keys")
    assert keys.status_code == 200
    assert len(keys.json()) == 1
    assert "api_key" not in keys.json()[0]

    revoked = admin_client.patch(f"/v1/keys/{key_id}/revoke")
    assert revoked.status_code == 200
    assert revoked.json()["active"] is False

    keys_after_revoke = admin_client.get(f"/v1/projects/{project_id}/keys")
    assert keys_after_revoke.json()[0]["active"] is False

    deleted_project = admin_client.delete(f"/v1/projects/{project_id}")
    assert deleted_project.status_code == 204
    assert admin_client.get(f"/v1/projects/{project_id}/apis").status_code == 404
    assert admin_client.get(f"/v1/projects/{project_id}/keys").status_code == 404


def test_google_oauth_routes_are_registered(client):
    response = client.get("/v1/google/status")
    assert response.status_code == 401


def test_google_connect_requires_oauth_configuration(admin_client, monkeypatch):
    for name in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"):
        monkeypatch.delenv(name, raising=False)
    response = admin_client.post("/v1/google/connect")
    assert response.status_code == 503
    assert "GOOGLE_CLIENT_ID" in response.json()["detail"]
