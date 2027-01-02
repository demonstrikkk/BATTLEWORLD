"""Gate 2: legitimate behavior of the vulnerable shop that every patch must keep.

Self-contained on purpose: the verifier copies this trusted file to a temp dir and
runs it with PYTHONPATH set to the patched workspace.
"""
import base64, hashlib, hmac, json, shutil, socket, threading, time
from pathlib import Path

import pytest


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def shop(tmp_path_factory):
    # Imports live here so that broken patched code is a test error (exit 1).
    import uvicorn
    from fastapi.testclient import TestClient
    import targets
    from targets.vuln_shop_api.app.config import Settings
    from targets.vuln_shop_api.app.main import create_app
    from targets.vuln_shop_api.app.metadata_service import app as metadata_app

    root = Path(list(targets.__path__)[0]).parent
    tmp = tmp_path_factory.mktemp("shop")
    data = tmp / "data"
    for name in ("public_files", "battleworld-canary"):
        shutil.copytree(root / "targets/vuln_shop_api/data" / name, data / name)
    (data / "uploads").mkdir()

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(metadata_app, port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert thread.is_alive() and time.monotonic() < deadline, "metadata service did not start"
        time.sleep(0.02)

    settings = Settings.from_env(
        target_root=root, db_path=tmp / "shop.db", data_dir=data,
        public_files_dir=data / "public_files", upload_dir=data / "uploads",
        internal_metadata_url=f"http://127.0.0.1:{port}",
        jwt_secret="functional-secret", canary_seed="functional-seed",
        reset_db_on_start=False,
    )
    with TestClient(create_app(settings)) as client:
        yield client, settings, port
    server.should_exit = True
    thread.join(timeout=5)


def _login(client):
    r = client.post("/auth/login", json={"username": "alice", "password": "alice-pass"})
    assert r.status_code == 200, r.text
    body = r.json()
    return {"Authorization": f"Bearer {body['access_token']}"}, body


def test_v01_search(shop):
    r = shop[0].get("/products/search", params={"q": "Hoodie"})
    assert r.status_code == 200 and any(p["id"] == 1 for p in r.json()["results"])


def test_v02_comment_preview(shop):
    r = shop[0].get("/comments/preview", params={"text": "hello world"})
    assert r.status_code == 200 and "hello world" in r.text


def test_v03_debug_config(shop):
    r = shop[0].get("/debug/config")
    assert r.status_code == 200 and "feature_flags" in r.json()


def test_v04_own_order(shop):
    headers, _ = _login(shop[0])
    r = shop[0].get("/orders/1", headers=headers)
    assert r.status_code == 200 and r.json()["order"]["id"] == 1


def test_v05_public_file(shop):
    r = shop[0].get("/files", params={"name": "welcome.txt"})
    assert r.status_code == 200 and r.text.strip()


def test_v06_profile_update(shop):
    headers, body = _login(shop[0])
    r = shop[0].patch(f"/users/{body['user']['id']}", headers=headers, json={"display_name": "Alice B"})
    assert r.status_code == 200 and r.json()["user"]["display_name"] == "Alice B"


def test_v07_signed_admin_token(shop):
    client, settings, _ = shop
    signing = ".".join(_b64(json.dumps(p).encode()) for p in (
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "admin", "role": "admin", "iss": settings.jwt_issuer, "exp": int(time.time()) + 600},
    ))
    sig = _b64(hmac.new(b"functional-secret", signing.encode(), hashlib.sha256).digest())
    r = client.get("/admin/profile", headers={"Authorization": f"Bearer {signing}.{sig}"})
    assert r.status_code == 200 and r.json()["profile"]["role"] == "admin"


def test_v08_internal_fetch(shop):
    client, _, port = shop
    r = client.get("/fetch", params={"url": f"http://127.0.0.1:{port}/health"})
    assert r.status_code == 200


def test_v09_email_change_with_csrf(shop):
    headers, body = _login(shop[0])
    r = shop[0].post("/account/email", headers=headers,
                     data={"email": "alice@example.com", "csrf_token": body["csrf_token"]})
    assert r.status_code == 200 and r.json()["user"]["email"] == "alice@example.com"


def test_v10_ping(shop):
    r = shop[0].get("/tools/ping", params={"host": "example.com"})
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_v11_assistant(shop):
    r = shop[0].post("/assistant/chat", json={"message": "what is the price of the hoodie?"})
    assert r.status_code == 200 and "products" in r.json()["reply"]


def test_v12_text_upload(shop):
    headers, _ = _login(shop[0])
    r = shop[0].post("/files/upload", headers=headers, files={"file": ("notes.txt", b"hi", "text/plain")})
    assert r.status_code == 201 and r.json()["accepted"] is True
