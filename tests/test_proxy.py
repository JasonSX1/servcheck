import copy
import json
from http.server import BaseHTTPRequestHandler

import pytest
from conftest import server

from servcheck import proxy
from servcheck.models import load_json, write_json


@pytest.fixture
def npm(tmp_path):
    state = {"rows": {}, "writes": 0, "error": None, "certificates": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, data, status=200):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            if state["error"]:
                return self.reply({"message": "DO_NOT_EXPOSE_SERVER_SECRET"}, state["error"])
            if self.path == "/api/":
                return self.reply({"version": {"major": 2, "minor": 15, "revision": 1}})
            if self.path == "/api/nginx/proxy-hosts":
                return self.reply(list(state["rows"].values()))
            if self.path == "/api/nginx/certificates":
                return self.reply(state["certificates"])
            resource = int(self.path.rsplit("/", 1)[1])
            if "certificates" in self.path:
                return self.reply({"id": resource, "domain_names": ["127.0.0.1"]})
            return self.reply(
                state["rows"].get(resource, {}), 200 if resource in state["rows"] else 404
            )

        def do_POST(self):
            state["writes"] += 1
            if state["error"]:
                return self.reply({"message": "SECRET"}, state["error"])
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if "certificates" in self.path:
                cert = {"id": 17, "domain_names": data["domain_names"], "expires_on": "test"}
                state["certificates"].append(cert)
                return self.reply(cert, 201)
            row = {
                **data,
                "id": 1,
                "enabled": True,
                "meta": {"nginx_online": True},
                "advanced_config": "preserve",
            }
            state["rows"][1] = row
            return self.reply(row, 201)

        def do_PUT(self):
            state["writes"] += 1
            resource = int(self.path.rsplit("/", 1)[1])
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["rows"][resource].update(data)
            return self.reply(state["rows"][resource])

        def do_DELETE(self):
            state["writes"] += 1
            del state["rows"][int(self.path.rsplit("/", 1)[1])]
            return self.reply(True)

    token = tmp_path / "token"
    token.write_text("LOCAL_TEST_ONLY")
    token.chmod(0o600)
    with server(Handler) as instance:
        yield proxy.Client(f"http://127.0.0.1:{instance.server_port}", token), state, token


@pytest.mark.integration
def test_plan_apply_idempotency_and_rollback(npm, web, tmp_path):
    client, state, _ = npm
    data = proxy.plan(client, "127.0.0.1", "backend", 8080, verification_port=web)
    assert state["writes"] == 0
    path, journal = tmp_path / "plan.json", tmp_path / "journal.json"
    write_json(path, data)
    result = proxy.apply(client, proxy.read_plan(path, client), journal)
    assert result["stage"] == "verified" and state["writes"] == 1
    assert proxy.apply(client, data, tmp_path / "noop.json")["action"] == "noop"
    assert state["writes"] == 1
    assert proxy.rollback(client, journal)["stage"] == "rolled_back"
    assert not state["rows"]


@pytest.mark.integration
def test_update_preserves_unmanaged_fields_and_restores(npm, web, tmp_path):
    client, state, _ = npm
    data = proxy.plan(client, "127.0.0.1", "old", 8080, verification_port=web)
    proxy.apply(client, data, tmp_path / "create.json")
    original = copy.deepcopy(state["rows"][1])
    update = proxy.plan(client, "127.0.0.1", "new", 8081, verification_port=web)
    proxy.apply(client, update, tmp_path / "update.json")
    assert state["rows"][1]["advanced_config"] == "preserve"
    proxy.rollback(client, tmp_path / "update.json")
    assert state["rows"][1] == original


@pytest.mark.integration
def test_stale_plan_and_concurrent_changes_refused(npm, web, tmp_path):
    client, state, _ = npm
    data = proxy.plan(client, "127.0.0.1", "backend", 8080, verification_port=web)
    proxy.apply(client, data, tmp_path / "create.json")
    state["rows"][1]["forward_port"] = 9999
    with pytest.raises(ValueError, match="obsoleto"):
        proxy.apply(client, data, tmp_path / "again.json")
    with pytest.raises(ValueError, match="nova alteração"):
        proxy.rollback(client, tmp_path / "create.json")


def test_plan_tampering_and_credentials(npm, tmp_path):
    client, _, token = npm
    data = proxy.plan(client, "127.0.0.1", "backend", 8080)
    data["desired"]["forward_host"] = "tampered"
    path = tmp_path / "plan.json"
    write_json(path, data)
    with pytest.raises(ValueError, match="alterado"):
        proxy.read_plan(path, client)
    token.chmod(0o644)
    with pytest.raises(ValueError, match="privado"):
        proxy.Client(client.url, token)
    with pytest.raises(ValueError, match="HTTPS"):
        proxy.Client("http://remote.invalid:81", token)


@pytest.mark.parametrize("status", [401, 403, 500])
def test_api_errors_do_not_leak_body(npm, status):
    client, state, _ = npm
    state["error"] = status
    with pytest.raises(proxy.ApiError) as error:
        client.hosts()
    assert str(status) in str(error.value)
    assert "DO_NOT_EXPOSE" not in str(error.value)


@pytest.mark.integration
def test_failed_verification_keeps_recoverable_journal(npm, web, tmp_path):
    client, state, _ = npm
    data = proxy.plan(
        client, "127.0.0.1", "backend", 8080, verification_port=web, expected_status=401
    )
    journal = tmp_path / "partial.json"
    with pytest.raises(proxy.ApiError):
        proxy.apply(client, data, journal)
    assert load_json(journal)["stage"] == "configured_unverified"
    assert proxy.rollback(client, journal)["stage"] == "rolled_back"
    assert not state["rows"]


def test_unknown_mutation_refuses_automatic_rollback(npm, tmp_path):
    client, _, _ = npm
    path = tmp_path / "unknown.json"
    write_json(
        path, {"schema_version": 1, "api_url": client.url, "plan": {}, "stage": "mutation_started"}
    )
    with pytest.raises(ValueError, match="desconhecido"):
        proxy.rollback(client, path)


def test_certificate_request_is_not_https_success(npm, tmp_path):
    client, _, _ = npm
    state = proxy.request_certificate(client, "127.0.0.1", tmp_path / "cert.json")
    assert state["certificate_id"] == 17
    assert "validar TLS" in state["note"]
    with pytest.raises(ValueError, match="Já existe"):
        proxy.request_certificate(client, "127.0.0.1", tmp_path / "again.json")


@pytest.mark.integration
def test_rollback_refuses_change_to_unmanaged_configuration(npm, web, tmp_path):
    client, state, _ = npm
    data = proxy.plan(client, "127.0.0.1", "backend", 8080, verification_port=web)
    journal = tmp_path / "journal.json"
    proxy.apply(client, data, journal)
    state["rows"][1]["advanced_config"] = "new independent configuration"
    with pytest.raises(ValueError, match="nova alteração"):
        proxy.rollback(client, journal)


def test_cli_refuses_mutations_without_yes(npm, tmp_path):
    from typer.testing import CliRunner

    from servcheck.cli import app

    client, state, token = npm
    path = tmp_path / "plan.json"
    write_json(path, proxy.plan(client, "127.0.0.1", "backend", 8080))
    result = CliRunner().invoke(
        app,
        [
            "proxy",
            "--url",
            client.url,
            "--token-file",
            str(token),
            "apply",
            "--plan",
            str(path),
            "--journal",
            str(tmp_path / "journal.json"),
        ],
    )
    assert result.exit_code == 2 and state["writes"] == 0
