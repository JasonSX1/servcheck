import shutil
import socket

import pytest
from conftest import WebHandler, server

from servcheck.config import Options
from servcheck.diagnostics import audit, http, nmap, tcp, tls

pytestmark = pytest.mark.integration


def test_open_closed_policy_and_audit(web):
    assert tcp("127.0.0.1", web, 1, "open").status == "ok"
    assert tcp("127.0.0.1", web, 1, "closed").status == "finding"
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        closed = unused.getsockname()[1]
    assert tcp("127.0.0.1", closed, 1, "closed").status == "ok"
    result = audit("127.0.0.1", Options(ports=[web], required_open=[web], http_port=web))
    assert result.exit_code() == 0
    assert result.duration_ms < 2000
    assert any(c.id.startswith("http:") and c.status == "ok" for c in result.checks)


@pytest.mark.parametrize(
    ("path", "expected", "status"),
    [
        ("/", [200], "ok"),
        ("/auth", [401], "ok"),
        ("/auth", [200], "finding"),
        ("/error", [200], "finding"),
        ("/redirect", [200], "ok"),
        ("/loop", [200], "finding"),
        ("/foreign", [200], "inconclusive"),
    ],
)
def test_http_policy_redirects_and_scope(web, path, expected, status):
    result = http("localhost", "127.0.0.1", web, Options(http_path=path, http_statuses=expected))
    assert result.status == status
    assert "DO_NOT_RECORD" not in str(result)


@pytest.mark.parametrize(
    ("name", "days", "trusted", "expected"),
    [
        ("localhost", 90, True, "ok"),
        ("wrong.invalid", 90, True, "finding"),
        ("localhost", -1, True, "finding"),
        ("localhost", 5, True, "finding"),
        ("localhost", 90, False, "finding"),
    ],
)
def test_real_tls_certificates(certificates, name, days, trusted, expected):
    ca, make = certificates
    with server(WebHandler, make(name, days)) as instance:
        result = tls(
            "localhost", "127.0.0.1", instance.server_port, Options(ca_file=ca if trusted else None)
        )
        assert result.status == expected, result
        if expected == "ok":
            assert result.evidence["verified"] is True
            assert result.evidence["protocol"].startswith("TLS")


def test_port_open_is_not_tls(web):
    result = tls("localhost", "127.0.0.1", web, Options(timeout=0.2))
    assert result.status != "ok"


def test_real_nmap_loopback(web):
    if not shutil.which("nmap"):
        pytest.skip("Nmap não instalado")
    result = nmap("127.0.0.1", Options(ports=[web], required_open=[web]))
    assert result.status == "ok", result
    assert result.evidence["states"][web] == "open"


def test_egress_is_measured_from_executor(web):
    result = audit("127.0.0.1", Options(ports=[web], egress_host="127.0.0.1", egress_port=web))
    egress = [c for c in result.checks if c.id.startswith("egress:")]
    assert len(egress) == 1 and egress[0].status == "ok"


def test_application_marker_rejects_generic_200(web):
    result = http("localhost", "127.0.0.1", web, Options(http_body_contains="expected application"))
    assert result.status == "finding"
    assert result.evidence["body_marker_matched"] is False


def test_explicit_address_preserves_hostname_and_skips_dns(web):
    result = audit(
        "servcheck.test", Options(ports=[web], http_port=web, connect_address="127.0.0.1")
    )
    assert result.exit_code() == 0
    assert result.target == "servcheck.test"
    assert result.checks[0].status == "skipped"
