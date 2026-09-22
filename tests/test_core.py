import copy
import json
import socket
import sys

import pytest
from typer.testing import CliRunner

from servcheck.cli import app
from servcheck.config import Options, host, load_options, port_list
from servcheck.diagnostics import parse_nmap, resolve, tcp
from servcheck.inventory import nft_inventory
from servcheck.models import Audit, Check, utc_now, write_json
from servcheck.process import run
from servcheck.reports import compare, render_html

runner = CliRunner()


def collection():
    return Audit("localhost", "test", {}, [Check("http", "ok", "HTTP 200")], finished_at=utc_now())


@pytest.mark.parametrize(
    "value",
    ["-oX", "https://host", "a;echo", "host/path", "host\n", "*.example.org", "127.0.0.1/24"],
)
def test_host_rejects_options_and_urls(value):
    with pytest.raises(ValueError):
        host(value)


@pytest.mark.parametrize("value", ["localhost", "example.org", "127.0.0.1", "::1"])
def test_host_accepts_single_target(value):
    assert host(value) == value


@pytest.mark.parametrize("value", ["0", "65536", "80,abc", "", "-1"])
def test_port_validation(value):
    with pytest.raises(ValueError):
        port_list(value)


@pytest.mark.parametrize(
    "fields",
    [
        {"timeout": 0},
        {"timeout": float("nan")},
        {"required_open": [999]},
        {"required_open": [80], "required_closed": [80]},
        {"http_path": "/?token=secret"},
        {"http_statuses": [999]},
        {"nmap": "false"},
    ],
)
def test_configuration_validation(fields):
    with pytest.raises(ValueError):
        Options(**fields).validate()


def test_cli_config_overrides_file(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[audit]\nports=[1234]\ntimeout=3\nping=true\n")
    options = load_options(path, {"timeout": 0.5, "ping": False})
    assert options.ports == [1234] and options.timeout == 0.5 and options.ping is False
    path.write_text("[audit]\nunknown=1")
    with pytest.raises(ValueError):
        load_options(path, {})


def test_codes_prioritize_incomplete():
    data = collection()
    assert data.exit_code() == 0
    data.checks.append(Check("x", "finding", "x", "warning"))
    assert data.exit_code() == 1
    assert data.exit_code("critical") == 0
    data.checks.append(Check("y", "inconclusive", "y"))
    assert data.exit_code() == 3


def test_persist_validate_and_preserve_original(tmp_path):
    path = tmp_path / "audit.json"
    data = collection()
    write_json(path, data.to_dict())
    assert Audit.load(path).run_id == data.run_id
    assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        write_json(path, {})
    assert Audit.load(path).run_id == data.run_id


@pytest.mark.parametrize(
    "mutation",
    [
        lambda d: d.update(schema_version=99),
        lambda d: d.update(checks=[]),
        lambda d: d["checks"][0].update(status="healthy"),
        lambda d: d.update(checks=d["checks"] * 2),
        lambda d: d.update(scope=[]),
        lambda d: d.update(duration_ms=-1),
    ],
)
def test_bad_collection_rejected(tmp_path, mutation):
    data = collection().to_dict()
    mutation(data)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        Audit.load(path)


def test_html_escapes_external_content():
    data = collection()
    data.target = '<script>alert("x")</script>'
    data.checks[0].evidence = {"banner": '<img src=x onerror="alert(1)">'}
    rendered = render_html(data)
    assert "<script>" not in rendered and "<img " not in rendered
    assert "&lt;script&gt;" in rendered
    assert "Content-Security-Policy" in rendered


def test_comparison_rejects_different_scope():
    before = collection()
    after = copy.deepcopy(before)
    after.checks[0].status = "finding"
    assert compare(before, after)["changes"][0]["after"] == "finding"
    after.origin = "another"
    with pytest.raises(ValueError):
        compare(before, after)


def test_timeout_is_inconclusive_not_closed(monkeypatch):
    def timeout(*args, **kwargs):
        raise TimeoutError()

    monkeypatch.setattr(socket, "create_connection", timeout)
    result = tcp("127.0.0.1", 80, 0.1, "closed")
    assert result.status == "inconclusive" and result.evidence["state"] == "timeout"


def test_dns_failure_is_not_empty_healthy(monkeypatch):
    def missing(*args, **kwargs):
        raise socket.gaierror()

    monkeypatch.setattr(socket, "getaddrinfo", missing)
    with pytest.raises(socket.gaierror):
        resolve("missing.invalid", 0.1)


def test_nmap_parses_compressed_closed_ports():
    xml = '<nmaprun><host><address addr="127.0.0.1"/><ports><port protocol="tcp" portid="80"><state state="open"/></port><extraports state="closed" count="1"/></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
    assert parse_nmap(xml, "127.0.0.1", [80, 443]) == {80: "open", 443: "closed"}
    with pytest.raises(ValueError):
        parse_nmap(xml.replace('exit="success"', 'exit="error"'), "127.0.0.1", [80])
    with pytest.raises(ValueError):
        parse_nmap('<!ENTITY x "bad">' + xml, "127.0.0.1", [80])


def test_firewall_inventory_does_not_claim_rules_are_correct():
    result = nft_inventory(
        {
            "nftables": [
                {"chain": {"name": "input", "policy": "drop"}},
                {"rule": {"comment": "DO_NOT_COPY", "expr": []}},
            ]
        },
        "imported",
    )
    assert result.status == "inconclusive"
    assert result.evidence["rule_count"] == 1
    assert "DO_NOT_COPY" not in json.dumps(result.evidence)


def test_subprocess_limits_and_errors():
    assert run([sys.executable, "-c", "print('ok')"]).strip() == "ok"
    with pytest.raises(ValueError):
        run([sys.executable, "-c", "import time;time.sleep(2)"], timeout=0.1)
    with pytest.raises(ValueError):
        run([sys.executable, "-c", "print('x'*10000)"], limit=100)


def test_cli_version_and_invalid_inputs():
    assert runner.invoke(app, ["--version"]).exit_code == 0
    assert runner.invoke(app, ["audit", "https://wrong"]).exit_code == 2
    assert runner.invoke(app, ["inventory"]).exit_code == 2


@pytest.mark.parametrize("fmt", ["json", "html"])
def test_report_writes_real_file_without_network(tmp_path, monkeypatch, fmt):
    source, output = tmp_path / "audit.json", tmp_path / f"report.{fmt}"
    write_json(source, collection().to_dict())
    monkeypatch.setattr(
        socket, "create_connection", lambda *a, **k: pytest.fail("report abriu rede")
    )
    result = runner.invoke(
        app, ["report", "--input", str(source), "--format", fmt, "--output", str(output)]
    )
    assert result.exit_code == 0, result.output
    assert output.stat().st_size > 100
    assert (
        runner.invoke(app, ["report", "--input", str(source), "--format", "invalid"]).exit_code == 2
    )
    assert (
        runner.invoke(
            app,
            [
                "report",
                "--input",
                str(source),
                "--format",
                fmt,
                "--output",
                str(tmp_path / "missing" / "report"),
            ],
        ).exit_code
        == 3
    )
