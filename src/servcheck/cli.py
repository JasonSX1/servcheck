import functools
import json
import sys
from pathlib import Path
from typing import Annotated

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import typer
from rich.console import Console

from servcheck import __version__, diagnostics, proxy, reports
from servcheck import inventory as inventory_module
from servcheck.config import load_options, port_list
from servcheck.evaluation import evaluate as evaluate_collection
from servcheck.models import Audit, write_json, write_text

app = typer.Typer(
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Diagnóstico verificável de serviços web. Somente alvos autorizados.",
)
proxy_app = typer.Typer(
    no_args_is_help=True, help="Planos e mudanças explícitas em NGINX Proxy Manager 2.15.1."
)
app.add_typer(proxy_app, name="proxy")
console = Console(highlight=False)
errors = Console(stderr=True, highlight=False)


def handled(fn):
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ValueError as exc:
            errors.print(f"Configuração/dados inválidos: {exc}", markup=False)
            raise typer.Exit(2) from None
        except (OSError, proxy.ApiError) as exc:
            errors.print(f"Operação incompleta: {exc}", markup=False)
            raise typer.Exit(3) from None

    return wrapped


@app.callback(invoke_without_command=True)
def main(version: Annotated[bool, typer.Option("--version", is_eager=True)] = False):
    if version:
        console.print(__version__)
        raise typer.Exit()


@app.command()
@handled
def audit(
    target: Annotated[str, typer.Argument(help="IP ou hostname único")] = "localhost",
    config: Annotated[Path | None, typer.Option(help="Arquivo TOML com seção [audit]")] = None,
    connect_address: str | None = None,
    ports: Annotated[
        str | None, typer.Option(help="Portas TCP separadas por vírgula, até 64")
    ] = None,
    required_open: str | None = None,
    required_closed: str | None = None,
    timeout: Annotated[float | None, typer.Option("--timeout", "-t")] = None,
    http_port: int | None = None,
    tls_port: int | None = None,
    http_tls: Annotated[bool | None, typer.Option("--http-tls/--no-http-tls")] = None,
    http_path: str | None = None,
    http_body_contains: str | None = None,
    http_statuses: str | None = None,
    ca_file: Path | None = None,
    ping: Annotated[bool | None, typer.Option("--ping/--no-ping")] = None,
    nmap: Annotated[bool | None, typer.Option("--nmap/--no-nmap")] = None,
    egress_host: Annotated[
        str | None, typer.Option(help="Destino controlado; mede TCP de saída deste executor")
    ] = None,
    egress_port: int | None = None,
    origin: str | None = None,
    fail_on: str | None = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Persiste a coleta JSON")
    ] = None,
    overwrite: bool = False,
):
    """Coleta dados reais; HTTP/TLS/Nmap são habilitados explicitamente."""
    overrides = {
        "connect_address": connect_address,
        "ports": port_list(ports) if ports is not None else None,
        "required_open": port_list(required_open) if required_open is not None else None,
        "required_closed": port_list(required_closed) if required_closed is not None else None,
        "timeout": timeout,
        "http_port": http_port,
        "tls_port": tls_port,
        "http_tls": http_tls,
        "http_path": http_path,
        "http_body_contains": http_body_contains,
        "http_statuses": [int(v) for v in http_statuses.split(",")] if http_statuses else None,
        "ca_file": str(ca_file) if ca_file else None,
        "ping": ping,
        "nmap": nmap,
        "egress_host": egress_host,
        "egress_port": egress_port,
        "origin": origin,
        "fail_on": fail_on,
    }
    opts = load_options(config, overrides)
    result = diagnostics.audit(target, opts)
    if output:
        write_json(output, result.to_dict(), overwrite)
        console.print(f"Coleta gravada: {output}", markup=False)
    reports.terminal(result, console)
    raise typer.Exit(result.exit_code(opts.fail_on))


@app.command()
@handled
def report(
    input_file: Annotated[Path, typer.Option("--input", "-i")],
    fmt: Annotated[str, typer.Option("--format", "-f")] = "terminal",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    overwrite: bool = False,
):
    """Renderiza uma coleta existente, sem repetir sondagens de rede."""
    if fmt not in {"terminal", "json", "html"}:
        raise ValueError("Formato deve ser terminal, json ou html")
    if fmt != "terminal" and output is None:
        raise ValueError("JSON/HTML exigem --output")
    if fmt == "terminal" and output:
        raise ValueError("Use redirecionamento do shell para terminal, ou selecione json/html")
    if output and output.resolve() == input_file.resolve():
        raise ValueError("Não sobrescreva a coleta de entrada")
    result = Audit.load(input_file)
    if fmt == "terminal":
        reports.terminal(result, console)
    elif fmt == "json":
        write_json(output, result.to_dict(), overwrite)
    else:
        write_text(output, reports.render_html(result), overwrite)
    if output:
        console.print(f"Relatório gravado: {output}", markup=False)


@app.command()
@handled
def compare(before: Path, after: Path, output: Path | None = None):
    """Compara coletas da mesma versão, alvo, origem e política."""
    result = reports.compare(Audit.load(before), Audit.load(after))
    if output:
        write_json(output, result)
    console.print(json.dumps(result, ensure_ascii=False, indent=2), markup=False)
    if result["incomplete"]:
        raise typer.Exit(3)


@app.command()
@handled
def evaluate(reference: Path, observation: Path, output: Annotated[Path, typer.Option()]):
    """Calcula métricas descritivas contra rótulos de auditoria independente."""
    data = evaluate_collection(reference, Audit.load(observation))
    write_json(output, data)
    console.print(json.dumps(data, ensure_ascii=False, indent=2), markup=False)
    if data["unclassified"]:
        raise typer.Exit(3)


@app.command()
@handled
def inventory(
    docker: bool = False,
    firewall: bool = False,
    nft_file: Path | None = None,
    origin: str = "",
    output: Path | None = None,
):
    """Lê Docker/nftables locais ou ruleset fornecido; não altera serviços."""
    if not any((docker, firewall, nft_file)):
        raise ValueError("Selecionar --docker, --firewall ou --nft-file")
    if firewall and nft_file:
        raise ValueError("Escolher coleta local --firewall ou arquivo --nft-file")
    result = inventory_module.inventory(docker, firewall, nft_file, origin)
    if output:
        write_json(output, result.to_dict())
    reports.terminal(result, console)
    raise typer.Exit(result.exit_code())


@proxy_app.callback()
@handled
def proxy_config(
    ctx: typer.Context,
    url: Annotated[str, typer.Option(envvar="SERVCHECK_NPM_URL")],
    token_file: Annotated[Path, typer.Option(envvar="SERVCHECK_NPM_TOKEN_FILE")],
    ca_file: Path | None = None,
):
    ctx.obj = proxy.Client(url, token_file, ca_file)


@proxy_app.command("plan")
@handled
def proxy_plan(
    ctx: typer.Context,
    domain: Annotated[str, typer.Option()],
    backend: Annotated[str, typer.Option()],
    port: Annotated[int, typer.Option()],
    output: Annotated[Path, typer.Option("--output", "-o")],
    certificate_id: int = 0,
    verification_port: int | None = None,
    expected_status: int = 200,
    expected_body: str | None = None,
    verification_address: str | None = None,
):
    """Consulta a API e grava plano revisável; não modifica o proxy."""
    data = proxy.plan(
        ctx.obj,
        domain,
        backend,
        port,
        certificate_id,
        verification_port,
        expected_status,
        expected_body,
        verification_address,
    )
    write_json(output, data)
    console.print(json.dumps(data, ensure_ascii=False, indent=2), markup=False)


@proxy_app.command("apply")
@handled
def proxy_apply(
    ctx: typer.Context,
    plan_file: Annotated[Path, typer.Option("--plan")],
    journal: Annotated[Path, typer.Option()],
    yes: bool = False,
):
    """Aplica plano explícito e valida configuração + HTTP/TLS externo."""
    if not yes:
        raise ValueError("Revisar o plano; aplicação exige --yes")
    result = proxy.apply(ctx.obj, proxy.read_plan(plan_file, ctx.obj), journal)
    console.print(
        f"Resultado verificado: {result.get('stage', result.get('action'))}", markup=False
    )


@proxy_app.command("rollback")
@handled
def proxy_rollback(ctx: typer.Context, journal: Annotated[Path, typer.Option()], yes: bool = False):
    """Reverte apenas a alteração registrada, se não houver mudança posterior."""
    if not yes:
        raise ValueError("Restauração exige --yes")
    state = proxy.rollback(ctx.obj, journal)
    console.print(state["note"], markup=False)


@proxy_app.command("certificate")
@handled
def certificate(
    ctx: typer.Context,
    domain: Annotated[str, typer.Option()],
    journal: Annotated[Path, typer.Option()],
    yes: bool = False,
):
    """Solicita certificado HTTP-01 via NPM; exige domínio e emissão autorizados."""
    if not yes:
        raise ValueError(
            "Emissão pública exige --yes; conferir domínio, porta 80 e termos do provedor no NPM"
        )
    state = proxy.request_certificate(ctx.obj, domain, journal)
    console.print(
        f"Certificado criado na API: ID {state['certificate_id']}. Validar TLS ao associar ao host.",
        markup=False,
    )
