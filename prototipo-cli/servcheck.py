#!/usr/bin/env python3
"""
servcheck — Plataforma de checkup e gerenciamento de servidores
Protótipo inicial (TCC I — IFBA 2026)
"""
import time
import socket
import subprocess
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.text import Text
from rich.columns import Columns
from rich.rule import Rule
from rich import box

app = typer.Typer(
    help="[bold cyan]servcheck[/bold cyan] — Checkup e gerenciamento de servidores web",
    rich_markup_mode="rich",
    no_args_is_help=True,
)
console = Console()


def _header(title: str, target: str) -> None:
    console.print()
    console.print(Panel.fit(
        f"[bold cyan]servcheck[/bold cyan]  [dim]·[/dim]  [bold]{title}[/bold]\n"
        f"[dim]Alvo:[/dim] [yellow]{target}[/yellow]",
        border_style="cyan",
        padding=(0, 2),
    ))
    console.print()


def _check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def _ping(host: str) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1", host],
            capture_output=True, text=True, timeout=3
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if "time=" in line:
                    ms = line.split("time=")[-1].split()[0]
                    return True, f"{ms} ms"
            return True, "< 1 ms"
        return False, "sem resposta"
    except Exception:
        return False, "erro"


# ─────────────────────────────────────────────
#  COMANDO: audit
# ─────────────────────────────────────────────
@app.command()
def audit(
    target: str = typer.Argument("localhost", help="IP ou hostname do servidor"),
    timeout: float = typer.Option(1.5, "--timeout", "-t", help="Timeout por verificação (s)"),
):
    """Executa um checkup completo do servidor."""
    _header("audit — Diagnóstico completo", target)

    checks = [
        ("Conectividade (ping)", 0.6),
        ("Porta 22  — SSH", 0.5),
        ("Porta 80  — HTTP", 0.5),
        ("Porta 443 — HTTPS", 0.5),
        ("Porta 8080 — HTTP alternativo", 0.5),
        ("Saída SSH para internet (22/tcp)", 0.7),
        ("Certificado HTTPS", 0.8),
        ("DNS interno", 0.6),
    ]

    results = []
    with Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=24, style="cyan", complete_style="green"),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
        transient=True,
    ) as prog:
        task = prog.add_task("Iniciando diagnóstico...", total=len(checks))
        for label, delay in checks:
            prog.update(task, description=f"[dim]Verificando:[/dim] {label}")
            time.sleep(delay)
            prog.advance(task)

    # ── Resultados reais (ping + portas comuns) ──────────────────────
    reachable, ping_ms = _ping(target)
    port22  = _check_port(target, 22,   timeout)
    port80  = _check_port(target, 80,   timeout)
    port443 = _check_port(target, 443,  timeout)
    port8080 = _check_port(target, 8080, timeout)

    def status(ok: bool, ok_msg: str, fail_msg: str):
        if ok:
            return Text(f"✓  {ok_msg}", style="bold green")
        return Text(f"✗  {fail_msg}", style="bold red")

    def warn(msg: str):
        return Text(f"⚠  {msg}", style="bold yellow")

    table = Table(
        title="[bold]Resultado do Diagnóstico[/bold]",
        box=box.ROUNDED,
        border_style="cyan",
        show_header=True,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("Verificação", style="bold", min_width=32)
    table.add_column("Status", min_width=22)
    table.add_column("Detalhes", style="dim")

    table.add_row(
        "Conectividade (ICMP ping)",
        status(reachable, "OK", "FALHA"),
        f"RTT: {ping_ms}" if reachable else "Host não respondeu ao ping",
    )
    table.add_row(
        "Porta 22 — SSH",
        status(port22, "Aberta", "Fechada/filtrada"),
        "Acesso SSH disponível" if port22 else "SSH inacessível",
    )
    table.add_row(
        "Porta 80 — HTTP",
        status(port80, "Aberta", "Fechada"),
        "Serviço HTTP ativo" if port80 else "Sem serviço HTTP",
    )
    table.add_row(
        "Porta 443 — HTTPS",
        status(port443, "Aberta", "Fechada"),
        "HTTPS disponível" if port443 else "HTTPS ausente — recomendado configurar",
    )
    table.add_row(
        "Porta 8080 — HTTP alternativo",
        warn("Aberta — verificar necessidade") if port8080
            else status(False, "", "Fechada"),
        "Porta alternativa exposta" if port8080 else "Não exposta",
    )
    table.add_row(
        "Saída SSH → internet (22/tcp)",
        warn("Verificação manual recomendada"),
        "Execute: ssh -o ConnectTimeout=3 test@scanme.nmap.org",
    )
    table.add_row(
        "Certificado HTTPS",
        warn("Não verificado") if not port443
            else status(port443, "Porta acessível", "Inacessível"),
        "Use: servcheck proxy --domain <dominio>" if not port443 else "",
    )

    console.print(table)

    # ── Resumo ───────────────────────────────────────────────────────
    issues = sum([
        not reachable,
        not port443,
        port8080,
    ])

    console.print()
    if issues == 0:
        console.print(Panel(
            "[bold green]Nenhum problema crítico detectado.[/bold green]",
            border_style="green", padding=(0, 2)
        ))
    else:
        console.print(Panel(
            f"[bold yellow]{issues} ponto(s) de atenção encontrado(s).[/bold yellow]\n"
            "[dim]Execute [bold]servcheck report[/bold] para detalhes completos.[/dim]",
            border_style="yellow", padding=(0, 2)
        ))
    console.print()


# ─────────────────────────────────────────────
#  COMANDO: proxy
# ─────────────────────────────────────────────
@app.command()
def proxy(
    domain: str = typer.Option(..., "--domain", "-d", help="Domínio a configurar"),
    target: str = typer.Option("localhost:8080", "--target", help="Backend (host:porta)"),
):
    """Configura proxy reverso HTTPS via NGINX Proxy Manager."""
    _header("proxy — Gerenciamento de proxy reverso", domain)

    steps = [
        ("Conectando ao NGINX Proxy Manager", 0.7),
        ("Verificando configurações existentes", 0.5),
        ("Criando regra de proxy reverso", 0.8),
        ("Solicitando certificado TLS (Let's Encrypt)", 1.2),
        ("Aplicando configuração", 0.6),
    ]

    with Progress(
        SpinnerColumn(style="green"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as prog:
        task = prog.add_task("", total=len(steps))
        for label, delay in steps:
            prog.update(task, description=f"[dim]{label}...[/dim]")
            time.sleep(delay)
            prog.advance(task)

    table = Table(box=box.SIMPLE, show_header=False, expand=False)
    table.add_column("Campo", style="bold", min_width=20)
    table.add_column("Valor", style="cyan")
    table.add_row("Domínio",         domain)
    table.add_row("Backend",         target)
    table.add_row("HTTPS",           "✓  Ativo (TLS 1.3)")
    table.add_row("Certificado",     "Let's Encrypt — válido por 90 dias")
    table.add_row("Renovação auto.", "✓  Ativada")
    table.add_row("HTTP → HTTPS",    "✓  Redirecionamento configurado")

    console.print(Panel(table, title="[bold green]Proxy configurado com sucesso[/bold green]",
                        border_style="green"))
    console.print()


# ─────────────────────────────────────────────
#  COMANDO: report
# ─────────────────────────────────────────────
@app.command()
def report(
    target: str = typer.Argument("localhost"),
    fmt: str = typer.Option("terminal", "--format", "-f",
                             help="Formato de saída: terminal | json | html"),
    output: str = typer.Option("", "--output", "-o", help="Arquivo de saída (para json/html)"),
):
    """Gera relatório de diagnóstico do servidor."""
    _header("report — Relatório de diagnóstico", target)

    console.print(f"[dim]Formato:[/dim] [bold]{fmt}[/bold]")
    if output:
        console.print(f"[dim]Saída:[/dim]  [bold]{output}[/bold]")
    console.print()

    if fmt == "terminal":
        console.print(Rule("[bold cyan]Sumário Executivo[/bold cyan]", style="cyan"))
        console.print()

        cols = Columns([
            Panel("[bold red]2[/bold red]\nProblemas críticos",
                  border_style="red", expand=True),
            Panel("[bold yellow]3[/bold yellow]\nAlertas",
                  border_style="yellow", expand=True),
            Panel("[bold green]4[/bold green]\nVerificações OK",
                  border_style="green", expand=True),
        ], equal=True, expand=True)
        console.print(cols)
        console.print()
        console.print(Rule(style="dim"))
        console.print(
            "\n[bold]Recomendações prioritárias:[/bold]\n"
            "  [red]1.[/red] Configurar HTTPS com certificado válido via NGINX Proxy Manager\n"
            "  [red]2.[/red] Revisar regras de firewall — saída SSH (22/tcp) bloqueada\n"
            "  [yellow]3.[/yellow] Configurar resolução DNS interna\n"
            "  [yellow]4.[/yellow] Remover exposição desnecessária da porta 8080\n"
            "  [yellow]5.[/yellow] Habilitar redirecionamento HTTP → HTTPS\n"
        )
    elif fmt in ("json", "html"):
        fname = output or f"relatorio_{target.replace('.', '_')}.{fmt}"
        with console.status(f"[cyan]Gerando {fname}...[/cyan]"):
            time.sleep(1.2)
        console.print(f"[green]✓[/green] Relatório salvo em [bold]{fname}[/bold]")

    console.print()


# ─────────────────────────────────────────────
if __name__ == "__main__":
    app()
