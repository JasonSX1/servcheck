import errno
import ipaddress
import queue
import socket
import ssl
import threading
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from http import client as http_client
from urllib.parse import urlsplit

from servcheck.config import Options, host
from servcheck.models import Audit, Check, local_origin, utc_now
from servcheck.process import run


def resolve(target: str, timeout: float) -> list[str]:
    try:
        return [str(ipaddress.ip_address(target))]
    except ValueError:
        pass
    result = queue.Queue(maxsize=1)

    def worker():
        try:
            addresses = sorted(
                {row[4][0] for row in socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)}
            )
            result.put(addresses)
        except OSError as exc:
            result.put(exc)

    threading.Thread(target=worker, daemon=True).start()
    try:
        value = result.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError("Timeout DNS") from exc
    if isinstance(value, Exception):
        raise value
    if not value or len(value) > 16:
        raise ValueError("DNS sem endereços ou acima do limite de 16 IPs")
    return value


def tcp(address: str, port: int, timeout: float, expected: str | None = None) -> Check:
    start = time.monotonic()
    evidence = {"address": address, "port": port, "expected": expected}
    try:
        with socket.create_connection((address, port), timeout):
            state = "open"
    except ConnectionRefusedError:
        state = "closed"
    except TimeoutError:
        state = "timeout"
    except OSError as exc:
        state = "unreachable" if exc.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH} else "error"
    evidence["state"] = state
    if state in {"timeout", "unreachable", "error"}:
        status, severity = "inconclusive", "warning"
    elif expected and expected != state:
        status, severity = "finding", "critical"
    else:
        status, severity = "ok", "info"
    return Check(
        f"tcp:{address}:{port}",
        status,
        f"TCP {port}: {state}",
        severity,
        evidence,
        "Conferir serviço, rota e política; timeout não identifica regra de firewall."
        if status != "ok"
        else "",
        (time.monotonic() - start) * 1000,
    )


def tls(target: str, address: str, port: int, opts: Options) -> Check:
    start = time.monotonic()
    evidence = {"address": address, "port": port, "server_name": target}
    try:
        context = ssl.create_default_context(cafile=opts.ca_file)
        with socket.create_connection((address, port), opts.timeout) as raw:
            with context.wrap_socket(raw, server_hostname=target) as conn:
                cert = conn.getpeercert()
                expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
                days = (expires - datetime.now(UTC)).total_seconds() / 86400
                evidence.update(
                    protocol=conn.version(),
                    expires_at=expires.isoformat(),
                    days_remaining=round(days, 2),
                    verified=True,
                )
                status = "finding" if days < opts.expiry_days else "ok"
                summary = (
                    "Certificado próximo de expirar"
                    if status == "finding"
                    else "TLS e identidade verificados"
                )
                severity = "warning" if status == "finding" else "info"
    except ssl.SSLCertVerificationError as exc:
        evidence.update(verified=False, verify_code=exc.verify_code)
        status, severity, summary = (
            "finding",
            "critical",
            "Certificado inválido para identidade/cadeia/validade exigidas",
        )
    except (ssl.SSLError, ConnectionRefusedError, ConnectionResetError):
        evidence["verified"] = False
        status, severity, summary = "finding", "critical", "Não foi possível estabelecer TLS válido"
    except OSError:
        status, severity, summary = (
            "inconclusive",
            "warning",
            "TLS sem resposta ou conexão indisponível",
        )
    return Check(
        f"tls:{address}:{port}",
        status,
        summary,
        severity,
        evidence,
        "Revisar certificado, nome e cadeia; não desabilitar a validação."
        if status != "ok"
        else "",
        (time.monotonic() - start) * 1000,
    )


def http(target: str, address: str, port: int, opts: Options) -> Check:
    start = time.monotonic()
    evidence = {
        "address": address,
        "port": port,
        "tls": opts.http_tls,
        "path": opts.http_path,
        "expected_statuses": opts.http_statuses,
        "responses": [],
    }
    path = opts.http_path
    status, severity, summary = "inconclusive", "warning", "HTTP sem resposta válida"
    try:
        for _ in range(6):
            conn = http_client.HTTPConnection(target, port, timeout=opts.timeout)
            try:
                conn.sock = socket.create_connection((address, port), opts.timeout)
                if opts.http_tls:
                    context = ssl.create_default_context(cafile=opts.ca_file)
                    conn.sock = context.wrap_socket(conn.sock, server_hostname=target)
                conn.request(
                    "GET", path, headers={"User-Agent": "servcheck/0.1.0", "Connection": "close"}
                )
                response = conn.getresponse()
                evidence["responses"].append(response.status)
                if response.status in opts.http_statuses:
                    status, severity, summary = "ok", "info", f"HTTP {response.status} esperado"
                    if opts.http_body_contains:
                        body = response.read(65537)
                        matches = opts.http_body_contains.encode("utf-8") in body[:65536]
                        evidence["body_marker_matched"] = matches
                        evidence["body_limit_bytes"] = 65536
                        if not matches:
                            status, severity, summary = (
                                "finding",
                                "critical",
                                "HTTP respondeu, mas marcador da aplicação não foi encontrado nos primeiros 64 KiB",
                            )
                    break
                location = response.getheader("Location")
                if response.status not in {301, 302, 303, 307, 308} or not location:
                    status, severity, summary = (
                        "finding",
                        "critical",
                        f"HTTP {response.status} fora da política",
                    )
                    break
                parsed = urlsplit(location)
                scheme = "https" if opts.http_tls else "http"
                if (
                    parsed.username
                    or parsed.password
                    or parsed.query
                    or parsed.fragment
                    or (parsed.scheme and parsed.scheme != scheme)
                    or (parsed.hostname and parsed.hostname != target)
                    or (
                        parsed.netloc
                        and (parsed.port or (443 if scheme == "https" else 80)) != port
                    )
                ):
                    summary = "Redirecionamento fora da origem/escopo; não seguido"
                    break
                next_path = parsed.path or "/"
                if not next_path.startswith("/") or any(c in next_path for c in "\r\n"):
                    summary = "Redirecionamento não suportado"
                    break
                path = next_path
            finally:
                conn.close()
        else:
            status, severity, summary = (
                "finding",
                "warning",
                "Limite de redirecionamentos HTTP excedido",
            )
    except ssl.SSLCertVerificationError:
        status, severity, summary = "finding", "critical", "HTTPS com certificado inválido"
    except (ConnectionRefusedError, ConnectionResetError, ssl.SSLError, http_client.HTTPException):
        status, severity, summary = "finding", "critical", "Serviço não respondeu HTTP/HTTPS válido"
    except (OSError, ValueError):
        status, severity, summary = (
            "inconclusive",
            "warning",
            "HTTP indisponível ou resposta inválida",
        )
    return Check(
        f"http:{address}:{port}",
        status,
        summary,
        severity,
        evidence,
        "Conferir aplicação, proxy e resposta prevista na política." if status != "ok" else "",
        (time.monotonic() - start) * 1000,
    )


def parse_nmap(xml: str, address: str, ports: list[int]) -> dict[int, str]:
    if "<!ENTITY" in xml.upper():
        raise ValueError("XML com entidades não permitido")
    try:
        root = ET.fromstring(xml)
        finished = root.find("runstats/finished")
        if finished is None or finished.get("exit") != "success":
            raise ValueError("Nmap não concluiu a varredura")
        node = next(
            (
                h
                for h in root.findall("host")
                if any(a.get("addr") == address for a in h.findall("address"))
            ),
            None,
        )
        if node is None:
            raise ValueError("Nmap não retornou o alvo")
        results = {}
        for p in node.findall("ports/port"):
            if p.get("protocol") == "tcp" and p.find("state") is not None:
                results[int(p.get("portid"))] = p.find("state").get("state")
        missing = set(ports) - results.keys()
        extra = node.findall("ports/extraports")
        if missing and len(extra) == 1 and int(extra[0].get("count", "0")) == len(missing):
            results.update(dict.fromkeys(missing, extra[0].get("state")))
        if not set(ports).issubset(results) or any(
            results[p]
            not in {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
            for p in ports
        ):
            raise ValueError("Nmap retornou portas incompletas/estados inválidos")
        return {p: results[p] for p in ports}
    except (ET.ParseError, TypeError) as exc:
        raise ValueError("XML Nmap inválido") from exc


def nmap(address: str, opts: Options) -> Check:
    start = time.monotonic()
    argv = [
        "nmap",
        "-sT",
        "-Pn",
        "-n",
        "--reason",
        "--host-timeout",
        "20s",
        "-p",
        ",".join(map(str, opts.ports)),
        "-oX",
        "-",
    ]
    if ":" in address:
        argv.append("-6")
    argv.append(address)
    try:
        states = parse_nmap(run(argv, timeout=25), address, opts.ports)
        mismatches = [
            p
            for p, state in states.items()
            if (p in opts.required_open and state == "closed")
            or (p in opts.required_closed and state == "open")
        ]
        unknown = any(s not in {"open", "closed"} for s in states.values())
        status = "inconclusive" if unknown else "finding" if mismatches else "ok"
        return Check(
            f"nmap:{address}",
            status,
            "Varredura TCP Nmap",
            "critical" if mismatches else "info",
            {"address": address, "states": states, "policy_mismatches": mismatches},
            duration_ms=(time.monotonic() - start) * 1000,
        )
    except (OSError, ValueError) as exc:
        return Check(
            f"nmap:{address}",
            "error",
            "Nmap indisponível ou varredura incompleta",
            "warning",
            {"error_type": type(exc).__name__},
            "Instalar Nmap e conferir permissões; nenhuma conclusão de saúde foi produzida.",
        )


def ping(address: str, timeout: float) -> Check:
    try:
        argv = ["ping", "-c", "1", address]
        if ":" in address:
            import platform

            argv = (
                ["ping6", "-c", "1", address]
                if platform.system() == "Darwin"
                else ["ping", "-6", "-c", "1", address]
            )
        run(argv, timeout=timeout)
        return Check(f"ping:{address}", "ok", "ICMP respondeu", evidence={"address": address})
    except (OSError, ValueError):
        return Check(
            f"ping:{address}",
            "inconclusive",
            "ICMP sem resposta ou indisponível; não prova queda",
            "warning",
            {"address": address},
        )


def egress(opts: Options) -> list[Check]:
    try:
        addresses = resolve(opts.egress_host, opts.timeout)
    except (OSError, ValueError):
        return [Check("egress:dns", "inconclusive", "Destino de saída não resolvido", "warning")]
    checks = []
    for address in addresses:
        result = tcp(address, opts.egress_port, opts.timeout, "open")
        result.id = f"egress:{address}:{opts.egress_port}"
        result.evidence["target"] = opts.egress_host
        result.summary = "Saída do executor: " + result.summary
        checks.append(result)
    return checks


def audit(target: str, opts: Options) -> Audit:
    target = host(target)
    opts.validate()
    start = time.monotonic()
    result = Audit(target, local_origin(opts.origin), opts.scope())
    dns_start = time.monotonic()
    try:
        result.resolved_addresses = (
            [opts.connect_address] if opts.connect_address else resolve(target, opts.timeout)
        )
        result.checks.append(
            Check(
                "dns",
                "skipped" if opts.connect_address else "ok",
                "DNS não testado: IP de conexão explícito"
                if opts.connect_address
                else "Endereços do alvo identificados",
                evidence={
                    "addresses": result.resolved_addresses,
                    "literal_ip": target in result.resolved_addresses,
                },
                duration_ms=(time.monotonic() - dns_start) * 1000,
            )
        )
    except (OSError, ValueError) as exc:
        result.checks.append(
            Check(
                "dns",
                "inconclusive",
                "Alvo não resolvido",
                "warning",
                {"error_type": type(exc).__name__},
            )
        )
    for address in result.resolved_addresses:
        for port in opts.ports:
            expected = (
                "open"
                if port in opts.required_open
                else "closed"
                if port in opts.required_closed
                else None
            )
            result.checks.append(tcp(address, port, opts.timeout, expected))
        if opts.http_port:
            result.checks.append(http(target, address, opts.http_port, opts))
        if opts.tls_port:
            result.checks.append(tls(target, address, opts.tls_port, opts))
        if opts.ping:
            result.checks.append(ping(address, opts.timeout))
        if opts.nmap:
            result.checks.append(nmap(address, opts))
    for name, enabled in (
        ("http", opts.http_port),
        ("tls", opts.tls_port),
        ("ping", opts.ping),
        ("nmap", opts.nmap),
        ("egress", opts.egress_host),
    ):
        if not enabled:
            result.checks.append(
                Check(f"scope:{name}", "skipped", f"{name}: fora do escopo selecionado")
            )
    if opts.egress_host:
        result.checks.extend(egress(opts))
    result.finished_at = utc_now()
    result.duration_ms = round((time.monotonic() - start) * 1000, 3)
    return result
