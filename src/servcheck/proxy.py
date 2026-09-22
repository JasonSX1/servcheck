import hashlib
import json
import os
import ssl
import stat
import time
from http import client as http_client
from pathlib import Path
from urllib.parse import urlsplit

from servcheck.config import Options, host, validate_ports
from servcheck.diagnostics import http, resolve, tls
from servcheck.models import load_json, utc_now, write_json

NPM_VERSION = "2.15.1"
FIELDS = (
    "domain_names",
    "forward_scheme",
    "forward_host",
    "forward_port",
    "certificate_id",
    "ssl_forced",
)


class ApiError(Exception):
    pass


class Client:
    def __init__(self, url: str, token_file: Path, ca_file: Path | None = None):
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ValueError("URL NPM deve ser a origem http(s), sem credenciais, caminho ou query")
        if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("API NPM remota exige HTTPS; para túnel use loopback")
        metadata = token_file.stat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_mode & 0o077
            or metadata.st_uid != os.getuid()
        ):
            raise ValueError("Token deve ser arquivo privado do usuário (chmod 600)")
        token = token_file.read_text().strip()
        if not token or len(token) > 16000 or any(c.isspace() for c in token):
            raise ValueError("Arquivo de token inválido")
        self.url = url.rstrip("/")
        self.parsed = parsed
        self.token = token
        self.ca_file = str(ca_file) if ca_file else None
        self.ca_sha256 = hashlib.sha256(ca_file.read_bytes()).hexdigest() if ca_file else "system"

    def request(self, method: str, path: str, body: dict | None = None, timeout: float = 15):
        conn = (
            http_client.HTTPSConnection(
                self.parsed.hostname,
                self.parsed.port,
                timeout=timeout,
                context=ssl.create_default_context(cafile=self.ca_file),
            )
            if self.parsed.scheme == "https"
            else http_client.HTTPConnection(self.parsed.hostname, self.parsed.port, timeout=timeout)
        )
        try:
            conn.request(
                method,
                "/api" + path,
                body=json.dumps(body) if body is not None else None,
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            raw = response.read(2_000_001)
            if response.status not in {200, 201}:
                raise ApiError(
                    f"API NPM HTTP {response.status}; detalhes externos omitidos para proteger credenciais"
                )
            if len(raw) > 2_000_000:
                raise ApiError("Resposta NPM excedeu limite")
            return json.loads(raw)
        except (OSError, http_client.HTTPException, ValueError) as exc:
            raise ApiError(
                "API NPM sem resposta válida; em escrita, consultar journal antes de repetir"
            ) from exc
        finally:
            conn.close()

    def check_version(self):
        data = self.request("GET", "/")
        try:
            version = ".".join(str(data["version"][k]) for k in ("major", "minor", "revision"))
        except (KeyError, TypeError) as exc:
            raise ApiError("Resposta de versão NPM inválida") from exc
        if version != NPM_VERSION:
            raise ApiError(
                f"Adaptador testado para NPM {NPM_VERSION}; versão diferente requer validar contrato"
            )

    def hosts(self) -> list[dict]:
        values = self.request("GET", "/nginx/proxy-hosts")
        if not isinstance(values, list) or any(
            not isinstance(row, dict)
            or type(row.get("id")) is not int
            or not isinstance(row.get("domain_names"), list)
            for row in values
        ):
            raise ApiError("Lista de hosts NPM inválida")
        return values


def snapshot(row: dict) -> dict:
    try:
        result = {key: row[key] for key in FIELDS}
        result["ssl_forced"] = bool(result["ssl_forced"])
        return result
    except KeyError as exc:
        raise ApiError("Host NPM com contrato incompleto") from exc


def digest(data: dict) -> str:
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def fingerprint(row: dict) -> str:
    fields = (
        *FIELDS,
        "advanced_config",
        "access_list_id",
        "enabled",
        "locations",
        "hsts_enabled",
        "hsts_subdomains",
        "http2_support",
        "allow_websocket_upgrade",
        "block_exploits",
        "caching_enabled",
        "trust_forwarded_proto",
    )
    return digest({key: row.get(key) for key in fields})


def plan(
    client: Client,
    domain: str,
    backend: str,
    port: int,
    certificate_id: int = 0,
    verification_port: int | None = None,
    expected_status: int = 200,
    expected_body: str | None = None,
    verification_address: str | None = None,
) -> dict:
    domain, backend = host(domain), host(backend)
    validate_ports([port])
    if type(certificate_id) is not int or certificate_id < 0 or not 100 <= expected_status <= 599:
        raise ValueError("Certificado/status inválido")
    verify_port = verification_port or (443 if certificate_id else 80)
    validate_ports([verify_port])
    Options(http_body_contains=expected_body, connect_address=verification_address).validate()
    client.check_version()
    found = [row for row in client.hosts() if domain in row["domain_names"]]
    if len(found) > 1 or (
        found and (found[0]["domain_names"] != [domain] or not found[0].get("enabled"))
    ):
        raise ValueError("Host duplicado, compartilhado ou desativado; requer revisão manual")
    if certificate_id:
        cert = client.request("GET", f"/nginx/certificates/{certificate_id}")
        if not isinstance(cert, dict) or domain not in cert.get("domain_names", []):
            raise ValueError(
                "Certificado não inclui exatamente o domínio; wildcard exige revisão manual"
            )
    desired = {
        "domain_names": [domain],
        "forward_scheme": "http",
        "forward_host": backend,
        "forward_port": port,
        "certificate_id": certificate_id,
        "ssl_forced": bool(certificate_id),
    }
    before = snapshot(found[0]) if found else None
    data = {
        "schema_version": 1,
        "npm_version": NPM_VERSION,
        "api_url": client.url,
        "ca_sha256": client.ca_sha256,
        "created_at": utc_now(),
        "resource_id": found[0]["id"] if found else None,
        "before": before,
        "desired": desired,
        "action": "noop" if before == desired else "update" if before else "create",
        "verification_port": verify_port,
        "expected_status": expected_status,
        "expected_body": expected_body,
        "verification_address": verification_address,
    }
    return {**data, "sha256": digest(data)}


def read_plan(path: Path, client: Client) -> dict:
    return validate_plan(load_json(path), client)


def validate_plan(data: dict, client: Client) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Plano inválido")
    data = data.copy()
    checksum = data.pop("sha256", None)
    if (
        digest(data) != checksum
        or data.get("schema_version") != 1
        or data.get("npm_version") != NPM_VERSION
        or data.get("api_url") != client.url
        or data.get("ca_sha256") != client.ca_sha256
    ):
        raise ValueError("Plano alterado, versão ou origem incompatível")
    if data.get("action") not in {"create", "update", "noop"} or not isinstance(
        data.get("desired"), dict
    ):
        raise ValueError("Ação/plano inválido")
    desired = data["desired"]
    if set(desired) != set(FIELDS) or len(desired.get("domain_names", [])) != 1:
        raise ValueError("Campos de plano inválidos")
    host(desired["domain_names"][0])
    host(desired["forward_host"])
    validate_ports([desired["forward_port"], data["verification_port"]])
    if (
        desired["forward_scheme"] != "http"
        or type(desired["certificate_id"]) is not int
        or desired["certificate_id"] < 0
        or desired["ssl_forced"] != bool(desired["certificate_id"])
    ):
        raise ValueError("Configuração de plano inválida")
    if type(data.get("expected_status")) is not int or not 100 <= data["expected_status"] <= 599:
        raise ValueError("Status de verificação inválido")
    Options(
        http_body_contains=data.get("expected_body"),
        connect_address=data.get("verification_address"),
    ).validate()
    before = data.get("before")
    if before is not None and (
        not isinstance(before, dict)
        or set(before) != set(FIELDS)
        or before["domain_names"] != desired["domain_names"]
    ):
        raise ValueError("Snapshot anterior inválido")
    if before is not None and (
        type(data.get("resource_id")) is not int or data["resource_id"] <= 0
    ):
        raise ValueError("ID anterior inválido")
    return {**data, "sha256": checksum}


def verify(client: Client, resource_id: int, data: dict) -> dict:
    for attempt in range(6):
        try:
            return verify_once(client, resource_id, data)
        except (ApiError, OSError):
            if attempt == 5:
                raise
            time.sleep(0.25)
    raise ApiError("Verificação não concluída")


def verify_once(client: Client, resource_id: int, data: dict) -> dict:
    row = client.request("GET", f"/nginx/proxy-hosts/{resource_id}")
    if (
        not isinstance(row, dict)
        or snapshot(row) != data["desired"]
        or not row.get("enabled")
        or row.get("meta", {}).get("nginx_online") is not True
    ):
        raise ApiError("Configuração aplicada não confirmada como online pelo NPM")
    desired = data["desired"]
    target = desired["domain_names"][0]
    opts = Options(
        http_port=data["verification_port"],
        tls_port=data["verification_port"] if desired["certificate_id"] else None,
        http_tls=bool(desired["certificate_id"]),
        http_statuses=[data["expected_status"]],
        http_body_contains=data.get("expected_body"),
        expiry_days=0,
        ca_file=client.ca_file,
    )
    checks = []
    addresses = (
        [data["verification_address"]]
        if data.get("verification_address")
        else resolve(target, opts.timeout)
    )
    for address in addresses:
        checks.append(http(target, address, opts.http_port, opts))
        if opts.tls_port:
            checks.append(tls(target, address, opts.tls_port, opts))
    if not checks or any(c.status != "ok" for c in checks):
        raise ApiError(
            "Configuração presente, mas HTTP/TLS externo não validado; consultar journal"
        )
    return {
        "verified_at": utc_now(),
        "checks": [{"id": c.id, "status": c.status, "evidence": c.evidence} for c in checks],
    }


def apply(client: Client, data: dict, journal: Path) -> dict:
    data = validate_plan(data, client)
    client.check_version()
    domain = data["desired"]["domain_names"][0]
    found = [row for row in client.hosts() if domain in row["domain_names"]]
    if len(found) > 1:
        raise ValueError("Conflito de domínio")
    current = snapshot(found[0]) if found else None
    if found and current == data["desired"]:
        return {"action": "noop", **verify(client, found[0]["id"], data)}
    if current != data["before"] or (found and found[0]["id"] != data["resource_id"]):
        raise ValueError("Plano obsoleto; estado remoto mudou. Gerar novo plano")
    state = {
        "schema_version": 1,
        "api_url": client.url,
        "plan": data,
        "resource_id": data["resource_id"],
        "stage": "mutation_started",
        "created_at": utc_now(),
    }
    write_json(journal, state)
    try:
        response = client.request(
            "PUT" if found else "POST",
            f"/nginx/proxy-hosts/{data['resource_id']}" if found else "/nginx/proxy-hosts",
            data["desired"],
        )
        if (
            not isinstance(response, dict)
            or type(response.get("id")) is not int
            or response["id"] <= 0
        ):
            raise ApiError("Resposta da alteração sem ID; conferir estado remoto")
        state.update(resource_id=response["id"], stage="configured_unverified")
        write_json(journal, state, overwrite=True)
        state["applied_fingerprint"] = fingerprint(
            client.request("GET", f"/nginx/proxy-hosts/{response['id']}")
        )
        write_json(journal, state, overwrite=True)
        state.update(verification=verify(client, response["id"], data), stage="verified")
        write_json(journal, state, overwrite=True)
        return state
    except (ApiError, OSError, ValueError):
        raise ApiError(
            "Alteração não concluída/verificada; journal preservado. Não repetir sem conferir o estado remoto"
        ) from None


def rollback(client: Client, journal: Path) -> dict:
    state = load_json(journal)
    if (
        not isinstance(state, dict)
        or state.get("schema_version") != 1
        or state.get("api_url") != client.url
        or not isinstance(state.get("plan"), dict)
    ):
        raise ValueError("Journal incompatível")
    if state.get("stage") == "rolled_back":
        return state
    if state.get("stage") not in {"verified", "configured_unverified"}:
        raise ValueError(
            "Alteração com resultado desconhecido; reconciliar manualmente antes de reverter"
        )
    state["plan"] = validate_plan(state["plan"], client)
    resource = state.get("resource_id")
    if type(resource) is not int or resource < 1:
        raise ValueError("ID de recurso inválido")
    client.check_version()
    current = client.request("GET", f"/nginx/proxy-hosts/{resource}")
    if snapshot(current) != state["plan"]["desired"] or fingerprint(current) != state.get(
        "applied_fingerprint"
    ):
        raise ValueError("Recurso sofreu nova alteração; rollback recusado")
    state["stage"] = "rollback_started"
    write_json(journal, state, overwrite=True)
    before = state["plan"]["before"]
    if before:
        client.request("PUT", f"/nginx/proxy-hosts/{resource}", before)
        if snapshot(client.request("GET", f"/nginx/proxy-hosts/{resource}")) != before:
            raise ApiError("Restauração não confirmada")
    else:
        client.request("DELETE", f"/nginx/proxy-hosts/{resource}")
        if any(row["id"] == resource for row in client.hosts()):
            raise ApiError("Remoção do recurso criado não confirmada")
    state.update(
        stage="rolled_back",
        rolled_back_at=utc_now(),
        note="Configuração restaurada; validar saúde da aplicação anterior separadamente.",
    )
    write_json(journal, state, overwrite=True)
    return state


def request_certificate(client: Client, domain: str, journal: Path) -> dict:
    domain = host(domain)
    client.check_version()
    certs = client.request("GET", "/nginx/certificates")
    if not isinstance(certs, list):
        raise ApiError("Lista de certificados inválida")
    if any(domain in c.get("domain_names", []) for c in certs):
        raise ValueError("Já existe certificado para o domínio; conferir validade e reutilizar ID")
    state = {
        "schema_version": 1,
        "api_url": client.url,
        "domain": domain,
        "stage": "certificate_request_started",
        "created_at": utc_now(),
    }
    write_json(journal, state)
    response = client.request(
        "POST",
        "/nginx/certificates",
        {"provider": "letsencrypt", "domain_names": [domain], "meta": {"dns_challenge": False}},
        timeout=60,
    )
    if not isinstance(response, dict) or type(response.get("id")) is not int or response["id"] <= 0:
        raise ApiError("Certificado sem ID confirmado; consultar NPM antes de repetir")
    state.update(
        stage="certificate_created",
        certificate_id=response["id"],
        expires_on=response.get("expires_on"),
        note="Certificado criado na API; validar TLS após associá-lo ao host. Renovação não foi testada.",
    )
    write_json(journal, state, overwrite=True)
    return state
