import ipaddress
import math
import re
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path


def host(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253 or value != value.strip():
        raise ValueError("Alvo deve ser IP ou hostname, sem URL, espaços ou opções")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    if not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
    ):
        raise ValueError("Hostname inválido; não use URL, CIDR ou opções de comando")
    return name


def port_list(value: str) -> list[int]:
    try:
        values = [int(v.strip()) for v in value.split(",")]
    except ValueError as exc:
        raise ValueError("Portas devem ser números separados por vírgula") from exc
    validate_ports(values)
    return sorted(set(values))


def validate_ports(values: list[int]) -> None:
    if (
        not isinstance(values, list)
        or not values
        or len(values) > 64
        or any(type(p) is not int or not 1 <= p <= 65535 for p in values)
    ):
        raise ValueError("Informe de 1 a 64 portas entre 1 e 65535")


@dataclass
class Options:
    connect_address: str | None = None
    ports: list[int] = field(default_factory=lambda: [22, 80, 443, 8080])
    required_open: list[int] = field(default_factory=list)
    required_closed: list[int] = field(default_factory=list)
    timeout: float = 2.0
    http_port: int | None = None
    tls_port: int | None = None
    http_tls: bool = False
    http_path: str = "/"
    http_body_contains: str | None = None
    http_statuses: list[int] = field(default_factory=lambda: [200])
    ca_file: str | None = None
    ping: bool = False
    nmap: bool = False
    egress_host: str | None = None
    egress_port: int = 22
    origin: str = ""
    fail_on: str = "warning"
    expiry_days: int = 30

    def validate(self) -> "Options":
        if self.connect_address is not None:
            self.connect_address = str(ipaddress.ip_address(self.connect_address))
        validate_ports(self.ports)
        self.ports = sorted(set(self.ports))
        for values in (self.required_open, self.required_closed):
            if not isinstance(values, list):
                raise ValueError("Políticas de portas devem ser listas")
            if values:
                validate_ports(values)
            if not set(values).issubset(self.ports):
                raise ValueError("Porta de política não está incluída nas portas testadas")
        if set(self.required_open) & set(self.required_closed):
            raise ValueError("Política contraditória: porta aberta e fechada")
        if (
            type(self.timeout) not in (int, float)
            or not math.isfinite(self.timeout)
            or not 0.05 <= self.timeout <= 30
        ):
            raise ValueError("Timeout deve estar entre 0.05 e 30 segundos")
        for port in (self.http_port, self.tls_port, self.egress_port):
            if port is not None:
                validate_ports([port])
        for value in (self.http_tls, self.ping, self.nmap):
            if type(value) is not bool:
                raise ValueError("Opções booleanas inválidas")
        if (
            not isinstance(self.http_path, str)
            or not self.http_path.startswith("/")
            or self.http_path.startswith("//")
            or any(c in self.http_path for c in "\r\n?#")
        ):
            raise ValueError(
                "HTTP path deve começar com /, sem query, fragmento ou quebra de linha"
            )
        if self.http_body_contains is not None and (
            not isinstance(self.http_body_contains, str)
            or not 1 <= len(self.http_body_contains) <= 1024
        ):
            raise ValueError("Marcador HTTP deve ter de 1 a 1024 caracteres não secretos")
        if (
            not isinstance(self.http_statuses, list)
            or not self.http_statuses
            or any(type(s) is not int or not 100 <= s <= 599 for s in self.http_statuses)
        ):
            raise ValueError("Status HTTP esperados inválidos")
        if (
            self.fail_on not in {"warning", "critical"}
            or type(self.expiry_days) is not int
            or self.expiry_days < 0
        ):
            raise ValueError("Limiar de severidade/expiração inválido")
        if not isinstance(self.origin, str):
            raise ValueError("Origem deve ser texto")
        if self.egress_host is not None:
            self.egress_host = host(self.egress_host)
        if self.ca_file is not None and not Path(self.ca_file).is_file():
            raise ValueError("Arquivo de CA inexistente")
        return self

    def scope(self) -> dict:
        import hashlib

        data = asdict(self)
        data["ca_file"] = (
            hashlib.sha256(Path(self.ca_file).read_bytes()).hexdigest()
            if self.ca_file
            else "system"
        )
        return data


def load_options(path: Path | None, overrides: dict) -> Options:
    data = {}
    if path:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
        if set(document) != {"audit"} or not isinstance(document["audit"], dict):
            raise ValueError("Configuração deve conter somente a seção [audit]")
        data = document["audit"]
    data.update({key: value for key, value in overrides.items() if value is not None})
    try:
        return Options(**data).validate()
    except TypeError as exc:
        raise ValueError("Configuração contém campos desconhecidos ou tipos inválidos") from exc
