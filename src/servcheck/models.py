import json
import math
import platform
import socket
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from servcheck import __version__

STATUSES = {"ok", "finding", "inconclusive", "skipped", "error"}
SEVERITIES = {"info": 0, "warning": 1, "critical": 2}


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class Check:
    id: str
    status: str
    summary: str
    severity: str = "info"
    evidence: dict = field(default_factory=dict)
    recommendation: str = ""
    duration_ms: float = 0

    def __post_init__(self):
        if self.status not in STATUSES or self.severity not in SEVERITIES:
            raise ValueError("Status ou severidade inválidos")
        if not all(isinstance(v, str) for v in (self.id, self.summary, self.recommendation)):
            raise ValueError("Campos de texto inválidos")
        if not self.id or not isinstance(self.evidence, dict):
            raise ValueError("Identificador/evidência inválidos")
        if (
            not isinstance(self.duration_ms, (int, float))
            or not math.isfinite(self.duration_ms)
            or self.duration_ms < 0
        ):
            raise ValueError("Duração inválida")


@dataclass
class Audit:
    target: str
    origin: str
    scope: dict
    checks: list[Check] = field(default_factory=list)
    resolved_addresses: list[str] = field(default_factory=list)
    schema_version: int = 1
    tool_version: str = __version__
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    started_at: str = field(default_factory=utc_now)
    finished_at: str = ""
    duration_ms: float = 0
    system: str = field(default_factory=lambda: f"{platform.system()} {platform.release()}")

    @property
    def summary(self) -> dict:
        counts = Counter(c.status for c in self.checks)
        return {status: counts[status] for status in sorted(STATUSES)}

    def exit_code(self, threshold: str = "warning") -> int:
        if not self.checks or any(c.status in {"error", "inconclusive"} for c in self.checks):
            return 3
        if any(
            c.status == "finding" and SEVERITIES[c.severity] >= SEVERITIES[threshold]
            for c in self.checks
        ):
            return 1
        return 0

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def load(cls, path: Path) -> "Audit":
        data = load_json(path)
        try:
            if not isinstance(data, dict) or data.get("schema_version") != 1:
                raise ValueError("Versão de coleta não suportada")
            checks = [Check(**item) for item in data.pop("checks")]
            result = cls(checks=checks, **data)
            if not checks or len({c.id for c in checks}) != len(checks):
                raise ValueError("Coleta sem verificações ou com IDs duplicados")
            if not all(
                isinstance(v, str) and v
                for v in (
                    result.target,
                    result.origin,
                    result.run_id,
                    result.started_at,
                    result.finished_at,
                    result.tool_version,
                    result.system,
                )
            ):
                raise ValueError("Metadados inválidos")
            if (
                not isinstance(result.scope, dict)
                or not isinstance(result.resolved_addresses, list)
                or not all(isinstance(v, str) for v in result.resolved_addresses)
            ):
                raise ValueError("Escopo/endereço inválido")
            if (
                not isinstance(result.duration_ms, (int, float))
                or not math.isfinite(result.duration_ms)
                or result.duration_ms < 0
            ):
                raise ValueError("Duração inválida")
            return result
        except (TypeError, KeyError) as exc:
            raise ValueError("Estrutura de coleta inválida") from exc


def local_origin(label: str = "") -> str:
    host = socket.gethostname()
    return f"{label} ({host})" if label else host


def load_json(path: Path):
    if path.stat().st_size > 8_000_000:
        raise ValueError("Arquivo excede 8 MB")
    return json.loads(path.read_text(encoding="utf-8"))


def write_text(path: Path, content: str, overwrite: bool = False) -> None:
    import os
    import tempfile

    if overwrite:
        if path.is_symlink():
            raise ValueError("Não sobrescrever links simbólicos")
        fd, temporary = tempfile.mkstemp(prefix=".servcheck-", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return

    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def write_json(path: Path, data: dict, overwrite: bool = False) -> None:
    write_text(
        path, json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n", overwrite
    )
