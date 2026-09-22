import json
import platform
import time
from pathlib import Path

from servcheck.models import Audit, Check, load_json, local_origin, utc_now
from servcheck.process import run


def docker_inventory() -> Check:
    try:
        output = run(
            [
                "docker",
                "--host",
                "unix:///var/run/docker.sock",
                "ps",
                "--all",
                "--format",
                "{{json .}}",
            ]
        )
        containers = []
        for line in output.splitlines():
            row = json.loads(line)
            containers.append(
                {
                    key: row.get(key, "")
                    for key in ("ID", "Names", "Image", "State", "Status", "Ports")
                }
            )
        return Check(
            "inventory:docker",
            "ok",
            "Inventário do socket Docker local coletado",
            evidence={"endpoint": "unix:///var/run/docker.sock", "containers": containers},
        )
    except (OSError, ValueError, TypeError, AttributeError):
        return Check(
            "inventory:docker",
            "inconclusive",
            "Docker local ausente, sem permissão ou resposta inválida",
            "warning",
            recommendation="Conferir instalação/socket; nenhum privilégio foi alterado.",
        )


def nft_inventory(data: dict, source: str) -> Check:
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise ValueError("Esperado JSON de nft -j list ruleset")
    chains, rules = [], 0
    for entry in data["nftables"]:
        if not isinstance(entry, dict):
            raise ValueError("Entrada nftables inválida")
        if "chain" in entry:
            chain = entry["chain"]
            if not isinstance(chain, dict):
                raise ValueError("Chain inválida")
            chains.append(
                {
                    key: chain[key]
                    for key in ("family", "table", "name", "hook", "policy", "prio")
                    if key in chain
                }
            )
        if "rule" in entry:
            rules += 1
    return Check(
        "inventory:firewall",
        "inconclusive",
        "Ruleset nftables inventariado; correção depende da política institucional",
        "info",
        {"source": source, "chains": chains, "rule_count": rules},
        "Confrontar política, rota e sondagens. Contagem/policy de chain não prova regra incorreta.",
    )


def inventory(docker: bool, firewall: bool, nft_file: Path | None, origin: str) -> Audit:
    start = time.monotonic()
    result = Audit(
        "local-inventory",
        local_origin(origin),
        {"docker": docker, "firewall": firewall, "nft_file": bool(nft_file)},
    )
    if docker:
        result.checks.append(docker_inventory())
    if nft_file or firewall:
        try:
            if nft_file:
                data = load_json(nft_file)
            else:
                if platform.system() != "Linux":
                    raise ValueError("nftables requer Linux")
                data = json.loads(run(["nft", "-j", "list", "ruleset"]))
            result.checks.append(nft_inventory(data, "imported" if nft_file else "local"))
        except (OSError, ValueError):
            result.checks.append(
                Check(
                    "inventory:firewall",
                    "inconclusive",
                    "Ruleset nftables não disponível",
                    "warning",
                    recommendation="Obter exportação autorizada; sem elevação automática de privilégios.",
                )
            )
    result.finished_at = utc_now()
    result.duration_ms = (time.monotonic() - start) * 1000
    return result
