import http.client
import json
import time
import uuid
from pathlib import Path

from certificate import generate

from servcheck import proxy
from servcheck.config import Options
from servcheck.diagnostics import audit
from servcheck.models import write_json
from servcheck.reports import compare


def main():
    root = Path(__file__).resolve().parents[1]
    state = Path.home() / ".cache/servcheck/lab"
    ca, cert, key = generate(state / "certificates-dns")
    client = proxy.Client("http://127.0.0.1:18081", state / "token", ca)
    directory = root / "evidencias" / f"npm-{uuid.uuid4().hex[:8]}"
    directory.mkdir(parents=True)
    if any("servcheck.test" in row["domain_names"] for row in client.hosts()):
        raise SystemExit("Host de teste já existe; revisar o journal anterior antes de executar.")
    options = Options(
        ports=[18080],
        http_port=18080,
        required_open=[18080],
        http_body_contains="servcheck laboratory",
        connect_address="127.0.0.1",
        origin="laboratorio-npm",
    )
    before = audit("servcheck.test", options)
    write_json(directory / "before.json", before.to_dict())
    assert any(c.id.startswith("http:") and c.status == "finding" for c in before.checks)
    plan = proxy.plan(
        client,
        "servcheck.test",
        "backend",
        8080,
        verification_port=18080,
        expected_body="servcheck laboratory",
        verification_address="127.0.0.1",
    )
    write_json(directory / "http-plan.json", plan)
    proxy.apply(client, plan, directory / "http-journal.json")
    assert proxy.apply(client, plan, directory / "noop.json")["action"] == "noop"
    after = audit("servcheck.test", options)
    write_json(directory / "after.json", after.to_dict())
    assert after.exit_code() == 0
    write_json(directory / "comparison.json", compare(before, after))
    certs = client.request("GET", "/nginx/certificates")
    existing = [c for c in certs if c.get("nice_name") == "servcheck-local-lab-dns"]
    if existing:
        certificate_id = existing[0]["id"]
    else:
        row = client.request(
            "POST",
            "/nginx/certificates",
            {
                "provider": "other",
                "nice_name": "servcheck-local-lab-dns",
                "domain_names": ["servcheck.test"],
            },
        )
        certificate_id = row["id"]
        boundary = "servcheck" + uuid.uuid4().hex
        parts = []
        for name, path in (
            ("certificate", cert),
            ("certificate_key", key),
            ("intermediate_certificate", ca),
        ):
            parts.extend(
                [
                    f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{path.name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(),
                    path.read_bytes(),
                    b"\r\n",
                ]
            )
        parts.append(f"--{boundary}--\r\n".encode())
        conn = http.client.HTTPConnection("127.0.0.1", 18081, timeout=15)
        try:
            conn.request(
                "POST",
                f"/api/nginx/certificates/{certificate_id}/upload",
                body=b"".join(parts),
                headers={
                    "Authorization": f"Bearer {client.token}",
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
            )
            response = conn.getresponse()
            if response.status != 200:
                raise SystemExit(
                    f"Upload de certificado local falhou: HTTP {response.status}; resposta omitida"
                )
            response.read()
        finally:
            conn.close()
    secure = proxy.plan(
        client,
        "servcheck.test",
        "backend",
        8080,
        certificate_id=certificate_id,
        verification_port=18443,
        expected_body="servcheck laboratory",
        verification_address="127.0.0.1",
    )
    write_json(directory / "tls-plan.json", secure)
    proxy.apply(client, secure, directory / "tls-journal.json")
    proxy.rollback(client, directory / "tls-journal.json")
    proxy.verify(
        client, json.loads((directory / "http-journal.json").read_text())["resource_id"], plan
    )
    assert audit("servcheck.test", options).exit_code() == 0
    proxy.rollback(client, directory / "http-journal.json")
    for _ in range(6):
        final = audit("servcheck.test", options)
        if any(c.id.startswith("http:") and c.status == "finding" for c in final.checks):
            break
        time.sleep(0.25)
    else:
        raise AssertionError("Rota anterior persistiu após rollback")
    receipt = {
        "npm_version": proxy.NPM_VERSION,
        "result": "passed",
        "checks": [
            "baseline_with_application_marker",
            "http_create",
            "idempotent_apply",
            "comparison",
            "tls_with_local_ca",
            "update_rollback",
            "create_rollback",
        ],
        "public_acme": "not_tested",
        "evidence_directory": str(directory),
    }
    write_json(directory / "receipt.json", receipt)
    print(json.dumps(receipt, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
