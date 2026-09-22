import argparse
import json
import os
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Laboratório local isolado do servcheck")
    parser.add_argument("action", choices=["up", "tests", "status", "stop", "login"])
    args = parser.parse_args()
    state = Path.home() / ".cache/servcheck/lab"
    state.mkdir(parents=True, exist_ok=True)
    state.chmod(0o700)
    secret = state / "password"
    if not secret.exists():
        secret.write_text(secrets.token_urlsafe(32))
        secret.chmod(0o600)
    docker_config = state / "docker"
    docker_config.mkdir(exist_ok=True)
    config = docker_config / "config.json"
    if not config.exists():
        config.write_text('{"auths":{}}\n')
    env = os.environ.copy()
    env["DOCKER_CONFIG"] = str(docker_config)
    env["DOCKER_HOST"] = (
        f"unix://{Path.home()}/.colima/servcheck-tcc/docker.sock"
        if os.uname().sysname == "Darwin"
        else "unix:///var/run/docker.sock"
    )
    env["SERVCHECK_LAB_PASSWORD"] = secret.read_text().strip()
    root = Path(__file__).resolve().parents[1]
    command = ["docker-compose", "-f", str(root / "lab/compose.yaml")]
    actions = {
        "up": ["up", "-d", "--build", "backend", "npm"],
        "tests": ["run", "--build", "--rm", "tests"],
        "status": ["ps"],
        "stop": ["stop"],
    }
    if args.action != "login":
        raise SystemExit(
            subprocess.run(command + actions[args.action], env=env, cwd=root).returncode
        )
    payload = json.dumps(
        {"identity": "operator@servcheck.invalid", "secret": env["SERVCHECK_LAB_PASSWORD"]}
    ).encode()
    for _ in range(30):
        try:
            request = urllib.request.Request(
                "http://127.0.0.1:18081/api/tokens",
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=2) as response:
                data = json.load(response)
            token = state / "token"
            token.write_text(data["token"])
            token.chmod(0o600)
            print(f"Token salvo em {token}; valor não exibido.")
            return
        except (OSError, ValueError, KeyError):
            time.sleep(1)
    raise SystemExit(
        "NPM não ficou pronto/autenticado; conferir estado do laboratório sem compartilhar logs brutos."
    )


if __name__ == "__main__":
    main()
