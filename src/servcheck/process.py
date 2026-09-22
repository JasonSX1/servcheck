import subprocess
import tempfile


def run(argv: list[str], timeout: float = 15, limit: int = 2_000_000) -> str:
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(
            argv, stdout=output, stderr=output, stdin=subprocess.DEVNULL
        ) as process:
            import time

            end = time.monotonic() + timeout
            while process.poll() is None:
                if output.tell() > limit or time.monotonic() >= end:
                    process.kill()
                    process.wait()
                    raise ValueError("Comando excedeu limite de tempo/saída")
                time.sleep(0.02)
            if output.tell() > limit:
                raise ValueError("Saída do comando excedeu limite")
            if process.returncode:
                raise ValueError(
                    f"Comando {argv[0]} terminou com código {process.returncode}; confira permissões e disponibilidade"
                )
            output.seek(0)
            return output.read(limit).decode("utf-8", errors="replace")
