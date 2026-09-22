FROM python:3.12.12-slim-bookworm AS base
WORKDIR /app
COPY lab/server.py /app/lab/server.py

FROM base AS runner
RUN apt-get update && apt-get install -y --no-install-recommends nmap iputils-ping nftables && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir uv==0.9.30
COPY pyproject.toml uv.lock ./
COPY src ./src
COPY tests ./tests
RUN uv sync --frozen
CMD ["uv", "run", "--frozen", "pytest", "-q"]

FROM base AS backend
EXPOSE 8080
CMD ["python", "/app/lab/server.py"]
