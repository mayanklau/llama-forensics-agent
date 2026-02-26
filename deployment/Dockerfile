# ─── Stage 1: Base with CUDA + Python ─────────────────────────
FROM nvidia/cuda:12.1.1-runtime-ubuntu22.04 AS base

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3.11 python3.11-venv python3-pip git curl && \
    ln -sf /usr/bin/python3.11 /usr/bin/python && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ─── Stage 2: Dependencies ────────────────────────────────────
FROM base AS deps

COPY requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade pip && \
    python -m pip install --no-cache-dir -r requirements.txt

# ─── Stage 3: Application ─────────────────────────────────────
FROM deps AS app

COPY src/ src/
COPY configs/ configs/
COPY README.md .

# Create directories for evidence, models, and case data
RUN mkdir -p /app/data /app/models /app/evidence /app/reports

# Non-root user
RUN useradd -m -s /bin/bash forensics && \
    chown -R forensics:forensics /app
USER forensics

# ─── Entrypoints ──────────────────────────────────────────────
# API server (default)
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "src.api.server:app", "--host", "0.0.0.0", "--port", "8000"]

# Alternative entrypoints:
# Training:  docker run ... python -m src.training.finetune_llama --config configs/training_config.yaml
# Data gen:  docker run ... python -m src.data_gen.forensics_data_generator --output /app/data/synthetic/
# Evaluate:  docker run ... python -m src.evaluation.benchmark --eval-data /app/data/synthetic/forensics_eval.jsonl
