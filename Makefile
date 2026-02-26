.PHONY: help setup generate train evaluate serve docker-build docker-up test clean

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ─── Setup ──────────────────────────────────────────────────
setup:  ## Install dependencies
	pip install -r requirements.txt

# ─── Data Generation ────────────────────────────────────────
generate:  ## Generate synthetic training data (50k samples)
	python -m src.data_gen.forensics_data_generator \
		--output data/synthetic/ \
		--samples 50000 \
		--eval-ratio 0.1

generate-small:  ## Generate small dataset for testing (1k samples)
	python -m src.data_gen.forensics_data_generator \
		--output data/synthetic/ \
		--samples 1000 \
		--eval-ratio 0.1

# ─── Training ───────────────────────────────────────────────
train:  ## Fine-tune Llama 3.2 3B on forensics data
	python -m src.training.finetune_llama \
		--base_model meta-llama/Llama-3.2-3B-Instruct \
		--dataset data/synthetic/forensics_train.jsonl \
		--output_dir models/forensics-llama-3b-lora \
		--epochs 3

# ─── Evaluation ─────────────────────────────────────────────
evaluate:  ## Run benchmark evaluation
	python -c "\
	import asyncio; \
	from src.agent.forensics_agent import ForensicsAgent; \
	from src.evaluation.benchmark import BenchmarkRunner; \
	async def main(): \
	    agent = ForensicsAgent.from_config('configs/agent_config.yaml'); \
	    runner = BenchmarkRunner(agent, 'data/synthetic/forensics_eval.jsonl', max_scenarios=100); \
	    report = await runner.run(); \
	    runner.save_report(report, 'reports/benchmark.json'); \
	    runner.print_summary(report); \
	asyncio.run(main())"

# ─── Serving ────────────────────────────────────────────────
serve:  ## Start FastAPI server
	uvicorn src.api.server:app --host 0.0.0.0 --port 8000 --reload

serve-prod:  ## Start production server
	uvicorn src.api.server:app --host 0.0.0.0 --port 8000 --workers 4

# ─── Docker ─────────────────────────────────────────────────
docker-build:  ## Build Docker image
	docker build -f deployment/Dockerfile -t forensics-agent:latest .

docker-up:  ## Start full stack with Docker Compose
	cd deployment && docker compose up -d

docker-down:  ## Stop Docker Compose stack
	cd deployment && docker compose down

docker-train:  ## Run training in Docker
	cd deployment && docker compose --profile training up training

# ─── Testing ────────────────────────────────────────────────
test:  ## Run unit tests
	python -m pytest tests/ -v --tb=short

test-cov:  ## Run tests with coverage
	python -m pytest tests/ -v --cov=src --cov-report=html

# ─── Cleanup ────────────────────────────────────────────────
clean:  ## Remove generated files
	rm -rf data/synthetic/ reports/ __pycache__ .pytest_cache
	find . -type d -name __pycache__ -exec rm -rf {} +
