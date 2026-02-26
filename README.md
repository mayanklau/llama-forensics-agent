# 🔬 Llama Forensics Agent — Agentic SOC Cyber Forensics Platform

A production-grade, fine-tuned Llama-based AI agent specialized in **cyber forensics** for Agentic Security Operations Centers (SOC). This system provides autonomous digital forensics capabilities including disk forensics, memory analysis, network forensics, malware triage, timeline reconstruction, and evidence chain-of-custody management.

## Architecture Overview

```
┌──────────────────────────────────────────────────────────┐
│                   SOC Orchestrator                        │
│              (Dispatches to Forensics Agent)              │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│              Forensics Agent Core                         │
│  ┌─────────────┐  ┌──────────────┐  ┌────────────────┐  │
│  │  Llama SLM   │  │ Tool Router  │  │ Bead Memory    │  │
│  │ (Fine-tuned) │  │              │  │ (Attack Chains)│  │
│  └──────┬──────┘  └──────┬───────┘  └───────┬────────┘  │
│         │                │                   │           │
│  ┌──────▼────────────────▼───────────────────▼────────┐  │
│  │              ReAct Reasoning Loop                   │  │
│  │  Thought → Action → Observation → ... → Answer     │  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────┬───────────────────────────────┘
                           │
┌──────────────────────────▼───────────────────────────────┐
│                   Forensic Tool Suite                     │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌────────────┐  │
│  │ Disk     │ │ Memory   │ │ Network  │ │ Malware    │  │
│  │ Analyzer │ │ Analyzer │ │ Forensics│ │ Triage     │  │
│  ├──────────┤ ├──────────┤ ├──────────┤ ├────────────┤  │
│  │ Timeline │ │ Registry │ │ Log      │ │ Evidence   │  │
│  │ Builder  │ │ Parser   │ │ Analyzer │ │ Collector  │  │
│  └──────────┘ └──────────┘ └──────────┘ └────────────┘  │
└──────────────────────────────────────────────────────────┘
```

## Features

- **Fine-tuned Llama 3.x SLM** on 50k+ forensic investigation samples
- **ReAct Agent Loop** with tool-calling, self-reflection, and chain-of-thought
- **Bead Memory Architecture** for correlating forensic artifacts into attack chains
- **12 Forensic Tools** covering disk, memory, network, malware, and evidence handling
- **Synthetic Data Generator** producing realistic forensic scenarios
- **LoRA/QLoRA Fine-tuning Pipeline** with Hugging Face + PEFT
- **Token Optimization** via custom forensics tokenizer extensions
- **Evaluation Harness** with forensics-specific benchmarks
- **Docker + K8s Deployment** configs for production

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Generate synthetic training data
python -m src.data_gen.forensics_data_generator --output data/synthetic/ --samples 50000

# 3. Fine-tune the model (LoRA)
python -m src.training.finetune_llama \
    --base_model meta-llama/Llama-3.2-3B-Instruct \
    --dataset data/synthetic/forensics_train.jsonl \
    --output_dir models/forensics-llama-3b-lora \
    --epochs 3

# 4. Run the agent
python -m src.agent.forensics_agent --model models/forensics-llama-3b-lora

# 5. Run evaluation
python -m src.evaluation.eval_harness --model models/forensics-llama-3b-lora
```

## Project Structure

```
llama-forensics-agent/
├── src/
│   ├── agent/              # Core agent framework
│   │   ├── forensics_agent.py      # Main agent with ReAct loop
│   │   ├── react_engine.py         # ReAct reasoning engine
│   │   ├── tool_router.py          # Tool selection & dispatch
│   │   └── prompt_templates.py     # System & tool prompts
│   ├── tools/              # Forensic tool implementations
│   │   ├── base_tool.py            # Abstract tool interface
│   │   ├── disk_analyzer.py        # Disk image forensics
│   │   ├── memory_analyzer.py      # RAM dump analysis
│   │   ├── network_forensics.py    # PCAP & flow analysis
│   │   ├── malware_triage.py       # Static/dynamic malware analysis
│   │   ├── timeline_builder.py     # Super-timeline construction
│   │   ├── registry_parser.py      # Windows registry forensics
│   │   ├── log_analyzer.py         # Log correlation engine
│   │   ├── evidence_collector.py   # Chain-of-custody management
│   │   ├── ioc_extractor.py        # IOC extraction & enrichment
│   │   ├── yara_scanner.py         # YARA rule matching
│   │   ├── hash_analyzer.py        # File hash analysis
│   │   └── browser_forensics.py    # Browser artifact recovery
│   ├── memory/             # Agent memory systems
│   │   ├── bead_memory.py          # Bead Memory for attack chains
│   │   ├── working_memory.py       # Short-term investigation context
│   │   └── case_memory.py          # Long-term case knowledge base
│   ├── models/             # Model loading & inference
│   │   ├── llama_loader.py         # Model loading with LoRA merge
│   │   ├── tokenizer_ext.py        # Custom forensics tokens
│   │   └── inference.py            # Optimized inference pipeline
│   ├── training/           # Fine-tuning pipeline
│   │   ├── finetune_llama.py       # LoRA/QLoRA fine-tuning
│   │   ├── dataset_builder.py      # Training data processor
│   │   ├── forensics_collator.py   # Custom data collator
│   │   └── training_config.py      # Hyperparameter configs
│   ├── data_gen/           # Synthetic data generation
│   │   ├── forensics_data_generator.py  # Master data generator
│   │   ├── scenario_templates.py        # Investigation scenarios
│   │   └── artifact_generator.py        # Forensic artifact simulator
│   └── evaluation/         # Evaluation & benchmarks
│       ├── eval_harness.py         # Evaluation runner
│       ├── forensics_benchmarks.py # Domain-specific benchmarks
│       └── metrics.py              # Custom metrics
├── configs/
│   ├── agent_config.yaml           # Agent configuration
│   ├── training_config.yaml        # Training hyperparameters
│   └── tools_config.yaml           # Tool configurations
├── deployment/
│   ├── docker/
│   │   ├── Dockerfile              # Production container
│   │   └── docker-compose.yaml     # Full stack deployment
│   └── k8s/
│       ├── deployment.yaml         # K8s deployment
│       └── service.yaml            # K8s service
├── scripts/
│   ├── train.sh                    # Training launcher
│   ├── evaluate.sh                 # Evaluation launcher
│   └── serve.sh                    # Inference server launcher
├── tests/
│   ├── test_agent.py               # Agent tests
│   ├── test_tools.py               # Tool tests
│   └── test_memory.py              # Memory tests
├── requirements.txt
└── README.md
```

## Model Details

| Parameter | Value |
|-----------|-------|
| Base Model | Llama 3.2 3B Instruct |
| Fine-tuning | LoRA (r=64, alpha=128) |
| Training Samples | 50,000 forensic investigations |
| Context Length | 8,192 tokens |
| Custom Tokens | 512 forensics-specific tokens |
| Quantization | 4-bit (QLoRA) for training, GPTQ for inference |

## License

Apache 2.0
