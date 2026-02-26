"""
Fine-tuning Pipeline — LoRA/QLoRA fine-tuning for Llama on forensic investigation data.
Uses Hugging Face Transformers, PEFT, and TRL for efficient training.
"""

import os
import yaml
import logging
import argparse
from pathlib import Path

import torch
from datasets import load_dataset
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    BitsAndBytesConfig,
    TrainingArguments,
)
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training, TaskType
from trl import SFTTrainer, SFTConfig

logger = logging.getLogger(__name__)


def load_training_config(config_path: str) -> dict:
    """Load training configuration from YAML."""
    with open(config_path) as f:
        return yaml.safe_load(f)


def setup_quantization(config: dict) -> BitsAndBytesConfig:
    """Configure quantization for QLoRA training."""
    quant_config = config.get("quantization", {})
    return BitsAndBytesConfig(
        load_in_4bit=quant_config.get("load_in_4bit", True),
        bnb_4bit_quant_type=quant_config.get("bnb_4bit_quant_type", "nf4"),
        bnb_4bit_compute_dtype=getattr(torch, quant_config.get("bnb_4bit_compute_dtype", "bfloat16")),
        bnb_4bit_use_double_quant=quant_config.get("bnb_4bit_use_double_quant", True),
    )


def setup_lora(config: dict) -> LoraConfig:
    """Configure LoRA adapter."""
    lora_config = config.get("lora", {})
    return LoraConfig(
        r=lora_config.get("r", 64),
        lora_alpha=lora_config.get("lora_alpha", 128),
        lora_dropout=lora_config.get("lora_dropout", 0.05),
        target_modules=lora_config.get("target_modules", [
            "q_proj", "k_proj", "v_proj", "o_proj",
            "gate_proj", "up_proj", "down_proj",
        ]),
        bias=lora_config.get("bias", "none"),
        task_type=TaskType.CAUSAL_LM,
    )


def prepare_dataset(config: dict, tokenizer):
    """Load and prepare the training dataset."""
    ds_config = config.get("dataset", {})
    train_file = ds_config.get("train_file", "data/synthetic/forensics_train.jsonl")
    eval_file = ds_config.get("eval_file", "data/synthetic/forensics_eval.jsonl")

    train_dataset = load_dataset("json", data_files=train_file, split="train")
    eval_dataset = None
    if eval_file and os.path.exists(eval_file):
        eval_dataset = load_dataset("json", data_files=eval_file, split="train")

    def format_sample(sample):
        """Format a training sample into the chat template."""
        messages = sample.get("messages", [])
        if messages and hasattr(tokenizer, "apply_chat_template"):
            text = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=False,
            )
        else:
            # Fallback: use the 'text' field directly
            text = sample.get("text", "")
        return {"text": text}

    train_dataset = train_dataset.map(format_sample, num_proc=ds_config.get("preprocessing_num_workers", 4))
    if eval_dataset:
        eval_dataset = eval_dataset.map(format_sample, num_proc=4)

    logger.info(f"Training samples: {len(train_dataset)}, Eval samples: {len(eval_dataset) if eval_dataset else 0}")
    return train_dataset, eval_dataset


def finetune(config_path: str):
    """
    Main fine-tuning function.
    
    Pipeline:
    1. Load base Llama model with 4-bit quantization
    2. Attach LoRA adapters to attention + MLP layers
    3. Add custom forensics tokens
    4. Train with SFTTrainer on forensic investigation data
    5. Save LoRA adapter weights
    """
    config = load_training_config(config_path)
    training_config = config.get("training", config)  # Support both nested and flat configs

    base_model = training_config["base_model"]
    output_dir = training_config["output_dir"]

    logger.info(f"Starting fine-tuning: {base_model} -> {output_dir}")

    # 1. Load tokenizer
    tokenizer = AutoTokenizer.from_pretrained(base_model, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    # Add custom forensics tokens
    custom_tokens = config.get("custom_tokens", {}).get("forensics_special_tokens", [])
    if custom_tokens:
        tokenizer.add_special_tokens({"additional_special_tokens": custom_tokens})
        logger.info(f"Added {len(custom_tokens)} custom tokens")

    # 2. Load model with quantization
    bnb_config = setup_quantization(training_config)

    model = AutoModelForCausalLM.from_pretrained(
        base_model,
        quantization_config=bnb_config,
        device_map="auto",
        trust_remote_code=True,
        torch_dtype=torch.bfloat16,
        attn_implementation="flash_attention_2",  # Use Flash Attention if available
    )

    # Resize embeddings for custom tokens
    if custom_tokens:
        model.resize_token_embeddings(len(tokenizer))

    # 3. Prepare for k-bit training
    model = prepare_model_for_kbit_training(model)
    model.config.use_cache = False

    # 4. Attach LoRA
    lora_config = setup_lora(training_config)
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    # 5. Prepare dataset
    train_dataset, eval_dataset = prepare_dataset(training_config, tokenizer)

    # 6. Training arguments
    train_args = training_config.get("training_args", {})
    sft_config = training_config.get("sft", {})

    training_arguments = SFTConfig(
        output_dir=output_dir,
        num_train_epochs=train_args.get("num_train_epochs", 3),
        per_device_train_batch_size=train_args.get("per_device_train_batch_size", 4),
        per_device_eval_batch_size=train_args.get("per_device_eval_batch_size", 4),
        gradient_accumulation_steps=train_args.get("gradient_accumulation_steps", 8),
        learning_rate=train_args.get("learning_rate", 2e-4),
        weight_decay=train_args.get("weight_decay", 0.01),
        warmup_ratio=train_args.get("warmup_ratio", 0.03),
        lr_scheduler_type=train_args.get("lr_scheduler_type", "cosine"),
        logging_steps=train_args.get("logging_steps", 10),
        eval_strategy="steps" if eval_dataset else "no",
        eval_steps=train_args.get("eval_steps", 200) if eval_dataset else None,
        save_steps=train_args.get("save_steps", 500),
        save_total_limit=train_args.get("save_total_limit", 3),
        bf16=train_args.get("bf16", True),
        gradient_checkpointing=train_args.get("gradient_checkpointing", True),
        optim=train_args.get("optim", "paged_adamw_8bit"),
        max_grad_norm=train_args.get("max_grad_norm", 0.3),
        group_by_length=train_args.get("group_by_length", True),
        report_to=train_args.get("report_to", "none"),
        seed=train_args.get("seed", 42),
        # SFT-specific
        max_seq_length=sft_config.get("max_seq_length", 8192),
        packing=sft_config.get("packing", True),
        dataset_text_field=sft_config.get("dataset_text_field", "text"),
        neftune_noise_alpha=sft_config.get("neftune_noise_alpha", 5),
    )

    # 7. Initialize trainer
    trainer = SFTTrainer(
        model=model,
        args=training_arguments,
        train_dataset=train_dataset,
        eval_dataset=eval_dataset,
        processing_class=tokenizer,
    )

    # 8. Train
    logger.info("Starting training...")
    trainer.train()

    # 9. Save
    logger.info(f"Saving model to {output_dir}")
    trainer.save_model(output_dir)
    tokenizer.save_pretrained(output_dir)

    logger.info("Fine-tuning complete!")

    return output_dir


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fine-tune Llama for forensics")
    parser.add_argument("--config", default="configs/training_config.yaml")
    parser.add_argument("--base_model", type=str, default=None)
    parser.add_argument("--dataset", type=str, default=None)
    parser.add_argument("--output_dir", type=str, default=None)
    parser.add_argument("--epochs", type=int, default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO)

    # Override config with CLI args if provided
    config = load_training_config(args.config)
    training = config.setdefault("training", config)

    if args.base_model:
        training["base_model"] = args.base_model
    if args.dataset:
        training.setdefault("dataset", {})["train_file"] = args.dataset
    if args.output_dir:
        training["output_dir"] = args.output_dir
    if args.epochs:
        training.setdefault("training_args", {})["num_train_epochs"] = args.epochs

    # Save modified config and run
    import tempfile, yaml
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
        yaml.dump(config, f)
        tmp_config = f.name

    finetune(tmp_config)
