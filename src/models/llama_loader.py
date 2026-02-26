"""
Llama Model Loader — loads base model with LoRA adapter merge and quantization options.
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


def load_model(
    model_path: str,
    lora_path: Optional[str] = None,
    quantization: str = "none",
    device_map: str = "auto",
    max_seq_length: int = 8192,
):
    """
    Load a Llama model with optional LoRA adapter and quantization.
    
    Args:
        model_path: HuggingFace model ID or local path
        lora_path: Path to LoRA adapter weights
        quantization: Quantization mode (none, 4bit, 8bit, gptq)
        device_map: Device mapping strategy
        max_seq_length: Maximum sequence length
        
    Returns:
        Tuple of (model, tokenizer)
    """
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    import torch

    logger.info(f"Loading model: {model_path} (quant: {quantization}, lora: {lora_path})")

    # Configure quantization
    quantization_config = None
    if quantization == "4bit":
        quantization_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.bfloat16,
            bnb_4bit_use_double_quant=True,
        )
    elif quantization == "8bit":
        quantization_config = BitsAndBytesConfig(load_in_8bit=True)

    # Load tokenizer
    tokenizer = AutoTokenizer.from_pretrained(
        model_path,
        trust_remote_code=True,
        model_max_length=max_seq_length,
    )
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    # Add custom forensics tokens
    custom_tokens = _get_forensics_tokens()
    if custom_tokens:
        num_added = tokenizer.add_special_tokens({"additional_special_tokens": custom_tokens})
        logger.info(f"Added {num_added} custom forensics tokens")

    # Load model
    model_kwargs = {
        "device_map": device_map,
        "trust_remote_code": True,
        "torch_dtype": torch.bfloat16,
    }
    if quantization_config:
        model_kwargs["quantization_config"] = quantization_config

    if quantization == "gptq":
        from auto_gptq import AutoGPTQForCausalLM
        model = AutoGPTQForCausalLM.from_quantized(
            model_path, device_map=device_map, trust_remote_code=True,
        )
    else:
        model = AutoModelForCausalLM.from_pretrained(model_path, **model_kwargs)

    # Resize embeddings if custom tokens were added
    if custom_tokens:
        model.resize_token_embeddings(len(tokenizer))

    # Load LoRA adapter
    if lora_path:
        from peft import PeftModel
        logger.info(f"Loading LoRA adapter from {lora_path}")
        model = PeftModel.from_pretrained(model, lora_path)
        # Optionally merge for faster inference
        # model = model.merge_and_unload()

    model.eval()
    logger.info(f"Model loaded successfully: {model.num_parameters() / 1e6:.1f}M parameters")

    return model, tokenizer


def _get_forensics_tokens() -> list[str]:
    """Return custom forensics-specific special tokens."""
    return [
        "[FORENSIC_ARTIFACT]", "[EVIDENCE_START]", "[EVIDENCE_END]",
        "[IOC]", "[MALWARE_HASH]", "[TIMELINE_EVENT]", "[REGISTRY_KEY]",
        "[NETWORK_FLOW]", "[PROCESS_TREE]", "[FILE_METADATA]", "[YARA_MATCH]",
        "[CHAIN_OF_CUSTODY]", "[SEVERITY_CRITICAL]", "[SEVERITY_HIGH]",
        "[SEVERITY_MEDIUM]", "[SEVERITY_LOW]", "[TOOL_CALL]", "[TOOL_RESULT]",
        "[THOUGHT]", "[ACTION]", "[OBSERVATION]", "[CONCLUSION]",
    ]
