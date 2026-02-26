"""
Forensics Inference Engine — optimized generation pipeline for the Llama forensics model.
Supports both HuggingFace Transformers and vLLM backends.
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


class ForensicsInference:
    """
    Inference engine for the fine-tuned Llama forensics model.
    Supports HuggingFace pipeline and vLLM for high-throughput serving.
    """

    def __init__(
        self,
        model_path: str,
        lora_path: Optional[str] = None,
        quantization: str = "none",
        max_seq_length: int = 8192,
        temperature: float = 0.1,
        top_p: float = 0.9,
        max_new_tokens: int = 2048,
        backend: str = "transformers",  # transformers or vllm
    ):
        self.model_path = model_path
        self.lora_path = lora_path
        self.temperature = temperature
        self.top_p = top_p
        self.max_new_tokens = max_new_tokens
        self.max_seq_length = max_seq_length
        self.backend = backend

        self._model = None
        self._tokenizer = None
        self._loaded = False

    def _ensure_loaded(self):
        """Lazy-load the model on first inference call."""
        if self._loaded:
            return

        if self.backend == "vllm":
            self._load_vllm()
        else:
            self._load_transformers()

        self._loaded = True

    def _load_transformers(self):
        """Load model using HuggingFace Transformers."""
        from src.models.llama_loader import load_model
        self._model, self._tokenizer = load_model(
            model_path=self.model_path,
            lora_path=self.lora_path,
            quantization="4bit" if "4bit" in str(self.lora_path or "") else "none",
            max_seq_length=self.max_seq_length,
        )
        logger.info("Loaded model with Transformers backend")

    def _load_vllm(self):
        """Load model using vLLM for optimized serving."""
        from vllm import LLM, SamplingParams
        self._model = LLM(
            model=self.model_path,
            max_model_len=self.max_seq_length,
            trust_remote_code=True,
            dtype="bfloat16",
        )
        self._sampling_params = SamplingParams(
            temperature=self.temperature,
            top_p=self.top_p,
            max_tokens=self.max_new_tokens,
        )
        logger.info("Loaded model with vLLM backend")

    def generate(self, messages: list[dict], **kwargs) -> str:
        """
        Generate a response from the model given a conversation history.
        
        Args:
            messages: List of {"role": "system"|"user"|"assistant", "content": "..."}
            
        Returns:
            Generated text response
        """
        self._ensure_loaded()

        temperature = kwargs.get("temperature", self.temperature)
        max_new_tokens = kwargs.get("max_new_tokens", self.max_new_tokens)

        if self.backend == "vllm":
            return self._generate_vllm(messages)
        else:
            return self._generate_transformers(messages, temperature, max_new_tokens)

    def _generate_transformers(self, messages: list[dict], temperature: float, max_new_tokens: int) -> str:
        """Generate using HuggingFace Transformers pipeline."""
        import torch

        # Apply chat template
        if hasattr(self._tokenizer, "apply_chat_template"):
            prompt = self._tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True,
            )
        else:
            prompt = self._format_messages_manual(messages)

        inputs = self._tokenizer(prompt, return_tensors="pt", truncation=True, max_length=self.max_seq_length)
        inputs = {k: v.to(self._model.device) for k, v in inputs.items()}

        with torch.no_grad():
            outputs = self._model.generate(
                **inputs,
                max_new_tokens=max_new_tokens,
                temperature=temperature,
                top_p=self.top_p,
                do_sample=temperature > 0,
                pad_token_id=self._tokenizer.pad_token_id,
                eos_token_id=self._tokenizer.eos_token_id,
            )

        # Decode only the new tokens
        new_tokens = outputs[0][inputs["input_ids"].shape[1]:]
        response = self._tokenizer.decode(new_tokens, skip_special_tokens=False)

        # Clean up special tokens we want to keep
        for token in ["[THOUGHT]", "[ACTION]", "[OBSERVATION]", "[CONCLUSION]", "[TOOL_CALL]", "[/TOOL_CALL]", "[/CONCLUSION]"]:
            response = response.replace(f" {token}", f"\n{token}")

        return response.strip()

    def _generate_vllm(self, messages: list[dict]) -> str:
        """Generate using vLLM."""
        prompt = self._format_messages_manual(messages)
        outputs = self._model.generate([prompt], self._sampling_params)
        return outputs[0].outputs[0].text.strip()

    def _format_messages_manual(self, messages: list[dict]) -> str:
        """Manually format messages into a prompt string."""
        parts = []
        for msg in messages:
            role = msg["role"]
            content = msg["content"]
            if role == "system":
                parts.append(f"<|system|>\n{content}\n<|end|>")
            elif role == "user":
                parts.append(f"<|user|>\n{content}\n<|end|>")
            elif role == "assistant":
                parts.append(f"<|assistant|>\n{content}\n<|end|>")
        parts.append("<|assistant|>")
        return "\n".join(parts)

    def get_token_count(self, text: str) -> int:
        """Count tokens in a text string."""
        self._ensure_loaded()
        if self._tokenizer:
            return len(self._tokenizer.encode(text))
        return len(text.split()) * 1.3  # Rough estimate
