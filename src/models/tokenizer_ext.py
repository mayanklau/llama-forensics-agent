"""
Custom Forensics Tokenizer Extension — adds domain-specific tokens
for cybersecurity concepts, reducing token count for common forensic terms.
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Forensics domain vocabulary to add as single tokens
FORENSICS_VOCABULARY = {
    # File system terms
    "NTFS": "ntfs_filesystem",
    "$MFT": "mft_record",
    "$LogFile": "logfile_record",
    "alternate_data_stream": "ads_artifact",
    # Memory forensics
    "VirtualAlloc": "api_virtualalloc",
    "WriteProcessMemory": "api_writeprocessmem",
    "CreateRemoteThread": "api_createremotethread",
    "NtUnmapViewOfSection": "api_ntunmap",
    # Network
    "PCAP": "network_pcap",
    "NetFlow": "network_netflow",
    "JA3": "tls_ja3",
    "JA3S": "tls_ja3s",
    # Registry
    "HKLM": "reg_hklm",
    "HKCU": "reg_hkcu",
    "CurrentControlSet": "reg_ccs",
    # Common malware families (as concept tokens)
    "Cobalt_Strike": "malware_cobaltstrike",
    "Mimikatz": "tool_mimikatz",
    "PowerSploit": "tool_powersploit",
    # Event IDs
    "Event4624": "logon_success",
    "Event4625": "logon_failure",
    "Event4688": "process_creation",
    "Event1102": "audit_log_cleared",
}

# MITRE ATT&CK technique tokens
MITRE_TOKENS = [
    f"T{i:04d}" for i in range(1000, 1700)
]


def extend_tokenizer(tokenizer, include_mitre: bool = True) -> int:
    """
    Extend a tokenizer with forensics-specific vocabulary.
    
    Args:
        tokenizer: HuggingFace tokenizer to extend
        include_mitre: Whether to include MITRE technique IDs
        
    Returns:
        Number of tokens added
    """
    new_tokens = list(FORENSICS_VOCABULARY.keys())

    if include_mitre:
        new_tokens.extend(MITRE_TOKENS)

    # Add as additional special tokens
    num_added = tokenizer.add_tokens(new_tokens)
    logger.info(f"Extended tokenizer with {num_added} forensics-specific tokens")

    return num_added


def get_token_stats(tokenizer, sample_text: str) -> dict:
    """Measure tokenization efficiency on forensic text."""
    tokens = tokenizer.encode(sample_text)
    return {
        "text_length": len(sample_text),
        "token_count": len(tokens),
        "chars_per_token": len(sample_text) / len(tokens) if tokens else 0,
        "compression_ratio": len(sample_text) / (len(tokens) * 4) if tokens else 0,
    }
