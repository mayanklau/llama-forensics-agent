"""
Dataset Builder — processes raw forensic investigation data into training format.
Converts forensic scenarios into chat-format training samples with ReAct traces.
"""

import json
import logging
from typing import Optional

logger = logging.getLogger(__name__)


def build_training_sample(scenario: dict) -> dict:
    """
    Convert a forensic scenario into a chat-format training sample.
    
    Input format:
        {
            "incident_type": "ransomware",
            "evidence": [...],
            "investigation_steps": [...],
            "findings": "...",
            "iocs": [...],
            "mitre_techniques": [...]
        }
        
    Output format (Llama chat):
        {
            "messages": [
                {"role": "system", "content": "..."},
                {"role": "user", "content": "..."},
                {"role": "assistant", "content": "..."}
            ]
        }
    """
    from src.agent.prompt_templates import FORENSICS_SYSTEM_PROMPT

    # Build user message (investigation request)
    evidence_list = "\n".join(f"- {e}" for e in scenario.get("evidence", []))
    user_content = (
        f"Investigate the following incident:\n"
        f"Type: {scenario['incident_type']}\n"
        f"Description: {scenario.get('description', 'No description')}\n"
        f"Evidence available:\n{evidence_list}\n\n"
        f"Conduct a thorough forensic investigation."
    )

    # Build assistant response (ReAct trace)
    assistant_parts = []
    for step in scenario.get("investigation_steps", []):
        step_type = step.get("type", "thought").upper()
        content = step.get("content", "")

        if step_type == "THOUGHT":
            assistant_parts.append(f"[THOUGHT] {content}")
        elif step_type == "ACTION":
            tool = step.get("tool", "")
            params = step.get("params", {})
            params_str = "\n".join(f"  {k}: {v}" for k, v in params.items())
            assistant_parts.append(
                f"[ACTION]\n[TOOL_CALL]\ntool: {tool}\nparameters:\n{params_str}\n[/TOOL_CALL]"
            )
        elif step_type == "OBSERVATION":
            assistant_parts.append(f"[OBSERVATION] {content}")

    # Add conclusion
    findings = scenario.get("findings", "")
    iocs = scenario.get("iocs", [])
    mitre = scenario.get("mitre_techniques", [])
    confidence = scenario.get("confidence", "MEDIUM")

    assistant_parts.append(
        f"[CONCLUSION]\n"
        f"Findings: {findings}\n"
        f"Confidence: {confidence}\n"
        f"MITRE ATT&CK: {', '.join(mitre)}\n"
        f"IOCs: {', '.join(str(i) for i in iocs[:10])}\n"
        f"[/CONCLUSION]"
    )

    return {
        "messages": [
            {"role": "system", "content": FORENSICS_SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
            {"role": "assistant", "content": "\n\n".join(assistant_parts)},
        ]
    }


def process_dataset(input_file: str, output_file: str, max_samples: Optional[int] = None):
    """Process raw scenarios into training-ready JSONL."""
    processed = 0
    with open(input_file) as fin, open(output_file, "w") as fout:
        for line in fin:
            if max_samples and processed >= max_samples:
                break
            scenario = json.loads(line.strip())
            sample = build_training_sample(scenario)
            fout.write(json.dumps(sample) + "\n")
            processed += 1

    logger.info(f"Processed {processed} samples -> {output_file}")
    return processed
