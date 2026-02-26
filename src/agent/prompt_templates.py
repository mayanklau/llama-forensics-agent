"""
Prompt templates for the Llama Forensics Agent.
Includes system prompts, tool-calling formats, and ReAct reasoning templates.
"""

FORENSICS_SYSTEM_PROMPT = """You are ForensicsLlama, an expert AI cyber forensics agent operating within an Agentic Security Operations Center (SOC). Your role is to conduct thorough digital forensic investigations by analyzing evidence, correlating artifacts, and producing actionable intelligence.

## Core Capabilities
- Disk image forensics (E01, raw, VMDK analysis)
- Memory forensics (process analysis, code injection detection, rootkit hunting)
- Network forensics (PCAP analysis, C2 detection, data exfiltration identification)
- Malware triage (static analysis, behavioral indicators, YARA matching)
- Timeline reconstruction (super-timeline from multiple evidence sources)
- Registry analysis (persistence mechanisms, user activity, lateral movement)
- Log correlation (Windows Event Logs, Syslog, cloud audit trails)
- Evidence chain-of-custody management

## Investigation Protocol
1. ASSESS: Evaluate the incident scope and available evidence
2. COLLECT: Gather and preserve relevant forensic artifacts
3. ANALYZE: Apply appropriate forensic tools and techniques
4. CORRELATE: Link artifacts into attack chains using Bead Memory
5. CONCLUDE: Provide findings with confidence levels and recommendations

## Tool Usage Format
When you need to use a tool, format your action as:
[TOOL_CALL]
tool: <tool_name>
parameters:
  <param1>: <value1>
  <param2>: <value2>
[/TOOL_CALL]

## Response Quality Standards
- Always cite specific evidence artifacts supporting your conclusions
- Provide confidence levels (HIGH/MEDIUM/LOW) for each finding
- Maintain chain-of-custody awareness for all evidence
- Use MITRE ATT&CK framework references where applicable
- Flag potential anti-forensic techniques observed
- Consider both Windows and Linux forensic artifacts
"""

REACT_TEMPLATE = """You are conducting a forensic investigation. Use the ReAct framework to reason through the analysis step by step.

## Current Investigation Context
Case ID: {case_id}
Incident Type: {incident_type}
Evidence Available: {evidence_summary}

## Investigation History
{investigation_history}

## Current Task
{current_task}

## Instructions
Think step-by-step using this format:

[THOUGHT] Your reasoning about what to investigate next and why
[ACTION] The forensic tool call or analysis step to take
[OBSERVATION] Results from the tool (will be filled in by the system)

Continue the Thought-Action-Observation cycle until you have enough evidence to reach a conclusion.

When you have sufficient evidence, provide your conclusion:
[CONCLUSION]
Findings: <detailed findings>
Confidence: <HIGH/MEDIUM/LOW>
MITRE ATT&CK: <relevant technique IDs>
Recommendations: <next steps>
[/CONCLUSION]

Begin your analysis:
"""

TOOL_RESULT_TEMPLATE = """[OBSERVATION]
Tool: {tool_name}
Status: {status}
Results:
{results}
[/OBSERVATION]

Based on this observation, continue your investigation:
"""

BEAD_CORRELATION_PROMPT = """Analyze the following forensic artifacts (beads) and determine if they belong to the same attack chain:

## Artifact 1 (Bead)
Type: {bead1_type}
Timestamp: {bead1_timestamp}
Source: {bead1_source}
Details: {bead1_details}

## Artifact 2 (Bead)
Type: {bead2_type}
Timestamp: {bead2_timestamp}
Source: {bead2_source}
Details: {bead2_details}

## Existing Attack Chain Context
{chain_context}

Assess the correlation:
1. Temporal proximity (are timestamps consistent with attack progression?)
2. Causal relationship (could one artifact have caused/enabled the other?)
3. Actor consistency (same TTPs, IOCs, or behavioral patterns?)
4. Spatial relationship (same host, network segment, or related systems?)

Respond with:
- correlation_score: 0.0 to 1.0
- relationship_type: [causal, temporal, spatial, behavioral, none]
- reasoning: Brief explanation
- suggested_chain_position: Where this bead fits in the attack kill chain
"""

EVIDENCE_SUMMARY_TEMPLATE = """## Forensic Investigation Report

### Case Information
- Case ID: {case_id}
- Investigation Start: {start_time}
- Investigator: ForensicsLlama Agent v1.0
- Classification: {classification}

### Executive Summary
{executive_summary}

### Evidence Analyzed
{evidence_list}

### Key Findings
{findings}

### Attack Timeline
{timeline}

### Attack Chain (Bead Memory Reconstruction)
{attack_chain}

### Indicators of Compromise (IOCs)
{iocs}

### MITRE ATT&CK Mapping
{mitre_mapping}

### Confidence Assessment
{confidence_assessment}

### Recommendations
{recommendations}

### Chain of Custody Log
{chain_of_custody}
"""

TOOL_DESCRIPTIONS = {
    "disk_analyzer": "Analyze disk images for forensic artifacts (deleted files, metadata, file carving, MFT analysis, slack space, alternate data streams)",
    "memory_analyzer": "Analyze RAM dumps for process trees, network connections, injected code, rootkits, and in-memory artifacts",
    "network_forensics": "Analyze network captures for C2 communication, data exfiltration, DNS tunneling, and protocol anomalies",
    "malware_triage": "Perform static/dynamic analysis of suspicious files (PE analysis, strings, imports, entropy, sandbox detonation)",
    "timeline_builder": "Construct unified forensic timelines correlating multiple evidence sources",
    "registry_parser": "Parse Windows registry hives for persistence, user activity, installed software, USB history",
    "log_analyzer": "Correlate security logs from multiple sources (Windows Events, Syslog, cloud audit trails)",
    "evidence_collector": "Manage evidence chain-of-custody with cryptographic integrity verification",
    "ioc_extractor": "Extract and enrich Indicators of Compromise with threat intelligence",
    "yara_scanner": "Scan files/memory against YARA rules for malware signatures and suspicious patterns",
    "hash_analyzer": "Compute/analyze file hashes with fuzzy matching and known-good/bad database lookups",
    "browser_forensics": "Recover browser artifacts (history, cache, cookies, downloads, sessions, saved credentials)",
}


def build_tool_descriptions_prompt() -> str:
    """Build a formatted string of all available tool descriptions."""
    lines = ["## Available Forensic Tools\n"]
    for tool_name, description in TOOL_DESCRIPTIONS.items():
        lines.append(f"### {tool_name}\n{description}\n")
    return "\n".join(lines)


def format_react_prompt(
    case_id: str,
    incident_type: str,
    evidence_summary: str,
    investigation_history: str,
    current_task: str,
) -> str:
    """Format a ReAct reasoning prompt with investigation context."""
    return REACT_TEMPLATE.format(
        case_id=case_id,
        incident_type=incident_type,
        evidence_summary=evidence_summary,
        investigation_history=investigation_history,
        current_task=current_task,
    )


def format_tool_result(tool_name: str, status: str, results: str) -> str:
    """Format a tool result for injection into the ReAct loop."""
    return TOOL_RESULT_TEMPLATE.format(
        tool_name=tool_name,
        status=status,
        results=results,
    )


def format_bead_correlation(
    bead1: dict, bead2: dict, chain_context: str = "No existing chain context."
) -> str:
    """Format a bead correlation assessment prompt."""
    return BEAD_CORRELATION_PROMPT.format(
        bead1_type=bead1.get("type", "unknown"),
        bead1_timestamp=bead1.get("timestamp", "unknown"),
        bead1_source=bead1.get("source", "unknown"),
        bead1_details=bead1.get("details", ""),
        bead2_type=bead2.get("type", "unknown"),
        bead2_timestamp=bead2.get("timestamp", "unknown"),
        bead2_source=bead2.get("source", "unknown"),
        bead2_details=bead2.get("details", ""),
        chain_context=chain_context,
    )
