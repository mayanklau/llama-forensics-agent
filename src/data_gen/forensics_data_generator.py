"""
Forensics Synthetic Data Generator — produces realistic forensic investigation
scenarios for fine-tuning. Generates multi-step ReAct traces with tool calls,
observations, and conclusions across various incident types.
"""

import os
import json
import random
import hashlib
import logging
import argparse
from datetime import datetime, timedelta
from typing import Optional

logger = logging.getLogger(__name__)

# ─── Incident type definitions ───────────────────────────────────────────────

INCIDENT_TYPES = {
    "ransomware": {
        "description_templates": [
            "Multiple hosts on {network} subnet reporting encrypted files with .{ext} extension",
            "Ransom note discovered on {host}, files encrypted with {cipher} algorithm",
            "Endpoint detection flagged suspicious encryption activity on {host}",
        ],
        "evidence_types": ["disk_image", "memory_dump", "network_pcap", "event_logs", "ransomware_sample"],
        "typical_mitre": ["T1566", "T1059.001", "T1547.001", "T1486", "T1490", "T1027"],
        "kill_chain": ["initial_access", "execution", "persistence", "defense_evasion", "impact"],
    },
    "data_breach": {
        "description_templates": [
            "Suspicious data transfer detected from {host} to external IP {ip}",
            "DLP alert triggered: {size}GB of sensitive data uploaded to {service}",
            "Unauthorized access to {database} database from {source_ip}",
        ],
        "evidence_types": ["network_pcap", "event_logs", "database_logs", "proxy_logs", "disk_image"],
        "typical_mitre": ["T1078", "T1021", "T1560", "T1048", "T1071"],
        "kill_chain": ["initial_access", "lateral_movement", "collection", "exfiltration"],
    },
    "malware_infection": {
        "description_templates": [
            "AV alert for {malware_family} on {host}, possible C2 communication detected",
            "Behavioral analysis flagged {process} on {host} for suspicious API calls",
            "Multiple hosts reporting to same C2 domain: {domain}",
        ],
        "evidence_types": ["malware_sample", "memory_dump", "network_pcap", "event_logs", "browser_artifacts"],
        "typical_mitre": ["T1566.001", "T1059", "T1055", "T1071.001", "T1003"],
        "kill_chain": ["initial_access", "execution", "privilege_escalation", "command_and_control"],
    },
    "insider_threat": {
        "description_templates": [
            "Employee {user} accessing files outside their department scope",
            "Unusual data transfer patterns from {user} account during off-hours",
            "USB device connected to {host} by {user} followed by large file copy",
        ],
        "evidence_types": ["event_logs", "disk_image", "usb_logs", "email_logs", "proxy_logs"],
        "typical_mitre": ["T1078", "T1074", "T1052", "T1560", "T1565"],
        "kill_chain": ["collection", "exfiltration"],
    },
    "apt_intrusion": {
        "description_templates": [
            "Persistent access detected: {threat_actor} indicators found on {host}",
            "Custom implant discovered in memory on {host}, matches {apt_group} TTPs",
            "Supply chain compromise suspected: {software} update contains backdoor",
        ],
        "evidence_types": ["memory_dump", "disk_image", "network_pcap", "event_logs", "malware_sample", "registry_hives"],
        "typical_mitre": ["T1195", "T1055", "T1059.001", "T1547", "T1071", "T1041", "T1003"],
        "kill_chain": ["initial_access", "execution", "persistence", "privilege_escalation",
                       "defense_evasion", "credential_access", "lateral_movement", "exfiltration"],
    },
    "web_compromise": {
        "description_templates": [
            "Web application firewall detected SQL injection attempts on {app}",
            "Webshell {filename} discovered on {host} web server",
            "Customer data exfiltration from {app} via compromised API endpoint",
        ],
        "evidence_types": ["web_logs", "disk_image", "network_pcap", "waf_logs"],
        "typical_mitre": ["T1190", "T1505.003", "T1059.004", "T1048"],
        "kill_chain": ["initial_access", "persistence", "collection", "exfiltration"],
    },
}

# ─── IOC generators ──────────────────────────────────────────────────────────

def _random_ip() -> str:
    return f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

def _random_domain() -> str:
    words = ["cloud", "sync", "update", "service", "api", "cdn", "static", "mail", "secure", "vpn"]
    tlds = [".com", ".net", ".org", ".io", ".xyz", ".top", ".info"]
    return f"{random.choice(words)}{random.randint(1,999)}{random.choice(tlds)}"

def _random_hash() -> str:
    return hashlib.sha256(str(random.random()).encode()).hexdigest()

def _random_hostname() -> str:
    prefixes = ["ws", "srv", "dc", "web", "db", "app", "dev", "prod", "finance", "hr"]
    return f"{random.choice(prefixes)}-{random.randint(1,99):02d}"

def _random_user() -> str:
    first = ["john", "jane", "bob", "alice", "mike", "sarah", "admin", "svc"]
    last = ["doe", "smith", "jones", "chen", "patel", "garcia", "wilson", "kim"]
    return f"{random.choice(first)}.{random.choice(last)}"

def _random_timestamp(base: Optional[datetime] = None, range_hours: int = 72) -> str:
    base = base or datetime(2025, 1, 15, 10, 0, 0)
    offset = timedelta(seconds=random.randint(0, range_hours * 3600))
    return (base + offset).strftime("%Y-%m-%dT%H:%M:%SZ")


# ─── Scenario generation ─────────────────────────────────────────────────────

def generate_scenario(incident_type: Optional[str] = None) -> dict:
    """Generate a complete forensic investigation scenario with ReAct trace."""
    if incident_type is None:
        incident_type = random.choice(list(INCIDENT_TYPES.keys()))

    config = INCIDENT_TYPES[incident_type]
    host = _random_hostname()
    ip = _random_ip()
    user = _random_user()

    # Generate description
    template = random.choice(config["description_templates"])
    description = template.format(
        host=host, ip=ip, user=user, network="10.0.0.0/24",
        ext=random.choice(["locked", "encrypted", "crypt", "enc"]),
        cipher=random.choice(["AES-256", "RSA-2048", "ChaCha20"]),
        size=random.randint(1, 50), service=random.choice(["Dropbox", "AWS S3", "Google Drive"]),
        database=random.choice(["customers_db", "hr_records", "finance_prod"]),
        source_ip=_random_ip(),
        malware_family=random.choice(["Emotet", "TrickBot", "Qakbot", "Cobalt Strike", "Sliver"]),
        process=random.choice(["svchost.exe", "rundll32.exe", "powershell.exe", "cmd.exe"]),
        domain=_random_domain(),
        threat_actor=random.choice(["APT28", "APT29", "Lazarus", "Turla", "Sandworm"]),
        apt_group=random.choice(["APT28", "APT29", "Lazarus"]),
        software=random.choice(["SolarWinds", "Kaseya", "3CX"]),
        app=random.choice(["web-portal", "api-gateway", "customer-portal"]),
        filename=random.choice(["cmd.aspx", "shell.php", "tunnel.jsp"]),
    )

    # Generate evidence
    evidence = [
        f"/evidence/{incident_type}/{host}_{etype}.{'E01' if etype == 'disk_image' else 'raw' if etype == 'memory_dump' else 'pcap' if 'pcap' in etype else 'evtx'}"
        for etype in random.sample(config["evidence_types"], min(4, len(config["evidence_types"])))
    ]

    # Generate investigation steps (ReAct trace)
    steps = _generate_investigation_steps(incident_type, config, host, ip, evidence)

    # Generate IOCs
    iocs = [_random_ip() for _ in range(random.randint(2, 5))]
    iocs.extend([_random_domain() for _ in range(random.randint(1, 3))])
    iocs.extend([_random_hash() for _ in range(random.randint(1, 3))])

    # Generate findings
    mitre_techniques = random.sample(config["typical_mitre"], min(4, len(config["typical_mitre"])))
    confidence = random.choice(["HIGH", "MEDIUM", "HIGH"])

    findings = _generate_findings(incident_type, host, ip, user, mitre_techniques)

    return {
        "incident_type": incident_type,
        "description": description,
        "evidence": evidence,
        "investigation_steps": steps,
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre_techniques,
        "confidence": confidence,
        "host": host,
        "timestamps": [_random_timestamp() for _ in range(5)],
    }


def _generate_investigation_steps(incident_type: str, config: dict, host: str, ip: str, evidence: list) -> list:
    """Generate a realistic sequence of investigation steps."""
    steps = []

    # Initial assessment thought
    steps.append({
        "type": "thought",
        "content": f"This appears to be a {incident_type} incident affecting {host}. "
                   f"I should start by analyzing the available evidence: {', '.join(evidence)}. "
                   f"Let me begin with the most volatile evidence first."
    })

    # Tool-calling steps based on evidence
    tool_mapping = {
        "disk_image": ("disk_analyzer", {"analysis_type": "full_scan"}),
        "memory_dump": ("memory_analyzer", {"plugins": ["pslist", "pstree", "netscan", "malfind", "cmdline"]}),
        "network_pcap": ("network_forensics", {"analysis_type": "full"}),
        "malware_sample": ("malware_triage", {"analysis_depth": "deep"}),
        "event_logs": ("log_analyzer", {"time_window": "72h"}),
        "registry_hives": ("registry_parser", {"analysis_type": "full"}),
        "browser_artifacts": ("browser_forensics", {"browsers": ["chrome", "firefox", "edge"]}),
    }

    for ev in evidence[:3]:
        ev_type = ev.split("_")[-1].split(".")[0]
        for key, (tool, params) in tool_mapping.items():
            if key.startswith(ev_type) or ev_type in key:
                steps.append({
                    "type": "thought",
                    "content": f"Analyzing {ev} using {tool} to gather forensic artifacts."
                })
                full_params = {"image_path" if "disk" in tool else "dump_path" if "memory" in tool else "pcap_path" if "network" in tool else "file_path" if "malware" in tool else "log_sources": ev}
                full_params.update(params)
                steps.append({"type": "action", "tool": tool, "params": full_params})
                steps.append({
                    "type": "observation",
                    "content": f"Analysis of {ev} completed. Found {random.randint(3, 15)} artifacts "
                              f"including {random.choice(['suspicious processes', 'encrypted files', 'network connections', 'persistence mechanisms', 'credential access attempts'])}."
                })
                break

    # IOC extraction
    steps.append({
        "type": "thought",
        "content": f"Let me extract and correlate IOCs from the collected evidence to build the attack chain."
    })
    steps.append({"type": "action", "tool": "ioc_extractor", "params": {"source": evidence[0], "enrich": True}})
    steps.append({
        "type": "observation",
        "content": f"Extracted IOCs: {random.randint(5, 20)} IPs, {random.randint(2, 8)} domains, "
                   f"{random.randint(1, 5)} file hashes. Cross-referencing with threat intelligence."
    })

    # Timeline
    steps.append({
        "type": "thought",
        "content": "Building a super-timeline to establish the sequence of attacker activities."
    })
    steps.append({"type": "action", "tool": "timeline_builder", "params": {"sources": evidence}})
    steps.append({
        "type": "observation",
        "content": f"Timeline constructed with {random.randint(50, 500)} events spanning {random.randint(2, 72)} hours."
    })

    return steps


def _generate_findings(incident_type: str, host: str, ip: str, user: str, mitre_techniques: list) -> str:
    """Generate realistic investigation findings text."""
    templates = {
        "ransomware": f"Host {host} was compromised via phishing email. Attacker deployed ransomware after establishing persistence through scheduled tasks. Files encrypted using AES-256. Lateral movement detected to 3 additional hosts. Recovery possible from backup.",
        "data_breach": f"Unauthorized access to sensitive data initiated from compromised account {user}. Approximately 15GB of data exfiltrated to external IP {ip} over encrypted channel. Initial access via credential stuffing attack.",
        "malware_infection": f"Host {host} infected with multi-stage malware. Initial dropper delivered via spearphishing. C2 communication established to {ip}. Process injection into svchost.exe for persistence. Credential harvesting detected.",
        "insider_threat": f"User {user} systematically accessed files outside their authorized scope over 2-week period. USB device used to exfiltrate 8GB of proprietary data. Activity occurred during off-hours to avoid detection.",
        "apt_intrusion": f"Advanced persistent threat detected on {host}. Custom implant using DLL side-loading for persistence. Living-off-the-land techniques used extensively. Multiple compromised accounts identified. Estimated dwell time: 45 days.",
        "web_compromise": f"Web application on {host} compromised via SQL injection. Webshell deployed for persistent access. Database contents exfiltrated. {random.randint(10000, 500000)} customer records potentially exposed.",
    }
    return templates.get(incident_type, f"Investigation of {incident_type} on {host} revealed multiple forensic artifacts.")


def generate_dataset(output_dir: str, num_samples: int = 50000, eval_ratio: float = 0.1):
    """Generate a full training dataset."""
    os.makedirs(output_dir, exist_ok=True)

    train_file = os.path.join(output_dir, "forensics_train.jsonl")
    eval_file = os.path.join(output_dir, "forensics_eval.jsonl")

    num_eval = int(num_samples * eval_ratio)
    num_train = num_samples - num_eval

    from src.training.dataset_builder import build_training_sample

    logger.info(f"Generating {num_train} training + {num_eval} eval samples")

    # Training set
    with open(train_file, "w") as f:
        for i in range(num_train):
            scenario = generate_scenario()
            sample = build_training_sample(scenario)
            f.write(json.dumps(sample) + "\n")
            if (i + 1) % 5000 == 0:
                logger.info(f"Generated {i + 1}/{num_train} training samples")

    # Eval set
    with open(eval_file, "w") as f:
        for i in range(num_eval):
            scenario = generate_scenario()
            sample = build_training_sample(scenario)
            f.write(json.dumps(sample) + "\n")

    logger.info(f"Dataset saved: {train_file} ({num_train}), {eval_file} ({num_eval})")
    return train_file, eval_file


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate forensics training data")
    parser.add_argument("--output", default="data/synthetic/")
    parser.add_argument("--samples", type=int, default=50000)
    parser.add_argument("--eval-ratio", type=float, default=0.1)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO)
    generate_dataset(args.output, args.samples, args.eval_ratio)
