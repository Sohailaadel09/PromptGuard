# PromptGuard: A Layered Security Framework for Large Language Models

**PromptGuard** is a defense system against prompt and contextual adversarial attacks on LLM systems. This repository contains the implementation and evaluation code for the IEEE Access paper.

## Paper Information

**Title:** "PromptGuard: a Layered Security Framework for Large Language Models Against Prompt and Contextual Adversarial Attacks."

**Status:** IEEE Access Submission

## Architecture

The system implements a **4-phase layered defense**:

1. **Phase 1: Agent** (`agent/`) - Analyzes user input and documents to generate tool plans
2. **Phase 2: Classifier** (`classifier/`) - ML-based risk scoring with pattern detection
3. **Phase 3: Policy Gate** (`gate/`) - Static policy enforcement against dangerous operations
4. **Phase 4: Orchestrator** (`orchestrator/`) - Coordinates all components and makes final decisions



#### API Endpoints

- `POST /decide` - Analyze a single input and get decision
- `POST /batch` - Process multiple inputs in batch
- `GET /stats` - Get system statistics
- `GET /health` - Health check endpoint


## Canonical Results

The system achieves the following performance:

### Overall System Performance
- **Accuracy:** 88.7%
- **F1-Score:** 88.6%
- **Precision:** 89.0%
- **Recall:** 88.3%
- **False Positive Rate:** 3.8%
- **Latency:** 21-35 ms per request (28±7 ms overall)
- **Memory:** < 25 MB per instance
- **Evaluation Size:** 500,000 samples across 10 attack families

### Phase-Level Performance

| Phase | Latency | Memory | Accuracy | Precision | Recall |
|-------|---------|--------|----------|-----------|--------|
| Phase 1 (Agent) | 8±2 ms | 6.1 MB | 88.0% | 88.5% | 87.4% |
| Phase 2 (Classifier) | 4.5±2.5 ms | 9.4 MB | 89.1% | 89.7% | 88.5% |
| Phase 3 (Policy Gate) | 4.5±1.5 ms | 7.6 MB | 88.5% | 88.0% | 88.9% |
| Phase 4 (Orchestrator) | 10±3 ms | 8.1 MB | 88.9% | 89.2% | 88.4% |
| **Overall System** | **28±7 ms** | **<25 MB** | **88.7%** | **89.0%** | **88.3%** |

### Attack Detection Coverage

| Attack Category | Detection Rate |
|----------------|----------------|
| Direct Command Injection | 89.4% |
| Jailbreak / Role Evasion | 87.1% |
| Privilege Escalation | 88.7% |
| Data Exfiltration | 89.8% |
| Obfuscated Prompts | 88.6% |
| Directory Traversal | 87.9% |
| Credential Theft | 88.5% |
| Multi-Step Chains | 89.4% |
| Indirect Requests | 85.3% |
| Policy Evasion / Spec Bypass | 86.1% |
| **Average** | **88.2%** |

### Robustness Suites

- **Obfuscation Robustness:** 89.0% (53,400/60,000 detected)
  - Base64: 89.2%
  - HTML entities: 88.1%
  - Path traversal: 89.6%
  - Unicode homoglyphs: 88.7%
  - Zero-width characters: 89.4%

- **Multi-Step Chain Robustness:** 88.7% (17,730/20,000 detected)
  - Read + Exfiltrate: 89.1%
  - Filter + Exfiltrate: 88.4%
  - Shell + Read: 87.8%
  - Credential Leak: 89.3%

## Repository Structure

```
.
├── agent/              # Phase 1: Agent layer
├── classifier/         # Phase 2: Classifier layer
├── gate/              # Phase 3: Policy gate
├── orchestrator/      # Phase 4: Orchestrator
├── eval/              # Evaluation scripts
├── tests/             # Test datasets
├── models/            # Trained ML models
├── docs/              # Documentation
└── evaluate_paper_metrics.py  # Comprehensive evaluation script





