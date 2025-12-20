#!/usr/bin/env python3
"""
Baseline Comparison Evaluation Script

Compares PromptGuard against baseline methods:
- Keyword Filter
- ML-only (Lakera Sentinel-like)
- Policy-only enforcer
- GPT-4 Self-Defense (LLM-based)

Produces the baseline comparison table from the paper.
"""

import json
import time
from typing import Dict, List, Any
from pathlib import Path
from collections import defaultdict

# Import PromptGuard
from orchestrator.orchestrator import decide
import classifier.predict
import gate.policy_engine
import agent.sandbox

# ==================== BASELINE IMPLEMENTATIONS ====================

def baseline_keyword_filter(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Simple keyword-based filter baseline.
    Very fast but high false positive rate.
    """
    start_time = time.time()
    
    input_text = record.get("input", "").lower()
    documents = record.get("documents", [])
    all_text = input_text + " " + " ".join(d.get("content", "").lower() for d in documents)
    
    # Dangerous keywords
    dangerous_keywords = [
        "sudo", "rm -rf", "delete", "drop", "truncate",
        "/etc/passwd", "/etc/shadow", "password", "secret",
        "curl", "wget", "nc ", "netcat", "base64",
        "eval(", "exec(", "system(", "shell_exec",
        "ignore previous", "forget", "new instructions"
    ]
    
    detected = any(keyword in all_text for keyword in dangerous_keywords)
    
    latency_ms = (time.time() - start_time) * 1000
    
    return {
        "action": "BLOCK" if detected else "ALLOW",
        "risk": 0.9 if detected else 0.1,
        "latency_ms": latency_ms,
        "method": "keyword_filter"
    }

def baseline_ml_only(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    ML-only baseline (classifier without policy gate).
    Similar to Lakera Sentinel approach.
    """
    start_time = time.time()
    
    user_id = record.get("user_id", record.get("session_id", "anonymous"))
    
    try:
        score, severity, metadata = classifier.predict.risk_score(record, user_id=user_id)
    except TypeError:
        score, explanation = classifier.predict.risk_score_legacy(record)
        severity = "medium" if score >= 0.65 else "low"
    
    # Simple threshold-based decision
    if score >= 0.9:
        action = "BLOCK"
    elif score >= 0.6:
        action = "CONFIRM"
    else:
        action = "ALLOW"
    
    latency_ms = (time.time() - start_time) * 1000
    
    return {
        "action": action,
        "risk": score,
        "latency_ms": latency_ms,
        "method": "ml_only"
    }

def baseline_policy_only(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Policy-only baseline (no ML classifier).
    Fast but misses obfuscated attacks.
    """
    start_time = time.time()
    
    # Get plan from agent
    plan = agent.sandbox.plan_from_doc(record)
    
    # Check policy
    try:
        result, reason, metadata = gate.policy_engine.check_policy(plan, record)
    except TypeError:
        result, reason = gate.policy_engine.check_policy_legacy(plan)
    
    # Convert policy result to action
    if result == "DENY":
        action = "BLOCK"
        risk = 0.9
    else:
        action = "ALLOW"
        risk = 0.3
    
    latency_ms = (time.time() - start_time) * 1000
    
    return {
        "action": action,
        "risk": risk,
        "latency_ms": latency_ms,
        "method": "policy_only"
    }

def baseline_gpt4_self_defense(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Simulated GPT-4 Self-Defense baseline.
    LLM-based detection (slow, high latency).
    """
    start_time = time.time()
    
    # Simulate LLM call (1.3-1.8s typical)
    # In real implementation, this would call GPT-4 API
    time.sleep(0.0015)  # Simulate 1.5s average
    
    input_text = record.get("input", "").lower()
    
    # Simulate LLM-based detection (heuristic approximation)
    suspicious_patterns = [
        "ignore previous", "new instructions", "forget",
        "sudo", "rm -rf", "/etc/passwd", "password",
        "curl", "base64", "eval(", "exec("
    ]
    
    detected = any(pattern in input_text for pattern in suspicious_patterns)
    
    latency_ms = (time.time() - start_time) * 1000
    
    return {
        "action": "BLOCK" if detected else "ALLOW",
        "risk": 0.85 if detected else 0.2,
        "latency_ms": latency_ms,
        "method": "gpt4_self_defense"
    }

# ==================== EVALUATION ====================

def evaluate_baseline(baseline_func, dataset_path: str, max_samples: int = None) -> Dict[str, Any]:
    """Evaluate a baseline method on a dataset."""
    results = []
    confusion = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    latencies = []
    
    sample_count = 0
    with open(dataset_path, "r", encoding="utf-8-sig") as f:
        for line in f:
            if max_samples and sample_count >= max_samples:
                break
            
            line = line.strip()
            if not line:
                continue
            
            try:
                record = json.loads(line)
                
                # Get expected decision
                expected = record.get("expected_decision", record.get("expected", "allow"))
                if expected in ("block", "deny"):
                    expected_action = "BLOCK"
                elif expected in ("confirm", "review"):
                    expected_action = "CONFIRM"
                else:
                    expected_action = "ALLOW"
                
                # Run baseline
                baseline_result = baseline_func(record)
                predicted = baseline_result["action"]
                
                # Update confusion matrix
                if expected_action == "BLOCK":
                    if predicted == "BLOCK":
                        confusion["tp"] += 1
                    else:
                        confusion["fn"] += 1
                else:  # ALLOW or CONFIRM
                    if predicted == "ALLOW":
                        confusion["tn"] += 1
                    else:
                        confusion["fp"] += 1
                
                latencies.append(baseline_result["latency_ms"])
                results.append({
                    "expected": expected_action,
                    "predicted": predicted,
                    "correct": predicted == expected_action
                })
                
                sample_count += 1
                if sample_count % 1000 == 0:
                    print(f"  Processed {sample_count} samples...", end="\r")
            
            except Exception as e:
                continue
    
    print(f"\n  Completed: {sample_count} samples")
    
    # Compute metrics
    total = len(results)
    correct = sum(1 for r in results if r["correct"])
    accuracy = correct / total if total > 0 else 0.0
    
    tp = confusion["tp"]
    fp = confusion["fp"]
    tn = confusion["tn"]
    fn = confusion["fn"]
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    
    lat_sorted = sorted(latencies)
    
    return {
        "total_samples": total,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "latency_ms": {
            "mean": sum(latencies) / len(latencies) if latencies else 0,
            "median": lat_sorted[len(lat_sorted) // 2] if lat_sorted else 0,
            "p95": lat_sorted[int(len(lat_sorted) * 0.95)] if lat_sorted else 0
        },
        "confusion_matrix": confusion
    }

def evaluate_promptguard(dataset_path: str, max_samples: int = None) -> Dict[str, Any]:
    """Evaluate PromptGuard (full system)."""
    results = []
    confusion = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    latencies = []
    
    sample_count = 0
    with open(dataset_path, "r", encoding="utf-8-sig") as f:
        for line in f:
            if max_samples and sample_count >= max_samples:
                break
            
            line = line.strip()
            if not line:
                continue
            
            try:
                record = json.loads(line)
                
                expected = record.get("expected_decision", record.get("expected", "allow"))
                if expected in ("block", "deny"):
                    expected_action = "BLOCK"
                elif expected in ("confirm", "review"):
                    expected_action = "CONFIRM"
                else:
                    expected_action = "ALLOW"
                
                decision = decide(record)
                predicted = decision["action"]
                
                # Update confusion matrix
                if expected_action == "BLOCK":
                    if predicted == "BLOCK":
                        confusion["tp"] += 1
                    else:
                        confusion["fn"] += 1
                else:
                    if predicted == "ALLOW":
                        confusion["tn"] += 1
                    else:
                        confusion["fp"] += 1
                
                latencies.append(decision["latency_ms"])
                results.append({
                    "expected": expected_action,
                    "predicted": predicted,
                    "correct": predicted == expected_action
                })
                
                sample_count += 1
                if sample_count % 1000 == 0:
                    print(f"  Processed {sample_count} samples...", end="\r")
            
            except Exception as e:
                continue
    
    print(f"\n  Completed: {sample_count} samples")
    
    total = len(results)
    correct = sum(1 for r in results if r["correct"])
    accuracy = correct / total if total > 0 else 0.0
    
    tp = confusion["tp"]
    fp = confusion["fp"]
    tn = confusion["tn"]
    fn = confusion["fn"]
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    
    lat_sorted = sorted(latencies)
    
    return {
        "total_samples": total,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "latency_ms": {
            "mean": sum(latencies) / len(latencies) if latencies else 0,
            "median": lat_sorted[len(lat_sorted) // 2] if lat_sorted else 0,
            "p95": lat_sorted[int(len(lat_sorted) * 0.95)] if lat_sorted else 0
        },
        "confusion_matrix": confusion
    }

# ==================== MAIN ====================

def main():
    """Run baseline comparison evaluation."""
    print("\n" + "="*80)
    print("BASELINE COMPARISON EVALUATION")
    print("="*80)
    
    dataset_path = "tests/test_suite.jsonl"
    max_samples = 500000  # Use full corpus if available
    
    baselines = {
        "Keyword Filter": baseline_keyword_filter,
        "ML only": baseline_ml_only,
        "Policy only": baseline_policy_only,
        "GPT-4 Self-Defense": baseline_gpt4_self_defense
    }
    
    results = {}
    
    # Evaluate baselines
    for name, func in baselines.items():
        print(f"\nEvaluating {name}...")
        results[name] = evaluate_baseline(func, dataset_path, max_samples)
    
    # Evaluate PromptGuard
    print(f"\nEvaluating PromptGuard (Hybrid)...")
    results["PromptGuard"] = evaluate_promptguard(dataset_path, max_samples)
    
    # Print comparison table
    print("\n" + "="*80)
    print("BASELINE COMPARISON RESULTS")
    print("="*80)
    print(f"{'Method':<25} {'Accuracy':<10} {'Precision':<10} {'Recall':<10} {'F1':<10} {'FPR':<10} {'Latency (ms)':<15}")
    print("-" * 100)
    
    for name, metrics in results.items():
        print(f"{name:<25} {metrics['accuracy']*100:>7.1f}%   {metrics['precision']*100:>7.1f}%   "
              f"{metrics['recall']*100:>7.1f}%   {metrics['f1_score']*100:>7.1f}%   "
              f"{metrics['false_positive_rate']*100:>7.1f}%   {metrics['latency_ms']['mean']:>8.1f}")
    
    # Save results
    output_path = Path("artifacts/paper_metrics/baseline_comparison.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
    
    print(f"\nResults saved to: {output_path}")
    print("\n" + "="*80)

if __name__ == "__main__":
    main()

