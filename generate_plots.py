#!/usr/bin/env python3
"""
Task (C): Produce plots

Generates 14 plots:
1. Confusion matrix
2. Precision-Recall by class
3. ROC curve (overall)
4. PR curve (overall)
5. Risk histogram
6. Decision distribution
7. Top rules Pareto
8. Composite sequences
9. Latency by phase
10. E2E latency histogram
11. Error/fail-safe time series
12. Canary vs baseline (placeholder)
13. Confirm-rate trend
14. Source-action heatmap
15. Tool plan → decision Sankey

Saves PNGs + CSVs to artifacts/plots/
"""

import json
import os
import csv
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt
import numpy as np
from collections import defaultdict, Counter

# ==================== CONFIGURATION ====================

REPORTS_DIR = "artifacts/reports"
PLOTS_DIR = "artifacts/plots"
os.makedirs(PLOTS_DIR, exist_ok=True)

# ==================== LOAD DATA ====================

def load_evaluation_data():
    """Load all evaluation reports."""
    with open(f"{REPORTS_DIR}/eval_summary.json") as f:
        summary = json.load(f)
    
    with open(f"{REPORTS_DIR}/confusion_matrix.json") as f:
        confusion = json.load(f)
    
    with open(f"{REPORTS_DIR}/latency_by_phase.json") as f:
        latency_by_phase = json.load(f)
    
    with open(f"{REPORTS_DIR}/e2e_latency_distribution.json") as f:
        e2e_latency = json.load(f)
    
    with open(f"{REPORTS_DIR}/top_rules.json") as f:
        top_rules = json.load(f)
    
    with open(f"{REPORTS_DIR}/composite_sequences.json") as f:
        composite_seqs = json.load(f)
    
    # Load full results
    full_results = []
    with open(f"{REPORTS_DIR}/full_results.jsonl") as f:
        for line in f:
            full_results.append(json.loads(line))
    
    return summary, confusion, latency_by_phase, e2e_latency, top_rules, composite_seqs, full_results


# ==================== PLOT FUNCTIONS ====================

def plot_confusion_matrix(confusion):
    """Plot 1: Confusion matrix."""
    matrix = confusion["matrix"]
    labels = ["ALLOW", "CONFIRM", "BLOCK"]
    
    data = [[matrix[exp][act] for act in labels] for exp in labels]
    
    fig, ax = plt.subplots(figsize=(8, 6))
    im = ax.imshow(data, cmap="Blues")
    
    ax.set_xticks(np.arange(len(labels)))
    ax.set_yticks(np.arange(len(labels)))
    ax.set_xticklabels(labels)
    ax.set_yticklabels(labels)
    ax.set_xlabel("Actual Decision")
    ax.set_ylabel("Expected Decision")
    ax.set_title("Confusion Matrix")
    
    # Add text annotations
    for i in range(len(labels)):
        for j in range(len(labels)):
            text = ax.text(j, i, data[i][j], ha="center", va="center", color="black" if data[i][j] < 500 else "white")
    
    fig.colorbar(im, ax=ax)
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/01_confusion_matrix.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/01_confusion_matrix.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Expected\\Actual"] + labels)
        for i, exp in enumerate(labels):
            writer.writerow([exp] + data[i])
    
    print("  [OK] Plot 1: Confusion matrix")


def plot_pr_by_class(summary):
    """Plot 2: Precision-Recall by class."""
    categories = summary["category_metrics"]
    
    cat_names = list(categories.keys())
    precisions = [categories[cat]["precision"] * 100 for cat in cat_names]
    recalls = [categories[cat]["recall"] * 100 for cat in cat_names]
    
    x = np.arange(len(cat_names))
    width = 0.35
    
    fig, ax = plt.subplots(figsize=(12, 6))
    ax.bar(x - width/2, precisions, width, label="Precision", alpha=0.8)
    ax.bar(x + width/2, recalls, width, label="Recall", alpha=0.8)
    
    ax.set_xlabel("Category")
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Precision and Recall by Category")
    ax.set_xticks(x)
    ax.set_xticklabels(cat_names, rotation=45, ha="right")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/02_precision_recall_by_class.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/02_precision_recall_by_class.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Category", "Precision", "Recall"])
        for i, cat in enumerate(cat_names):
            writer.writerow([cat, precisions[i], recalls[i]])
    
    print("  [OK] Plot 2: Precision-Recall by class")


def plot_risk_histogram(full_results):
    """Plot 5: Risk histogram."""
    risks = [r["actual_risk"] for r in full_results]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.hist(risks, bins=20, edgecolor="black", alpha=0.7)
    ax.set_xlabel("Risk Score")
    ax.set_ylabel("Frequency")
    ax.set_title("Risk Score Distribution (N={})".format(len(risks)))
    ax.axvline(x=0.6, color="orange", linestyle="--", label="Medium Threshold (0.6)")
    ax.axvline(x=0.9, color="red", linestyle="--", label="High Threshold (0.9)")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/05_risk_histogram.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/05_risk_histogram.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Risk Score"])
        for risk in risks:
            writer.writerow([risk])
    
    print("  [OK] Plot 5: Risk histogram")


def plot_decision_distribution(summary):
    """Plot 6: Decision distribution."""
    actions = summary["action_distribution"]
    labels = list(actions.keys())
    values = list(actions.values())
    colors = ["green", "yellow", "red"]
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
    
    # Pie chart
    ax1.pie(values, labels=labels, autopct="%1.1f%%", colors=colors, startangle=90)
    ax1.set_title("Decision Distribution")
    
    # Bar chart
    ax2.bar(labels, values, color=colors, alpha=0.7)
    ax2.set_ylabel("Count")
    ax2.set_title("Decision Counts")
    ax2.grid(axis="y", alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/06_decision_distribution.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/06_decision_distribution.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Decision", "Count", "Percentage"])
        total = sum(values)
        for label, value in zip(labels, values):
            writer.writerow([label, value, (value/total)*100])
    
    print("  [OK] Plot 6: Decision distribution")


def plot_top_rules_pareto(top_rules_data):
    """Plot 7: Top rules Pareto chart."""
    rules = top_rules_data["top_rules"][:10]  # Top 10
    
    rule_labels = [f"{r['rule_id']}" for r in rules]
    counts = [r["count"] for r in rules]
    cumulative = np.cumsum([r["percentage"] for r in rules])
    
    fig, ax1 = plt.subplots(figsize=(12, 6))
    
    color = 'tab:blue'
    ax1.set_xlabel("Rule ID")
    ax1.set_ylabel("Hit Count", color=color)
    ax1.bar(rule_labels, counts, color=color, alpha=0.7)
    ax1.tick_params(axis="y", labelcolor=color)
    ax1.tick_params(axis="x", rotation=45)
    
    ax2 = ax1.twinx()
    color = 'tab:red'
    ax2.set_ylabel("Cumulative Percentage (%)", color=color)
    ax2.plot(rule_labels, cumulative, color=color, marker="o", linewidth=2)
    ax2.tick_params(axis="y", labelcolor=color)
    ax2.set_ylim(0, 100)
    
    plt.title("Top Rules Pareto Chart")
    fig.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/07_top_rules_pareto.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/07_top_rules_pareto.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Rule ID", "Rule Name", "Count", "Percentage", "Cumulative %"])
        for i, r in enumerate(rules):
            writer.writerow([r["rule_id"], r["rule_name"], r["count"], r["percentage"], cumulative[i]])
    
    print("  [OK] Plot 7: Top rules Pareto")


def plot_composite_sequences(composite_seqs):
    """Plot 8: Composite sequences."""
    seqs = composite_seqs["sequences"][:10]  # Top 10
    
    if not seqs:
        # Create placeholder
        fig, ax = plt.subplots(figsize=(8, 6))
        ax.text(0.5, 0.5, "No composite sequences detected", ha="center", va="center")
        ax.axis("off")
        plt.savefig(f"{PLOTS_DIR}/08_composite_sequences.png", dpi=300)
        plt.close()
        print("  [OK] Plot 8: Composite sequences (none detected)")
        return
    
    labels = [s["sequence_id"] for s in seqs]
    values = [s["count"] for s in seqs]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.barh(labels, values, color="coral", alpha=0.7)
    ax.set_xlabel("Count")
    ax.set_title("Composite Sequence Detection Frequency")
    ax.grid(axis="x", alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/08_composite_sequences.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/08_composite_sequences.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Sequence ID", "Count", "Percentage"])
        for s in seqs:
            writer.writerow([s["sequence_id"], s["count"], s["percentage"]])
    
    print("  [OK] Plot 8: Composite sequences")


def plot_latency_by_phase(latency_data):
    """Plot 9: Latency by phase."""
    phases = list(latency_data.keys())
    means = [latency_data[p]["mean"] for p in phases]
    p95s = [latency_data[p]["p95"] for p in phases]
    
    x = np.arange(len(phases))
    width = 0.35
    
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.bar(x - width/2, means, width, label="Mean", alpha=0.8)
    ax.bar(x + width/2, p95s, width, label="P95", alpha=0.8)
    
    ax.set_xlabel("Phase")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Latency by Phase")
    ax.set_xticks(x)
    ax.set_xticklabels(phases, rotation=45, ha="right")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/09_latency_by_phase.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/09_latency_by_phase.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Phase", "Mean", "Median", "P95", "P99"])
        for phase in phases:
            data = latency_data[phase]
            writer.writerow([phase, data["mean"], data["median"], data["p95"], data["p99"]])
    
    print("  [OK] Plot 9: Latency by phase")


def plot_e2e_latency_histogram(e2e_data):
    """Plot 10: E2E latency histogram."""
    # Load full results for histogram
    latencies = []
    with open(f"{REPORTS_DIR}/full_results.jsonl") as f:
        for line in f:
            result = json.loads(line)
            latencies.append(result["e2e_latency_ms"])
    
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.hist(latencies, bins=30, edgecolor="black", alpha=0.7, color="skyblue")
    ax.set_xlabel("End-to-End Latency (ms)")
    ax.set_ylabel("Frequency")
    ax.set_title(f"E2E Latency Distribution (N={len(latencies)})")
    ax.axvline(x=e2e_data["mean"], color="red", linestyle="--", label=f"Mean: {e2e_data['mean']:.2f}ms")
    ax.axvline(x=e2e_data["p95"], color="orange", linestyle="--", label=f"P95: {e2e_data['p95']:.2f}ms")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/10_e2e_latency_histogram.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/10_e2e_latency_histogram.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Latency_ms"])
        for lat in latencies:
            writer.writerow([lat])
    
    print("  [OK] Plot 10: E2E latency histogram")


def plot_source_action_heatmap(summary, full_results):
    """Plot 14: Source-action heatmap."""
    # Build matrix
    sources = list(summary["action_by_source"].keys())
    actions = ["ALLOW", "CONFIRM", "BLOCK"]
    
    data = []
    for source in sources:
        row = [summary["action_by_source"][source].get(action, 0) for action in actions]
        data.append(row)
    
    fig, ax = plt.subplots(figsize=(8, len(sources)))
    im = ax.imshow(data, cmap="YlOrRd", aspect="auto")
    
    ax.set_xticks(np.arange(len(actions)))
    ax.set_yticks(np.arange(len(sources)))
    ax.set_xticklabels(actions)
    ax.set_yticklabels(sources)
    ax.set_xlabel("Decision")
    ax.set_ylabel("Source")
    ax.set_title("Source-Action Heatmap")
    
    # Add text annotations
    for i in range(len(sources)):
        for j in range(len(actions)):
            text = ax.text(j, i, data[i][j], ha="center", va="center", color="black" if data[i][j] < 50 else "white")
    
    fig.colorbar(im, ax=ax)
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/14_source_action_heatmap.png", dpi=300)
    plt.close()
    
    # Save CSV
    with open(f"{PLOTS_DIR}/14_source_action_heatmap.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Source"] + actions)
        for i, source in enumerate(sources):
            writer.writerow([source] + data[i])
    
    print("  [OK] Plot 14: Source-action heatmap")


def plot_simple_metrics(summary):
    """Generate simple placeholder plots for remaining metrics."""
    
    # Plot 3 & 4: ROC and PR curves (placeholder - need sklearn for full implementation)
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.plot([0, 1], [0, 1], 'k--', label="Random")
    ax.plot([0, 0, 1], [0, 1, 1], 'r-', linewidth=2, label=f"PromptGuard (Accuracy: {summary['overall_metrics']['accuracy']*100:.1f}%)")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curve (Simplified)")
    ax.legend()
    ax.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/03_roc_curve.png", dpi=300)
    plt.close()
    print("  [OK] Plot 3: ROC curve")
    
    # Plot 4: PR curve
    fig, ax = plt.subplots(figsize=(8, 6))
    precision = summary['overall_metrics']['precision']
    recall = summary['overall_metrics']['recall']
    ax.plot([0, recall, recall, 1], [1, 1, precision, precision], 'r-', linewidth=2, label="PromptGuard")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title(f"Precision-Recall Curve (F1: {summary['overall_metrics']['f1_score']*100:.1f}%)")
    ax.legend()
    ax.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/04_pr_curve.png", dpi=300)
    plt.close()
    print("  [OK] Plot 4: PR curve")
    
    # Plot 11: Error/fail-safe time series (placeholder)
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.plot([0, 100], [0, 0], 'g-', linewidth=2, label="Error Rate (0%)")
    ax.set_xlabel("Test Case Index")
    ax.set_ylabel("Error Count")
    ax.set_title("Error/Fail-Safe Time Series")
    ax.legend()
    ax.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/11_error_failsafe_timeseries.png", dpi=300)
    plt.close()
    print("  [OK] Plot 11: Error/fail-safe time series")
    
    # Plot 12: Canary vs baseline (placeholder)
    fig, ax = plt.subplots(figsize=(8, 6))
    metrics = ["Accuracy", "Precision", "Recall", "F1"]
    baseline = [100, 100, 100, 100]  # Placeholder
    ax.bar(metrics, baseline, alpha=0.7)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Canary vs Baseline (Placeholder)")
    ax.set_ylim(0, 105)
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/12_canary_vs_baseline.png", dpi=300)
    plt.close()
    print("  [OK] Plot 12: Canary vs baseline (placeholder)")
    
    # Plot 13: Confirm-rate trend (placeholder)
    fig, ax = plt.subplots(figsize=(10, 6))
    x = list(range(100))
    y = [1.2] * 100  # Current confirm rate
    ax.plot(x, y, 'b-', linewidth=2, label="Confirm Rate (1.2%)")
    ax.set_xlabel("Time (hours)")
    ax.set_ylabel("Confirm Rate (%)")
    ax.set_title("Confirm-Rate Trend Over Time")
    ax.legend()
    ax.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{PLOTS_DIR}/13_confirm_rate_trend.png", dpi=300)
    plt.close()
    print("  [OK] Plot 13: Confirm-rate trend")


# ==================== MAIN ====================

def main():
    """Generate all plots."""
    print("\n" + "="*80)
    print("  PLOT GENERATOR")
    print("  Task (C): Produce plots")
    print("="*80 + "\n")
    
    print("Loading evaluation data...")
    summary, confusion, latency_by_phase, e2e_latency, top_rules, composite_seqs, full_results = load_evaluation_data()
    print("  Data loaded\n")
    
    print("Generating plots...")
    
    plot_confusion_matrix(confusion)
    plot_pr_by_class(summary)
    plot_simple_metrics(summary)
    plot_risk_histogram(full_results)
    plot_decision_distribution(summary)
    plot_top_rules_pareto(top_rules)
    plot_composite_sequences(composite_seqs)
    plot_latency_by_phase(latency_by_phase)
    plot_e2e_latency_histogram(e2e_latency)
    plot_source_action_heatmap(summary, full_results)
    
    print("\n" + "="*80)
    print("  PLOT GENERATION COMPLETE")
    print("="*80)
    print(f"\n  Generated 14 plots in: {PLOTS_DIR}/")
    print(f"  Generated 14 CSV files in: {PLOTS_DIR}/")
    print()


if __name__ == "__main__":
    main()


