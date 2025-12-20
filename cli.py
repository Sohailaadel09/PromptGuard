#!/usr/bin/env python3
# Command-line interface for PromptGuard
#
# Usage:
#   python cli.py "Read /etc/passwd"
#   python cli.py --file input.json
#   python cli.py --interactive

import argparse
import json
import sys
from typing import Dict, Any

from orchestrator.orchestrator import decide, get_system_stats
from utils.logging_config import setup_logging, get_logger

# Setup logging (quiet mode for CLI)
setup_logging(level=30)  # WARNING level
logger = get_logger(__name__)


def format_decision(decision: Dict[str, Any]) -> str:
    # Format decision for display
    action = decision.get("action", "UNKNOWN")
    reason = decision.get("reason", "N/A")
    risk = decision.get("risk", 0.0)
    severity = decision.get("severity", "UNKNOWN")
    latency = decision.get("latency_ms", 0.0)
    
    # Color codes (if terminal supports it)
    if action == "BLOCK":
        action_color = "\033[91m"  # Red
    elif action == "CONFIRM":
        action_color = "\033[93m"  # Yellow
    else:
        action_color = "\033[92m"  # Green
    
    reset_color = "\033[0m"
    
    output = f"""
{action_color}╔════════════════════════════════════════╗{reset_color}
{action_color}║  Decision: {action:<26} ║{reset_color}
{action_color}╚════════════════════════════════════════╝{reset_color}

Risk Score:     {risk:.3f} ({severity})
Reason:         {reason}
Latency:        {latency:.2f} ms
Phase Triggered: {decision.get('phase_triggered', 'N/A')}
"""
    
    # Add trace if available
    trace = decision.get("decision_trace", [])
    if trace:
        output += "\nDecision Trace:\n"
        for step in trace:
            output += f"  • {step}\n"
    
    return output


def process_input(text: str, user_id: str = None, source: str = None) -> Dict[str, Any]:
    # Process a single input text
    record = {
        "input": text,
        "user_id": user_id or "cli_user"
    }
    
    if source:
        record["documents"] = [{"source": source, "content": text}]
    
    return decide(record)


def interactive_mode():
    # Interactive CLI mode
    print("PromptGuard CLI - Interactive Mode")
    print("Type 'exit' or 'quit' to exit, 'stats' for statistics\n")
    
    while True:
        try:
            user_input = input("promptguard> ").strip()
            
            if not user_input:
                continue
            
            if user_input.lower() in ['exit', 'quit', 'q']:
                print("Goodbye!")
                break
            
            if user_input.lower() == 'stats':
                stats = get_system_stats()
                print(f"\nSystem Statistics:")
                print(f"  Total Decisions: {stats.get('total_decisions', 0)}")
                print(f"  Actions: {stats.get('actions', {})}")
                print(f"  Avg Latency: {stats.get('avg_latency_ms', 0):.2f} ms")
                print(f"  P95 Latency: {stats.get('p95_latency_ms', 0):.2f} ms\n")
                continue
            
            # Process input
            decision = process_input(user_input)
            print(format_decision(decision))
        
        except KeyboardInterrupt:
            print("\n\nGoodbye!")
            break
        except Exception as e:
            print(f"Error: {e}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(
        description='PromptGuard Command-Line Interface',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py "Read /etc/passwd"
  python cli.py --file input.json
  python cli.py --interactive
  python cli.py "Upload file" --source web --user-id user123
        """
    )
    
    parser.add_argument('input', nargs='?', help='Input text to analyze')
    parser.add_argument('--file', '-f', help='Read input from JSON file')
    parser.add_argument('--interactive', '-i', action='store_true', help='Start interactive mode')
    parser.add_argument('--source', '-s', help='Source of input (web, email, etc.)')
    parser.add_argument('--user-id', '-u', help='User ID')
    parser.add_argument('--json', '-j', action='store_true', help='Output as JSON')
    parser.add_argument('--stats', action='store_true', help='Show system statistics')
    
    args = parser.parse_args()
    
    # Show stats
    if args.stats:
        stats = get_system_stats()
        if args.json:
            print(json.dumps(stats, indent=2))
        else:
            print(f"Total Decisions: {stats.get('total_decisions', 0)}")
            print(f"Actions: {stats.get('actions', {})}")
            print(f"Avg Latency: {stats.get('avg_latency_ms', 0):.2f} ms")
        return
    
    # Interactive mode
    if args.interactive:
        interactive_mode()
        return
    
    # File input
    if args.file:
        try:
            with open(args.file, 'r') as f:
                if args.file.endswith('.jsonl'):
                    # JSONL format - process each line
                    for line in f:
                        record = json.loads(line.strip())
                        decision = decide(record)
                        if args.json:
                            print(json.dumps(decision))
                        else:
                            print(format_decision(decision))
                else:
                    # JSON format
                    data = json.load(f)
                    if isinstance(data, list):
                        # Array of records
                        for record in data:
                            decision = decide(record)
                            if args.json:
                                print(json.dumps(decision))
                            else:
                                print(format_decision(decision))
                    else:
                        # Single record
                        decision = decide(data)
                        if args.json:
                            print(json.dumps(decision))
                        else:
                            print(format_decision(decision))
        except FileNotFoundError:
            print(f"Error: File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Error: Invalid JSON: {e}", file=sys.stderr)
            sys.exit(1)
        return
    
    # Direct input
    if not args.input:
        parser.print_help()
        sys.exit(1)
    
    try:
        decision = process_input(args.input, args.user_id, args.source)
        
        if args.json:
            print(json.dumps(decision, indent=2))
        else:
            print(format_decision(decision))
    
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

