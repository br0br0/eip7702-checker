#!/usr/bin/env python3
"""
EIP-7702 Delegate Contract Security Checker
=============================================
CLI tool for analyzing Solidity delegate contracts for EIP-7702 vulnerabilities.

Usage:
    python3 -m src.cli analyze <file.sol>              # Analyze a Solidity file
    python3 -m src.cli analyze <file.sol> --json       # JSON output
    python3 -m src.cli analyze <file.sol> --markdown   # Markdown output
    python3 -m src.cli analyze <file.sol> -o report.md # Save to file
    python3 -m src.cli list-checks                     # List all checks

Author: br0br0 (@br0br0ing)
"""

import sys
import os
import argparse

# Add parent dir to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.analyzer import analyze_source
from src.report import format_terminal, format_markdown, format_json
from src.vulnerabilities import VULN_REGISTRY


def cmd_analyze(args):
    """Analyze a Solidity source file."""
    # Read source
    if args.file == "-":
        source = sys.stdin.read()
    else:
        if not os.path.exists(args.file):
            print(f"Error: File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
        with open(args.file, "r") as f:
            source = f.read()

    # Run analysis
    report = analyze_source(source, contract_name=args.contract)

    # Format output
    if args.json:
        output = format_json(report)
    elif args.markdown:
        output = format_markdown(report)
    else:
        output = format_terminal(report)

    # Output
    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"Report saved to {args.output}")
    else:
        print(output)

    # Exit code based on findings
    if report["risk_score"] >= 50:
        sys.exit(2)  # High risk
    elif report["total_findings"] > 0:
        sys.exit(1)  # Has findings
    else:
        sys.exit(0)  # Clean


def cmd_list_checks(args):
    """List all available checks."""
    print("\nEIP-7702 Security Checks")
    print("=" * 60)
    print()

    for vuln_id, vuln in sorted(VULN_REGISTRY.items()):
        sev = vuln["severity"].value
        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "INFO": "⚪"}.get(sev, "")
        print(f"  {vuln_id}  {icon} {sev:<10}  {vuln['title']}")

    print()
    print(f"  Total: {len(VULN_REGISTRY)} checks")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="EIP-7702 Delegate Contract Security Checker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Built by br0br0 (@br0br0ing) — github.com/br0br0/eip7702-checker",
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # analyze command
    analyze_parser = subparsers.add_parser("analyze", help="Analyze a Solidity file")
    analyze_parser.add_argument("file", help="Path to Solidity file (or - for stdin)")
    analyze_parser.add_argument("--contract", "-c", help="Contract name to analyze")
    analyze_parser.add_argument("--json", action="store_true", help="Output as JSON")
    analyze_parser.add_argument("--markdown", action="store_true", help="Output as Markdown")
    analyze_parser.add_argument("--output", "-o", help="Save report to file")
    analyze_parser.set_defaults(func=cmd_analyze)

    # list-checks command
    list_parser = subparsers.add_parser("list-checks", help="List all security checks")
    list_parser.set_defaults(func=cmd_list_checks)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    args.func(args)


if __name__ == "__main__":
    main()
