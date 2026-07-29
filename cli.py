import argparse
import json
import os
import sys

import requests

API_BASE_URL = os.environ.get("API_BASE_URL", "http://localhost:8000")


def analyze(args: argparse.Namespace) -> None:
    with open(args.input, "r") as f:
        payload = json.load(f)

    resp = requests.post(f"{API_BASE_URL}/analyze", json=payload, timeout=30)
    if resp.status_code != 200:
        print(f"Error: API returned {resp.status_code}: {resp.text}", file=sys.stderr)
        sys.exit(1)

    result = resp.json()
    with open(args.output, "w") as f:
        json.dump(result, f, indent=2)

    print(f"Wrote result to {args.output} (decision={result.get('decision')})")


def main() -> None:
    parser = argparse.ArgumentParser(prog="cli.py", description="SentraGuard Lite CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser("analyze", help="Analyze a prompt via the running API")
    analyze_parser.add_argument("--input", required=True, help="Path to input JSON file")
    analyze_parser.add_argument("--output", required=True, help="Path to write output JSON file")
    analyze_parser.set_defaults(func=analyze)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
