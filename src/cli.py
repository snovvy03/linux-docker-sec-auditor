import argparse
import sys

from checks.docker_checks import evaluate_container, get_running_containers, summarize_findings
from reporter import print_console_report, save_json_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Docker container security configuration auditor CLI"
    )
    parser.add_argument(
        "--only-fail",
        action="store_true",
        help="Show only FAIL findings in console output",
    )
    parser.add_argument(
        "--out-file",
        type=str,
        default="",
        help="Optional path to save audit report as JSON (e.g. reports/audit.json)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    containers = get_running_containers()
    if not containers:
        print("[INFO] No running containers found.")
        return 0

    all_findings: list[dict] = []
    for container in containers:
        all_findings.extend(evaluate_container(container))

    print_console_report(containers, all_findings, only_fail=args.only_fail)

    if args.out_file:
        saved_path = save_json_report(args.out_file, containers, all_findings)
        print(f"[INFO] JSON report saved to: {saved_path}")

    stats = summarize_findings(all_findings)
    return 1 if stats["FAIL"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())