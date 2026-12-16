import json
from datetime import datetime, timezone
from pathlib import Path

from checks.docker_checks import summarize_findings


def print_console_report(containers: list[str], findings: list[dict], only_fail: bool) -> None:
    stats = summarize_findings(findings)
    print(f"[INFO] Scanning {len(containers)} running container(s): {', '.join(containers)}")
    print("-" * 65)

    for item in findings:
        if only_fail and item["status"] != "FAIL":
            continue
        print(f"[{item['status']}] {item['container']} ({item['check_id']}) - {item['message']}")
        if item["status"] in ("FAIL", "WARN") and item["remediation"] != "None":
            print(f"       -> Fix: {item['remediation']}")

    print("-" * 65)
    print(
        f"[SUMMARY] Containers: {len(containers)} | "
        f"PASS: {stats['PASS']} | WARN: {stats['WARN']} | FAIL: {stats['FAIL']} | SKIP: {stats['SKIP']}"
    )


def save_json_report(out_path: str, containers: list[str], findings: list[dict]) -> Path:
    target_path = Path(out_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "containers": containers,
        "summary": summarize_findings(findings),
        "findings": findings,
    }
    target_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return target_path