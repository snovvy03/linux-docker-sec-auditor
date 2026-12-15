import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "SYS_RAWIO", "ALL"}
SENSITIVE_HOST_PATHS = {"/", "/etc", "/root", "/var/run/docker.sock", "/proc", "/sys"}


def run_docker_cmd(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def get_running_containers() -> list[str]:
    result = run_docker_cmd(["ps", "--format", "{{.Names}}"])
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def inspect_container(name: str) -> dict | None:
    result = run_docker_cmd(["inspect", name])
    if result.returncode != 0 or not result.stdout.strip():
        return None
    data = json.loads(result.stdout)
    return data[0] if data else None


def make_finding(
    container: str,
    check_id: str,
    status: str,
    message: str,
    remediation: str,
) -> dict:
    return {
        "container": container,
        "check_id": check_id,
        "status": status,
        "message": message,
        "remediation": remediation,
    }


def evaluate_container(name: str) -> list[dict]:
    info = inspect_container(name)
    if not info:
        return [
            make_finding(
                container=name,
                check_id="DOCKER-000",
                status="SKIP",
                message="Container not found",
                remediation="Verify that the target container is running.",
            )
        ]

    host_config = info.get("HostConfig") or {}
    config = info.get("Config") or {}
    findings: list[dict] = []

    # DOCKER-001: Privileged Mode
    is_privileged = bool(host_config.get("Privileged", False))
    if is_privileged:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-001",
                status="FAIL",
                message="Privileged Mode enabled",
                remediation="Remove 'privileged: true' and grant only required capabilities.",
            )
        )
    else:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-001",
                status="PASS",
                message="Privileged Mode disabled",
                remediation="None",
            )
        )

    # DOCKER-002: Non-root User
    user_val = (config.get("User") or "").strip()
    is_non_root = user_val not in ("", "0", "root") and not user_val.startswith("0:")
    if is_non_root:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-002",
                status="PASS",
                message=f"Non-root user configured ({user_val})",
                remediation="None",
            )
        )
    else:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-002",
                status="FAIL",
                message=f"Running as root or unspecified user (User='{user_val or 'default'}')",
                remediation="Set a non-root UID/GID via 'user' in compose or Dockerfile.",
            )
        )

    # DOCKER-003: Read-only Root Filesystem
    is_readonly = bool(host_config.get("ReadonlyRootfs", False))
    if is_readonly:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-003",
                status="PASS",
                message="Read-only root filesystem enabled",
                remediation="None",
            )
        )
    else:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-003",
                status="WARN",
                message="Root filesystem is writable (ReadonlyRootfs=False)",
                remediation="Set 'read_only: true' and mount writable paths with 'tmpfs'.",
            )
        )

    # DOCKER-004: Dangerous Linux Capabilities (CapAdd)
    cap_add = [c.strip().upper() for c in (host_config.get("CapAdd") or []) if c]
    risky_caps = [c for c in cap_add if c in DANGEROUS_CAPS]
    if risky_caps:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-004",
                status="FAIL",
                message=f"Dangerous capabilities added: {', '.join(risky_caps)}",
                remediation="Drop unnecessary capabilities and avoid high-risk capabilities.",
            )
        )
    elif cap_add:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-004",
                status="WARN",
                message=f"Extra capabilities added: {', '.join(cap_add)}",
                remediation="Review added capabilities and keep only minimal required ones.",
            )
        )
    else:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-004",
                status="PASS",
                message="No extra Linux capabilities added",
                remediation="None",
            )
        )

    # DOCKER-005: Sensitive Host Mounts (Binds)
    binds = host_config.get("Binds") or []
    risky_mounts = []
    for bind in binds:
        host_src = bind.split(":")[0].strip()
        if host_src in SENSITIVE_HOST_PATHS:
            risky_mounts.append(bind)

    if risky_mounts:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-005",
                status="FAIL",
                message=f"Sensitive host mount detected: {', '.join(risky_mounts)}",
                remediation="Avoid mounting sensitive host paths such as /var/run/docker.sock, /, or /etc.",
            )
        )
    else:
        findings.append(
            make_finding(
                container=name,
                check_id="DOCKER-005",
                status="PASS",
                message="No sensitive host path mounted",
                remediation="None",
            )
        )

    return findings


def summarize_findings(findings: list[dict]) -> dict[str, int]:
    stats = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
    for item in findings:
        status = item.get("status", "SKIP")
        stats[status] = stats.get(status, 0) + 1
    return stats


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