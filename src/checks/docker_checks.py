import json
import subprocess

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


def evaluate_container_info(name: str, info: dict | None) -> list[dict]:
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


def evaluate_container(name: str) -> list[dict]:
    info = inspect_container(name)
    return evaluate_container_info(name, info)


def summarize_findings(findings: list[dict]) -> dict[str, int]:
    stats = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
    for item in findings:
        status = item.get("status", "SKIP")
        stats[status] = stats.get(status, 0) + 1
    return stats