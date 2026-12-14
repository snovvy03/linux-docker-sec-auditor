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


def check_container(name: str, stats: dict[str, int]) -> None:
    info = inspect_container(name)
    if not info:
        print(f"[SKIP] {name} - container not found")
        stats["SKIP"] += 1
        return

    host_config = info.get("HostConfig") or {}
    config = info.get("Config") or {}

    # 1. Privileged Mode
    is_privileged = bool(host_config.get("Privileged", False))
    if is_privileged:
        print(f"[FAIL] {name} - Privileged Mode enabled")
        stats["FAIL"] += 1
    else:
        print(f"[PASS] {name} - Privileged Mode disabled")
        stats["PASS"] += 1

    # 2. Non-root User
    user_val = (config.get("User") or "").strip()
    is_non_root = user_val not in ("", "0", "root") and not user_val.startswith("0:")
    if is_non_root:
        print(f"[PASS] {name} - Non-root user configured ({user_val})")
        stats["PASS"] += 1
    else:
        print(f"[FAIL] {name} - Running as root or unspecified user (User='{user_val or 'default'}')")
        stats["FAIL"] += 1

    # 3. Read-only Root Filesystem
    is_readonly = bool(host_config.get("ReadonlyRootfs", False))
    if is_readonly:
        print(f"[PASS] {name} - Read-only root filesystem enabled")
        stats["PASS"] += 1
    else:
        print(f"[WARN] {name} - Root filesystem is writable (ReadonlyRootfs=False)")
        stats["WARN"] += 1

    # 4. Dangerous Linux Capabilities (CapAdd)
    cap_add = [c.strip().upper() for c in (host_config.get("CapAdd") or []) if c]
    risky_caps = [c for c in cap_add if c in DANGEROUS_CAPS]
    if risky_caps:
        print(f"[FAIL] {name} - Dangerous capabilities added: {', '.join(risky_caps)}")
        stats["FAIL"] += 1
    elif cap_add:
        print(f"[WARN] {name} - Extra capabilities added: {', '.join(cap_add)}")
        stats["WARN"] += 1
    else:
        print(f"[PASS] {name} - No extra Linux capabilities added")
        stats["PASS"] += 1

    # 5. Sensitive Host Mounts (Binds)
    binds = host_config.get("Binds") or []
    risky_mounts = []
    for bind in binds:
        host_src = bind.split(":")[0].strip()
        if host_src in SENSITIVE_HOST_PATHS:
            risky_mounts.append(bind)

    if risky_mounts:
        print(f"[FAIL] {name} - Sensitive host mount detected: {', '.join(risky_mounts)}")
        stats["FAIL"] += 1
    else:
        print(f"[PASS] {name} - No sensitive host path mounted")
        stats["PASS"] += 1


def main() -> None:
    containers = get_running_containers()
    if not containers:
        print("[INFO] No running containers found.")
        return

    stats = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
    print(f"[INFO] Scanning {len(containers)} running container(s): {', '.join(containers)}")
    print("-" * 60)

    for container in containers:
        check_container(container, stats)
        print("-" * 60)

    print(
        f"[SUMMARY] Containers: {len(containers)} | "
        f"PASS: {stats['PASS']} | WARN: {stats['WARN']} | FAIL: {stats['FAIL']} | SKIP: {stats['SKIP']}"
    )


if __name__ == "__main__":
    main()