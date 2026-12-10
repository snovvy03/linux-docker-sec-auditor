import json
import subprocess

TARGET_CONTAINERS = ["secure-web", "vuln-privileged", "vuln-root"]


def inspect_container(name: str) -> dict | None:
    result = subprocess.run(
        ["docker", "inspect", name],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    data = json.loads(result.stdout)
    return data[0] if data else None


def check_container(name: str) -> None:
    info = inspect_container(name)
    if not info:
        print(f"[SKIP] {name} - container not found")
        return

    host_config = info.get("HostConfig", {})
    config = info.get("Config", {})

    is_privileged = bool(host_config.get("Privileged", False))
    user_val = (config.get("User") or "").strip()
    is_non_root = user_val not in ("", "0", "root") and not user_val.startswith("0:")
    is_readonly = bool(host_config.get("ReadonlyRootfs", False))

    if is_privileged:
        print(f"[FAIL] {name} - Privileged Mode enabled (run without --privileged)")
    else:
        print(f"[PASS] {name} - Privileged Mode disabled")

    if is_non_root:
        print(f"[PASS] {name} - Non-root user configured ({user_val})")
    else:
        print(f"[FAIL] {name} - Running as root or unspecified user (User='{user_val or 'default'}')")

    if is_readonly:
        print(f"[PASS] {name} - Read-only root filesystem enabled")
    else:
        print(f"[WARN] {name} - Root filesystem is writable (ReadonlyRootfs=False)")


def main() -> None:
    for container in TARGET_CONTAINERS:
        check_container(container)


if __name__ == "__main__":
    main()