import json
import subprocess


def check_privileged(container_name: str) -> dict:
    result = subprocess.run(
        ["docker", "inspect", container_name],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(result.stdout)[0]
    is_privileged = bool(data["HostConfig"]["Privileged"])
    return {
        "container": container_name,
        "check": "Privileged Mode",
        "status": "FAIL" if is_privileged else "PASS",
        "remediation": "Run container without --privileged and grant only required Linux capabilities.",
    }


if __name__ == "__main__":
    for name in ["test-web", "vuln-web"]:
        try:
            res = check_privileged(name)
            print(f"[{res['status']}] {res['container']} - {res['check']}: {res['remediation']}")
        except subprocess.CalledProcessError:
            print(f"[SKIP] {name} - container not found")