import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from checks.docker_checks import evaluate_container_info, summarize_findings  # noqa: E402


class TestDockerChecks(unittest.TestCase):
    def test_hardened_container_passes_key_checks(self) -> None:
        info = {
            "Config": {"User": "101:101"},
            "HostConfig": {
                "Privileged": False,
                "ReadonlyRootfs": True,
                "CapAdd": [],
                "Binds": [],
            },
        }
        findings = evaluate_container_info("hardened-web", info)
        stats = summarize_findings(findings)
        self.assertEqual(stats["FAIL"], 0)
        self.assertEqual(stats["WARN"], 0)
        self.assertEqual(stats["PASS"], 5)

    def test_privileged_and_sensitive_mount_detected(self) -> None:
        info = {
            "Config": {"User": ""},
            "HostConfig": {
                "Privileged": True,
                "ReadonlyRootfs": False,
                "CapAdd": ["SYS_ADMIN"],
                "Binds": ["/var/run/docker.sock:/var/run/docker.sock"],
            },
        }
        findings = evaluate_container_info("risky-app", info)
        stats = summarize_findings(findings)
        self.assertEqual(stats["FAIL"], 4)
        self.assertEqual(stats["WARN"], 1)


if __name__ == "__main__":
    unittest.main()