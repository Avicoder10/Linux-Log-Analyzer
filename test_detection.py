
import unittest

from detection_engine import (
    detect_brute_force,
    detect_success_after_failures,
    detect_password_spraying
)


def create_log(timestamp, event, username, ip):
    return {
        "timestamp": timestamp,
        "event": event,
        "username": username,
        "ip": ip
    }


class TestDetectionEngine(unittest.TestCase):

    # Test 1: Brute Force Detection
    def test_brute_force_detection(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.50"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.50"),
            create_log("Dec 22 10:00:09", "Failed Login", "root", "172.16.0.50")
        ]

        alerts = detect_brute_force(logs)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    # Test 2: Critical Brute Force Detection
    def test_critical_brute_force_detection(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.51"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.51"),
            create_log("Dec 22 10:00:09", "Failed Login", "root", "172.16.0.51"),
            create_log("Dec 22 10:00:13", "Failed Login", "root", "172.16.0.51"),
            create_log("Dec 22 10:00:17", "Failed Login", "root", "172.16.0.51")
        ]

        alerts = detect_brute_force(logs)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "CRITICAL")

    # Test 3: Below Brute Force Threshold
    def test_no_brute_force_below_threshold(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.52"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.52")
        ]

        alerts = detect_brute_force(logs)

        self.assertEqual(len(alerts), 0)

    # Test 4: Brute Force Outside Time Window
    def test_brute_force_outside_time_window(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.53"),
            create_log("Dec 22 10:03:00", "Failed Login", "root", "172.16.0.53"),
            create_log("Dec 22 10:06:00", "Failed Login", "root", "172.16.0.53")
        ]

        alerts = detect_brute_force(logs)

        self.assertEqual(len(alerts), 0)

    # Test 5: Successful Login After Multiple Failures
    def test_success_after_failures(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.50"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.50"),
            create_log("Dec 22 10:00:09", "Failed Login", "root", "172.16.0.50"),
            create_log("Dec 22 10:00:15", "Successful Login", "avi", "172.16.0.50")
        ]

        alerts = detect_success_after_failures(logs)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    # Test 6: Successful Login Outside Time Window
    def test_success_outside_time_window(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.54"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.54"),
            create_log("Dec 22 10:00:09", "Failed Login", "root", "172.16.0.54"),
            create_log("Dec 22 10:06:00", "Successful Login", "avi", "172.16.0.54")
        ]

        alerts = detect_success_after_failures(logs)

        self.assertEqual(len(alerts), 0)

    # Test 7: Password Spraying Detection
    def test_password_spraying_detection(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "admin", "172.16.0.60"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.60"),
            create_log("Dec 22 10:00:09", "Failed Login", "test", "172.16.0.60")
        ]

        alerts = detect_password_spraying(logs)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username_count"], 3)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    # Test 8: Critical Password Spraying
    def test_critical_password_spraying(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "admin", "172.16.0.61"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.61"),
            create_log("Dec 22 10:00:09", "Failed Login", "test", "172.16.0.61"),
            create_log("Dec 22 10:00:13", "Failed Login", "guest", "172.16.0.61"),
            create_log("Dec 22 10:00:17", "Failed Login", "user1", "172.16.0.61")
        ]

        alerts = detect_password_spraying(logs)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username_count"], 5)
        self.assertEqual(alerts[0]["severity"], "CRITICAL")

    # Test 9: No Password Spraying for Same Username
    def test_no_password_spraying(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.70"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.70"),
            create_log("Dec 22 10:00:09", "Failed Login", "root", "172.16.0.70")
        ]

        alerts = detect_password_spraying(logs)

        self.assertEqual(len(alerts), 0)

    # Test 10: MITRE Mapping in Brute Force Alert
    def test_brute_force_mitre_mapping(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "root", "172.16.0.80"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.80"),
            create_log("Dec 22 10:00:09", "Failed Login", "root", "172.16.0.80")
        ]

        alerts = detect_brute_force(logs)

        self.assertEqual(alerts[0]["mitre_id"], "T1110")
        self.assertEqual(alerts[0]["mitre_tactic"], "Credential Access")

    # Test 11: MITRE Mapping in Password Spraying Alert
    def test_password_spraying_mitre_mapping(self):

        logs = [
            create_log("Dec 22 10:00:01", "Failed Login", "admin", "172.16.0.90"),
            create_log("Dec 22 10:00:05", "Failed Login", "root", "172.16.0.90"),
            create_log("Dec 22 10:00:09", "Failed Login", "test", "172.16.0.90")
        ]

        alerts = detect_password_spraying(logs)

        self.assertEqual(alerts[0]["mitre_id"], "T1110.003")
        self.assertEqual(alerts[0]["mitre_tactic"], "Credential Access")


if __name__ == "__main__":
    unittest.main(verbosity=2)
