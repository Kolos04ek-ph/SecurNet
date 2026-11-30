"""Модульные автотесты ядра ИС SecurNet."""
import unittest
from src.scanner import scan_traffic
from src.firewall import FirewallManager
from src.alerts import build_alert

class TestSecurNetCore(unittest.TestCase):
    def test_detect_sqli(self):
        self.assertIn("SQLI", scan_traffic("id=1 UNION SELECT * FROM users"))
    def test_detect_xss(self):
        self.assertIn("XSS", scan_traffic("<script>alert(1)</script>"))
    def test_detect_bruteforce(self):
        self.assertIn("BRUTEFORCE", scan_traffic("SSH_AUTH_FLOOD"))
    def test_clean_traffic(self):
        self.assertEqual([], scan_traffic("GET /index.html HTTP/1.1"))
    def test_firewall_block_and_unblock(self):
        fw = FirewallManager()
        fw.block_ip("194.26.135.12")
        self.assertIn("194.26.135.12", fw.blocked_ips)
        fw.unblock_ip("194.26.135.12")
        self.assertNotIn("194.26.135.12", fw.blocked_ips)
    def test_firewall_invalid_ip_raises(self):
        fw = FirewallManager()
        with self.assertRaises(ValueError):
            fw.block_ip("999.999.1.1")

class TestSecurNetAlerts(unittest.TestCase):
    def test_critical_alert_generation(self):
        alert = build_alert("185.220.101.44", ["SQLI", "XSS"])
        self.assertEqual(alert["status"], "ALERT")
        self.assertEqual(alert["severity"], "CRITICAL")
    def test_no_threat_status(self):
        alert = build_alert("10.14.8.19", [])
        self.assertEqual(alert["status"], "OK")
        self.assertEqual(alert["severity"], "NONE")
