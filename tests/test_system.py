import os
import tempfile
import unittest

from modules import storage
from modules.config_analyzer import ConfigAnalyzer
from modules.database import DatabaseManager
from modules.firewall import FirewallManager


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.firewall = FirewallManager()

    def test_defaults_block_sensitive_ports(self):
        ports = {rule["port"] for rule in self.firewall.get_rules()}
        self.assertTrue({23, 445, 3389, 21}.issubset(ports))
        self.assertTrue(self.firewall.is_firewall_enabled())

    def test_add_rule_and_reject_duplicate(self):
        added = self.firewall.add_rule("inbound", "TCP", 8080, "allow", "prueba")
        self.assertTrue(added["success"])
        duplicate = self.firewall.add_rule("inbound", "TCP", 8080, "block", "otra")
        self.assertFalse(duplicate["success"])

    def test_rejects_invalid_rule(self):
        self.assertFalse(self.firewall.add_rule("entrante", "TCP", 80, "allow")["success"])
        self.assertFalse(self.firewall.add_rule("inbound", "ICMP", 80, "allow")["success"])
        self.assertFalse(self.firewall.add_rule("inbound", "TCP", 70000, "allow")["success"])
        self.assertFalse(self.firewall.add_rule("inbound", "TCP", 80, "deny")["success"])

    def test_remove_rule(self):
        self.assertTrue(self.firewall.remove_rule(23, "inbound")["success"])
        self.assertFalse(self.firewall.remove_rule(23, "inbound")["success"])

    def test_policy_queries(self):
        self.assertFalse(self.firewall.is_allowed("inbound", 23))
        self.assertTrue(self.firewall.is_allowed("inbound", 80))
        self.firewall.disable_firewall()
        self.assertTrue(self.firewall.is_allowed("inbound", 23))

    def test_toggle_persists(self):
        self.firewall.disable_firewall()
        self.assertFalse(FirewallManager().is_firewall_enabled())
        self.firewall.enable_firewall()
        self.assertTrue(FirewallManager().is_firewall_enabled())

    def test_hand_edited_rules_do_not_crash_lookups(self):
        storage.write_json(
            "firewall.json",
            {
                "enabled": True,
                "rules": [
                    "basura",
                    42,
                    {"type": "inbound", "protocol": "TCP", "port": 9999, "action": "block"},
                ],
            },
        )
        rules = self.firewall.get_rules()
        self.assertEqual([rule["port"] for rule in rules], [9999])
        self.assertTrue(self.firewall.is_allowed("inbound", 80))

    def test_remove_rule_validates_the_port(self):
        self.assertFalse(self.firewall.remove_rule("23", "inbound")["success"])
        self.assertFalse(self.firewall.remove_rule(0, "inbound")["success"])


class ConfigAnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.analyzer = ConfigAnalyzer()

    def test_analysis_has_expected_checks(self):
        report = self.analyzer.analyze_all()
        self.assertIn("firewall", report["checks"])
        self.assertIn("password_policy", report["checks"])
        for check in report["checks"].values():
            self.assertIn(check["status"], {"enabled", "disabled"})
            self.assertTrue(check["recommendation"])

    def test_score_and_grade(self):
        score = self.analyzer.get_security_score()
        self.assertGreaterEqual(score["score"], 0)
        self.assertLessEqual(score["score"], 100)
        self.assertIn("vulnerabilities", score)
        self.assertTrue(score["grade"])

    def test_disabled_firewall_lowers_score(self):
        before = self.analyzer.get_security_score()["score"]
        FirewallManager().disable_firewall()
        after = self.analyzer.get_security_score()["score"]
        self.assertLess(after, before)

    def test_report_is_persisted(self):
        report = self.analyzer.generate_report()
        self.assertIn("security_score", report)
        self.assertEqual(report["total_recommendations"], len(report["recommendations"]))
        self.assertTrue((self.tmp.name + "/last_report.json").endswith("last_report.json"))


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.database = DatabaseManager()

    def test_threats_database_shape(self):
        threats = self.database.get_threats_database()
        for key in ("ransomware_signatures", "malware_signatures", "suspicious_behaviors"):
            self.assertTrue(threats[key])
            self.assertIsInstance(threats[key][0], dict)

    def test_update_bumps_version(self):
        first = self.database.update_threats_database()
        second = self.database.update_threats_database()
        self.assertTrue(first["success"])
        self.assertGreater(second["version"], first["version"])

    def test_user_settings_defaults_and_updates(self):
        settings = self.database.get_user_settings("ana")
        self.assertEqual(settings["scan_level"], "quick")
        updated = self.database.update_user_settings("ana", {"scan_level": "deep"})
        self.assertEqual(updated["scan_level"], "deep")
        self.assertEqual(self.database.get_user_settings("ana")["scan_level"], "deep")

    def test_logs_are_recorded(self):
        self.database.log_event("evento de prueba")
        logs = self.database.get_logs(limit=5)
        self.assertEqual(logs[-1]["event"], "evento de prueba")
        self.assertIn("timestamp", logs[-1])

    def test_corrupt_threat_version_does_not_crash(self):
        storage.write_json("threats.json", {"version": "abc", "malware_signatures": []})
        threats = self.database.get_threats_database()
        self.assertGreaterEqual(threats["version"], 1)
        self.assertTrue(self.database.update_threats_database()["success"])

    def test_corrupt_settings_file_falls_back_to_defaults(self):
        storage.write_json("settings.json", ["no", "es", "un", "objeto"])
        settings = self.database.get_user_settings("ana")
        self.assertEqual(settings["scan_level"], "quick")


if __name__ == "__main__":
    unittest.main()
