import os
import tempfile
import unittest

from modules.intrusion_prevention import IntrusionPrevention
from modules.network_monitor import NetworkMonitor


class NetworkMonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.monitor = NetworkMonitor()

    def test_log_and_list_connection(self):
        result = self.monitor.log_connection("192.168.1.10", "8.8.8.8", 53, "UDP", "dns")
        self.assertTrue(result["success"])
        connections = self.monitor.get_active_connections()
        self.assertEqual(len(connections), 1)
        self.assertEqual(connections[0]["dest_ip"], "8.8.8.8")

    def test_rejects_invalid_port_and_protocol(self):
        self.assertFalse(self.monitor.log_connection("1.1.1.1", "8.8.8.8", 0)["success"])
        self.assertFalse(self.monitor.log_connection("1.1.1.1", "8.8.8.8", 80, "SCTP")["success"])
        self.assertFalse(self.monitor.log_connection("", "8.8.8.8", 80)["success"])

    def test_suspicious_port_appears_in_analysis(self):
        self.monitor.log_connection("192.168.1.10", "203.0.113.5", 4444, "TCP", "desconocido")
        analysis = self.monitor.analyze_traffic()
        self.assertIn(4444, analysis["suspicious_ports"])
        self.assertTrue(analysis["anomalies"])

    def test_statistics(self):
        self.monitor.log_connection("10.0.0.1", "1.1.1.1", 443, "TCP", "navegador")
        self.monitor.log_connection("10.0.0.1", "1.1.1.1", 443, "TCP", "navegador")
        stats = self.monitor.get_network_statistics()
        self.assertEqual(stats["total_connections"], 2)
        self.assertEqual(stats["unique_destinations"], 1)
        self.assertEqual(stats["top_ports"][0], (443, 2))

    def test_exfiltration_needs_public_destination(self):
        for _ in range(12):
            self.monitor.log_connection("10.0.0.1", "93.184.216.34", 443, "TCP", "sync")
        alerts = self.monitor.detect_exfiltration()
        self.assertTrue(alerts)
        self.assertEqual(alerts[0]["destination"], "93.184.216.34")

        for _ in range(12):
            self.monitor.log_connection("10.0.0.1", "10.0.0.9", 443, "TCP", "lan")
        destinations = {alert["destination"] for alert in self.monitor.detect_exfiltration()}
        self.assertNotIn("10.0.0.9", destinations)

    def test_documentation_ranges_are_not_treated_as_public(self):
        # 198.51.100.0/24 is reserved for documentation and is not globally routable.
        for _ in range(12):
            self.monitor.log_connection("10.0.0.1", "198.51.100.7", 443, "TCP")
        self.assertEqual(self.monitor.detect_exfiltration(), [])

    def test_exfiltration_escalates_to_critical(self):
        for _ in range(50):
            self.monitor.log_connection("10.0.0.1", "93.184.216.34", 443, "TCP")
        alerts = self.monitor.detect_exfiltration()
        self.assertEqual(alerts[0]["severity"], "critical")
        self.assertEqual(alerts[0]["connection_count"], 50)


class IntrusionPreventionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.monitor = NetworkMonitor()
        self.ips = IntrusionPrevention()

    def test_port_scan_is_detected_and_blocked(self):
        for port in range(20, 28):
            self.monitor.log_connection("203.0.113.9", "10.0.0.1", port, "TCP")
        events = self.ips.scan()
        self.assertTrue(any(event["type"] == "Escaneo de puertos" for event in events))
        blocked = {item["ip"] for item in self.ips.get_blocked_ips()}
        self.assertIn("203.0.113.9", blocked)

    def test_brute_force_is_detected(self):
        for _ in range(5):
            self.monitor.log_connection("203.0.113.4", "10.0.0.1", 22, "TCP")
        events = self.ips.scan()
        self.assertTrue(any(event["type"] == "Posible fuerza bruta" for event in events))

    def test_manual_block_and_unblock(self):
        self.assertTrue(self.ips.block_ip("198.51.100.3", "prueba")["success"])
        self.assertTrue(self.ips.is_blocked("198.51.100.3"))
        self.assertTrue(self.ips.unblock_ip("198.51.100.3")["success"])
        self.assertFalse(self.ips.is_blocked("198.51.100.3"))

    def test_invalid_ip_cannot_be_blocked(self):
        self.assertFalse(self.ips.block_ip("no-es-una-ip")["success"])

    def test_invalid_source_address_is_reported(self):
        self.monitor.log_connection("no-es-una-ip", "10.0.0.1", 80, "TCP")
        events = self.ips.scan()
        self.assertTrue(any(event["type"] == "IP de origen inválida" for event in events))

    def test_repeated_scans_do_not_duplicate_events(self):
        self.monitor.log_connection("203.0.113.9", "10.0.0.1", 23, "TCP")
        first = len(self.ips.scan())
        second = self.ips.scan()
        self.assertGreater(first, 0)
        self.assertEqual(second, [])

    def test_statistics_shape(self):
        self.monitor.log_connection("203.0.113.9", "10.0.0.1", 23, "TCP")
        stats = self.ips.get_statistics()
        self.assertIn("total_attacks_detected", stats)
        self.assertIn("attack_types", stats)
        self.assertIsInstance(stats["blocked_ips"], int)


if __name__ == "__main__":
    unittest.main()
