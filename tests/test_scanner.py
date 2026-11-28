import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from modules.ransomware_detector import RansomwareDetector
from modules.scanner import EICAR, Scanner


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.root = Path(self.tmp.name) / "scan"
        self.root.mkdir()
        self.scanner = Scanner()

    def write(self, name, content):
        path = self.root / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def test_clean_file_is_safe(self):
        path = self.write("notas.txt", "Recordatorio: comprar pan y café.")
        result = self.scanner.scan_file(path, "deep")
        self.assertTrue(result["is_safe"])
        self.assertEqual(result["status"], "scanned")
        self.assertEqual(result["bytes_scanned"], result["size"])
        self.assertEqual(result["threats_found"], [])

    def test_eicar_is_detected(self):
        path = self.write("eicar.com", EICAR)
        result = self.scanner.scan_file(path, "quick")
        self.assertFalse(result["is_safe"])
        self.assertEqual(result["threats_found"][0]["name"], "EICAR (fichero de prueba)")

    def test_double_extension_is_detected(self):
        path = self.write("factura.pdf.exe", b"MZ fake")
        result = self.scanner.scan_file(path, "quick")
        names = [threat["name"] for threat in result["threats_found"]]
        self.assertIn("Doble extensión ejecutable", names)

    def test_encoded_powershell_is_detected(self):
        path = self.write("tarea.ps1", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA")
        result = self.scanner.scan_file(path, "slow")
        names = [threat["name"] for threat in result["threats_found"]]
        self.assertIn("PowerShell con comando codificado", names)

    def test_high_entropy_is_flagged_in_deep_scan(self):
        path = self.write("datos.bin", os.urandom(8192))
        result = self.scanner.scan_file(path, "deep")
        names = [threat["name"] for threat in result["threats_found"]]
        self.assertIn("Contenido cifrado o empaquetado", names)

    def test_quick_scan_does_not_read_content_rules(self):
        path = self.write("tarea.ps1", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA")
        result = self.scanner.scan_file(path, "quick")
        names = [threat["name"] for threat in result["threats_found"]]
        self.assertNotIn("PowerShell con comando codificado", names)

    def test_directory_scan_counts_files_and_threats(self):
        self.write("limpio.txt", "hola")
        self.write("malo.com", EICAR)
        result = self.scanner.scan_directory(self.root, "quick")
        self.assertEqual(result["files_scanned"], 2)
        self.assertEqual(result["threats_found"], 1)
        self.assertFalse(result["is_safe"])

    def test_missing_path_is_reported(self):
        result = self.scanner.scan_file(self.root / "no-existe.txt", "quick")
        self.assertIn("error", result)
        self.assertEqual(result["status"], "skipped")
        self.assertFalse(result["is_safe"])

    def test_missing_directory_is_reported(self):
        result = self.scanner.scan_directory(self.root / "no-existe", "quick")
        self.assertIn("error", result)
        self.assertEqual(result["files_scanned"], 0)

    def test_too_large_file_is_skipped_instead_of_safe(self):
        # Regression: files over the limit were never opened but still reported
        # is_safe=True, so a 200 MB binary passed as clean.
        path = self.write("enorme.bin", b"x" * 4096)
        with mock.patch("modules.scanner.MAX_FILE_BYTES", 1024):
            result = self.scanner.scan_file(path, "deep")
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(result["skipped_reason"], "too_large")
        self.assertEqual(result["bytes_scanned"], 0)
        self.assertFalse(result["is_safe"])
        self.assertIn("error", result)

    def test_partial_read_reports_its_coverage(self):
        # Regression: only the first MAX_CONTENT_BYTES were inspected, yet the
        # rest of the file was presented as reviewed and clean.
        path = self.write("grande.txt", "A" * 64)
        with mock.patch("modules.scanner.MAX_CONTENT_BYTES", 16):
            result = self.scanner.scan_file(path, "slow")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["skipped_reason"], "content_truncated")
        self.assertEqual(result["bytes_scanned"], 16)
        self.assertEqual(result["size"], 64)
        self.assertFalse(result["is_safe"])

    def test_unreadable_file_is_skipped_not_safe(self):
        # Regression: _read swallowed OSError and returned b"", so a file that
        # could not be opened looked like an empty, safe file.
        path = self.write("protegido.txt", "contenido")
        real_open = Path.open

        def deny(target, *args, **kwargs):
            if target == path:
                raise PermissionError(13, "Permiso denegado", str(path))
            return real_open(target, *args, **kwargs)

        with mock.patch.object(Path, "open", deny):
            result = self.scanner.scan_file(path, "quick")
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(result["skipped_reason"], "unreadable")
        self.assertFalse(result["is_safe"])
        self.assertIn("error", result)

    def test_directory_summary_counts_skipped_and_partial_files(self):
        self.write("limpio.txt", "hola")
        self.write("enorme.bin", b"x" * 4096)
        self.write("mediano.txt", "B" * 64)
        with mock.patch("modules.scanner.MAX_FILE_BYTES", 2048), mock.patch(
            "modules.scanner.MAX_CONTENT_BYTES", 16
        ):
            result = self.scanner.scan_directory(self.root, "quick")
        self.assertEqual(result["files_found"], 3)
        self.assertEqual(result["files_scanned"], 2)
        self.assertEqual(result["partial_files"], 1)
        self.assertEqual(result["skipped_files"], 1)
        self.assertEqual(result["skipped_reasons"], {"too_large": 1})
        self.assertFalse(result["is_safe"])

    def test_unreadable_directory_is_reported(self):
        # rglob silently ignored scandir errors, so whole folders disappeared
        # from the scan without appearing anywhere in the summary.
        blocked = self.root / "privado"
        blocked.mkdir()
        (blocked / "oculto.com").write_text(EICAR, encoding="utf-8")
        self.write("limpio.txt", "hola")
        real_scandir = os.scandir

        def fake_scandir(target=".", *args, **kwargs):
            if Path(target) == blocked:
                raise PermissionError(13, "Permiso denegado", str(target))
            return real_scandir(target, *args, **kwargs)

        with mock.patch("os.scandir", fake_scandir):
            result = self.scanner.scan_directory(self.root, "quick")
        self.assertEqual(result["skipped_directories"], 1)
        self.assertEqual(result["unreadable_directories"], [str(blocked)])
        self.assertEqual(result["files_found"], 1)
        self.assertFalse(result["is_safe"])

    def test_empty_directory_is_clean_and_fully_reviewed(self):
        result = self.scanner.scan_directory(self.root, "quick")
        self.assertEqual(result["files_found"], 0)
        self.assertEqual(result["skipped_files"], 0)
        self.assertTrue(result["is_safe"])

    def test_nested_dependency_folders_are_skipped(self):
        vendor = self.root / "node_modules" / "paquete"
        vendor.mkdir(parents=True)
        (vendor / "eicar.com").write_text(EICAR, encoding="utf-8")
        self.write("limpio.txt", "hola")
        result = self.scanner.scan_directory(self.root, "quick")
        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["threats_found"], 0)

    def test_scan_works_inside_a_directory_named_build(self):
        # Regression: the old filter looked at absolute path parts, so any
        # project living under build/ or dist/ was silently skipped.
        build_root = Path(self.tmp.name) / "build" / "proyecto"
        build_root.mkdir(parents=True)
        (build_root / "malo.com").write_text(EICAR, encoding="utf-8")
        (build_root / "limpio.txt").write_text("hola", encoding="utf-8")
        result = self.scanner.scan_directory(build_root, "quick")
        self.assertEqual(result["files_scanned"], 2)
        self.assertEqual(result["threats_found"], 1)


class RansomwareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.root = Path(self.tmp.name) / "datos"
        self.root.mkdir()
        self.detector = RansomwareDetector()

    def test_clean_directory_is_safe(self):
        (self.root / "informe.txt").write_text("todo bien", encoding="utf-8")
        result = self.detector.perform_full_ransomware_scan(self.root)
        self.assertTrue(result["is_safe"])
        self.assertEqual(result["total_alerts"], 0)

    def test_ransom_extension_is_detected(self):
        (self.root / "foto.jpg.locked").write_bytes(b"datos")
        alerts = self.detector.detect_ransomware_activity(self.root)
        self.assertTrue(any("ransomware" in alert["reason"].lower() for alert in alerts))

    def test_ransom_note_is_detected(self):
        (self.root / "HOW_TO_DECRYPT.txt").write_text("paga", encoding="utf-8")
        alerts = self.detector.detect_ransomware_activity(self.root)
        self.assertTrue(any("rescate" in alert["reason"] for alert in alerts))

    def test_mass_encryption_is_detected(self):
        for index in range(20):
            path = self.root / f"archivo{index}.dat"
            path.write_bytes(os.urandom(4096))
            os.utime(path, (time.time(), time.time()))
        alerts = self.detector.detect_mass_encryption(self.root)
        self.assertTrue(alerts)
        self.assertEqual(alerts[0]["severity"], "critical")

    def test_detector_works_inside_a_directory_named_dist(self):
        dist = Path(self.tmp.name) / "dist" / "datos"
        dist.mkdir(parents=True)
        (dist / "foto.jpg.locked").write_bytes(b"datos")
        alerts = self.detector.detect_ransomware_activity(dist)
        self.assertTrue(any("ransomware" in alert["reason"].lower() for alert in alerts))

    def test_nested_build_folders_are_ignored(self):
        nested = self.root / "build"
        nested.mkdir()
        (nested / "foto.jpg.locked").write_bytes(b"datos")
        alerts = self.detector.detect_ransomware_activity(self.root)
        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
