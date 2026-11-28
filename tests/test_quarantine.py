import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from modules import storage
from modules.quarantine import Quarantine
from modules.scanner import EICAR, Scanner
from ANTIVIRUS import AntivirusInterface

THREATS = [
    {"name": "EICAR (fichero de prueba)", "type": "test", "severity": "low"}
]


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.root = Path(self.tmp.name) / "scan"
        self.root.mkdir()
        self.quarantine = Quarantine()

    def write(self, name, content):
        path = self.root / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def test_quarantine_moves_the_file_and_records_it(self):
        path = self.write("malo.com", EICAR)
        result = self.quarantine.quarantine_file(path, THREATS, status="scanned")

        self.assertTrue(result["success"])
        self.assertFalse(path.exists())
        entry = result["entry"]
        self.assertEqual(entry["original_path"], str(path.resolve()))
        expected = hashlib.sha256(EICAR.encode()).hexdigest()
        self.assertEqual(entry["sha256"], expected)
        stored = self.quarantine.files_dir / entry["stored_name"]
        self.assertTrue(stored.is_file())
        self.assertEqual(stored.read_text(encoding="utf-8"), EICAR)
        self.assertEqual(len(self.quarantine.active_entries()), 1)

    def test_unreviewed_file_is_never_moved(self):
        # Regression: an oversized file still produced name-based threats; with
        # status "skipped" it must stay in place, not disappear into quarantine.
        path = self.write("factura.pdf.exe", b"x" * 4096)
        with mock.patch("modules.scanner.MAX_FILE_BYTES", 1024):
            result = Scanner().scan_file(path, "quick")
        self.assertEqual(result["status"], "skipped")
        self.assertTrue(result["threats_found"])

        outcome = self.quarantine.quarantine_file(
            path, result["threats_found"], status=result["status"]
        )
        self.assertFalse(outcome["success"])
        self.assertEqual(outcome["reason"], "not_reviewed")
        self.assertTrue(path.exists())
        self.assertEqual(self.quarantine.active_entries(), [])

    def test_clean_file_is_rejected(self):
        path = self.write("notas.txt", "hola")
        outcome = self.quarantine.quarantine_file(path, [], status="scanned")
        self.assertFalse(outcome["success"])
        self.assertEqual(outcome["reason"], "no_threats")
        self.assertTrue(path.exists())

    def test_restore_returns_the_file_intact(self):
        path = self.write("malo.com", EICAR)
        entry = self.quarantine.quarantine_file(path, THREATS, status="scanned")["entry"]

        outcome = self.quarantine.restore(entry["id"])

        self.assertTrue(outcome["success"])
        self.assertEqual(path.read_text(encoding="utf-8"), EICAR)
        self.assertFalse((self.quarantine.files_dir / entry["stored_name"]).exists())
        self.assertEqual(self.quarantine.active_entries(), [])
        self.assertIsNotNone(outcome["entry"]["restored_at"])

    def test_restore_does_not_overwrite_an_existing_file(self):
        path = self.write("malo.com", EICAR)
        entry = self.quarantine.quarantine_file(path, THREATS, status="scanned")["entry"]
        path.write_text("contenido nuevo", encoding="utf-8")

        outcome = self.quarantine.restore(entry["id"])

        self.assertFalse(outcome["success"])
        self.assertEqual(outcome["reason"], "target_exists")
        self.assertEqual(path.read_text(encoding="utf-8"), "contenido nuevo")
        self.assertTrue((self.quarantine.files_dir / entry["stored_name"]).is_file())

    def test_restore_rejects_a_tampered_copy(self):
        path = self.write("malo.com", EICAR)
        entry = self.quarantine.quarantine_file(path, THREATS, status="scanned")["entry"]
        stored = self.quarantine.files_dir / entry["stored_name"]
        stored.write_text("otra cosa", encoding="utf-8")

        outcome = self.quarantine.restore(entry["id"])

        self.assertFalse(outcome["success"])
        self.assertEqual(outcome["reason"], "integrity_error")
        self.assertFalse(path.exists())
        self.assertTrue(stored.is_file())

    def test_restore_unknown_id_fails(self):
        outcome = self.quarantine.restore("no-existe")
        self.assertFalse(outcome["success"])
        self.assertEqual(outcome["reason"], "missing")

    def test_restore_rejects_an_index_entry_that_escapes_the_folder(self):
        storage.write_json(
            "quarantine.json",
            [
                {
                    "id": "malicioso",
                    "original_path": str(self.root / "x.txt"),
                    "stored_name": "../fuera.txt",
                    "sha256": "0" * 64,
                }
            ],
        )
        outcome = self.quarantine.restore("malicioso")
        self.assertFalse(outcome["success"])
        self.assertEqual(outcome["reason"], "invalid_entry")
        self.assertFalse((self.root / "x.txt").exists())

    def test_same_filename_twice_gets_distinct_storage_names(self):
        first = self.root / "a"
        second = self.root / "b"
        first.mkdir()
        second.mkdir()
        (first / "malo.com").write_text(EICAR, encoding="utf-8")
        (second / "malo.com").write_text(EICAR, encoding="utf-8")

        one = self.quarantine.quarantine_file(first / "malo.com", THREATS, status="scanned")
        two = self.quarantine.quarantine_file(second / "malo.com", THREATS, status="scanned")

        self.assertTrue(one["success"])
        self.assertTrue(two["success"])
        self.assertNotEqual(one["entry"]["stored_name"], two["entry"]["stored_name"])
        self.assertEqual(len(self.quarantine.active_entries()), 2)

    def test_restore_creates_nothing_if_original_directory_is_gone(self):
        path = self.write("malo.com", EICAR)
        entry = self.quarantine.quarantine_file(path, THREATS, status="scanned")["entry"]
        path.parent.rmdir()

        outcome = self.quarantine.restore(entry["id"])

        self.assertFalse(outcome["success"])
        self.assertEqual(outcome["reason"], "missing_target_dir")
        self.assertFalse(path.parent.exists())


class ScannerQuarantineContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.root = Path(self.tmp.name) / "scan"
        self.root.mkdir()

    def test_directory_threats_carry_the_scan_status(self):
        # The UI decides what may be quarantined from this field, so a skipped
        # file must never arrive labelled as reviewed.
        (self.root / "malo.com").write_text(EICAR, encoding="utf-8")
        (self.root / "factura.pdf.exe").write_bytes(b"x" * 4096)
        with mock.patch("modules.scanner.MAX_FILE_BYTES", 1024):
            result = Scanner().scan_directory(self.root, "quick")

        statuses = {
            Path(threat["file"]).name: threat["scan_status"]
            for threat in result["threats"]
        }
        self.assertEqual(statuses["malo.com"], "scanned")
        self.assertEqual(statuses["factura.pdf.exe"], "skipped")


if __name__ == "__main__":
    unittest.main()


class QuarantineSelectionTests(unittest.TestCase):
    def test_parse_all_and_none(self):
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("todos", 3, {0, 1, 2}),
            [0, 1, 2],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("t", 3, {0, 1, 2}),
            [0, 1, 2],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("s", 3, {0, 1, 2}),
            [0, 1, 2],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("ninguno", 3, {0, 1, 2}),
            [],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("n", 3, {0, 1, 2}),
            [],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("", 3, {0, 1, 2}),
            [],
        )

    def test_parse_numbers_and_ranges(self):
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("1,3", 4, {0, 2, 3}),
            [0, 2],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("2 4", 4, {1, 3}),
            [1, 3],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("1-3", 4, {0, 1, 2}),
            [0, 1, 2],
        )

    def test_parse_ignores_unreviewed_indexes(self):
        # Only index 0 is reviewed/movable; selecting 2 must be ignored.
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("1,2", 3, {0}),
            [0],
        )
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("2", 3, {0}),
            [],
        )

    def test_parse_dedupes_and_bounds(self):
        self.assertEqual(
            AntivirusInterface._parse_quarantine_selection("1,2,1", 3, {0, 1, 2}),
            [0, 1],
        )


class OfferQuarantineFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.root = Path(self.tmp.name) / "scan"
        self.root.mkdir()
        self.ui = AntivirusInterface()

    def write(self, name, content):
        path = self.root / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_offer_moves_only_selected_files(self):
        first = self.write("malo1.com", EICAR)
        second = self.write("malo2.com", EICAR)

        (self.root / "malo1.com").write_text(EICAR, encoding="utf-8")
        (self.root / "malo2.com").write_text(EICAR, encoding="utf-8")

        result = Scanner().scan_directory(self.root, "quick")
        # Select only the first candidate.
        with mock.patch("builtins.input", return_value="1"):
            self.ui._offer_quarantine(result)

        moved = self.ui_quarantine_active()
        self.assertEqual(len(moved), 1)

    def ui_quarantine_active(self):
        from modules.quarantine import Quarantine
        return Quarantine().active_entries()

    def test_offer_none_moves_nothing(self):
        self.write("malo.com", EICAR)
        result = Scanner().scan_directory(self.root, "quick")
        with mock.patch("builtins.input", return_value="ninguno"):
            self.ui._offer_quarantine(result)
        from modules.quarantine import Quarantine
        self.assertEqual(Quarantine().active_entries(), [])
        # original file stays
        self.assertTrue((self.root / "malo.com").exists())

    def test_offer_shows_unreviewed_as_not_movable(self):
        (self.root / "factura.pdf.exe").write_bytes(b"x" * 4096)
        (self.root / "malo.com").write_text(EICAR, encoding="utf-8")
        with mock.patch("modules.scanner.MAX_FILE_BYTES", 1024):
            result = Scanner().scan_directory(self.root, "quick")
        # Capture stdout
        import io, contextlib
        buf = io.StringIO()
        with mock.patch("builtins.input", return_value="ninguno"), contextlib.redirect_stdout(buf):
            self.ui._offer_quarantine(result)
        output = buf.getvalue()
        self.assertIn("NO movible", output)
        self.assertIn("malo.com", output)
