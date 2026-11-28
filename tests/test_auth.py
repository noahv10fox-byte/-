import os
import tempfile
import unittest

from modules.auth import AuthenticationManager, MAX_FAILURES


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["ANTIVIRUS_DATA_DIR"] = self.tmp.name
        self.addCleanup(os.environ.pop, "ANTIVIRUS_DATA_DIR", None)
        self.auth = AuthenticationManager()

    def test_register_and_login(self):
        created = self.auth.register("analista", "ClaveSegura1", "ClaveSegura1")
        self.assertTrue(created["success"], created["message"])

        self.assertFalse(self.auth.is_authenticated())
        logged = self.auth.login("analista", "ClaveSegura1")
        self.assertTrue(logged["success"], logged["message"])
        self.assertTrue(self.auth.is_authenticated())
        self.assertEqual(self.auth.get_current_user(), "analista")

    def test_rejects_weak_or_mismatched_passwords(self):
        self.assertFalse(self.auth.register("ana", "corta", "corta")["success"])
        self.assertFalse(self.auth.register("ana", "sololetras", "sololetras")["success"])
        self.assertFalse(self.auth.register("ana", "ClaveSegura1", "OtraClave1")["success"])

    def test_rejects_invalid_and_duplicate_usernames(self):
        self.assertFalse(self.auth.register("ab", "ClaveSegura1", "ClaveSegura1")["success"])
        self.assertFalse(self.auth.register("con espacio", "ClaveSegura1", "ClaveSegura1")["success"])
        self.assertTrue(self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")["success"])
        self.assertFalse(self.auth.register("ana", "ClaveSegura2", "ClaveSegura2")["success"])

    def test_wrong_password_does_not_authenticate(self):
        self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")
        result = self.auth.login("ana", "ClaveIncorrecta1")
        self.assertFalse(result["success"])
        self.assertFalse(self.auth.is_authenticated())

    def test_lockout_after_repeated_failures(self):
        self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")
        for _ in range(MAX_FAILURES):
            self.auth.login("ana", "ClaveIncorrecta1")
        blocked = self.auth.login("ana", "ClaveSegura1")
        self.assertFalse(blocked["success"])
        self.assertIn("Espera", blocked["message"])

    def test_change_password_requires_current_password(self):
        self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")
        self.auth.login("ana", "ClaveSegura1")

        wrong = self.auth.change_password("NoEsLaClave1", "NuevaClave1", "NuevaClave1")
        self.assertFalse(wrong["success"])

        changed = self.auth.change_password("ClaveSegura1", "NuevaClave1", "NuevaClave1")
        self.assertTrue(changed["success"], changed["message"])

        self.auth.logout()
        self.assertTrue(self.auth.login("ana", "NuevaClave1")["success"])

    def test_users_persist_between_instances(self):
        self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")
        other = AuthenticationManager()
        self.assertTrue(other.login("ana", "ClaveSegura1")["success"])

    def test_password_is_not_stored_in_clear(self):
        self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")
        stored = (self.tmp.name + "/users.json")
        with open(stored, encoding="utf-8") as handle:
            content = handle.read()
        self.assertNotIn("ClaveSegura1", content)

    def test_login_is_case_insensitive(self):
        self.assertTrue(self.auth.register("Ana", "ClaveSegura1", "ClaveSegura1")["success"])
        result = self.auth.login("ana", "ClaveSegura1")
        self.assertTrue(result["success"], result["message"])
        # The canonical spelling is kept for logs and settings.
        self.assertEqual(self.auth.get_current_user(), "Ana")

    def test_lockout_applies_to_the_resolved_account(self):
        self.auth.register("Ana", "ClaveSegura1", "ClaveSegura1")
        for _ in range(MAX_FAILURES):
            self.auth.login("ANA", "ClaveIncorrecta1")
        blocked = self.auth.login("Ana", "ClaveSegura1")
        self.assertFalse(blocked["success"])
        self.assertIn("Espera", blocked["message"])

    def test_overlong_password_is_rejected(self):
        self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")
        result = self.auth.login("ana", "x" * 5000)
        self.assertFalse(result["success"])
        self.assertFalse(self.auth.is_authenticated())

    def test_unknown_user_failures_are_also_throttled(self):
        for _ in range(MAX_FAILURES):
            self.auth.login("fantasma", "ClaveSegura1")
        blocked = self.auth.login("fantasma", "ClaveSegura1")
        self.assertIn("Espera", blocked["message"])

    def test_change_password_rejects_reusing_the_same_password(self):
        self.auth.register("ana", "ClaveSegura1", "ClaveSegura1")
        self.auth.login("ana", "ClaveSegura1")
        result = self.auth.change_password("ClaveSegura1", "ClaveSegura1", "ClaveSegura1")
        self.assertFalse(result["success"])


if __name__ == "__main__":
    unittest.main()
