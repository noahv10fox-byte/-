"""Autenticación local con PBKDF2-HMAC-SHA256.

Las contraseñas nunca se guardan en claro: cada usuario tiene su propia sal
aleatoria y un digest con 260 000 iteraciones. Las comparaciones usan
``hmac.compare_digest`` y cinco fallos seguidos bloquean el acceso 60 segundos.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time

from modules import storage

ITERATIONS = 260_000
SALT_BYTES = 16
MIN_PASSWORD = 8
MAX_PASSWORD = 1024
MAX_FAILURES = 5
LOCK_SECONDS = 60

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

# Salt used to burn the same PBKDF2 work for unknown usernames, so login timing
# does not reveal whether an account exists.
_DUMMY_SALT = bytes(SALT_BYTES)


def _digest(password: str, salt: bytes, iterations: int = ITERATIONS) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    ).hex()


def _validate_password(password: str, confirmation: str) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"La contraseña debe tener al menos {MIN_PASSWORD} caracteres"
    if len(password) > MAX_PASSWORD:
        return "La contraseña es demasiado larga"
    if password != confirmation:
        return "Las contraseñas no coinciden"
    if password.isdigit() or password.isalpha():
        return "La contraseña debe combinar letras y números"
    return None


class AuthenticationManager:
    """Registro, inicio de sesión y gestión de la contraseña."""

    def __init__(self) -> None:
        self._current_user: str | None = None
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    # -- estado ---------------------------------------------------------
    def is_authenticated(self) -> bool:
        return self._current_user is not None

    def get_current_user(self) -> str | None:
        return self._current_user

    def logout(self) -> None:
        if self._current_user:
            storage.append_log(f"Sesión cerrada: {self._current_user}")
        self._current_user = None

    # -- usuarios -------------------------------------------------------
    @staticmethod
    def _load_users() -> dict:
        users = storage.read_json("users.json", {})
        return users if isinstance(users, dict) else {}

    def register(self, username: str, password: str, password_confirm: str) -> dict:
        username = (username or "").strip()
        if not USERNAME_RE.match(username):
            return {
                "success": False,
                "message": (
                    "Usuario inválido: de 3 a 32 caracteres, solo letras, "
                    "números, punto, guion y guion bajo"
                ),
            }

        problem = _validate_password(password or "", password_confirm or "")
        if problem:
            return {"success": False, "message": problem}

        users = self._load_users()
        if username.lower() in {name.lower() for name in users}:
            return {"success": False, "message": "Ese usuario ya existe"}

        salt = secrets.token_bytes(SALT_BYTES)
        users[username] = {
            "salt": salt.hex(),
            "hash": _digest(password, salt),
            "iterations": ITERATIONS,
            "created_at": storage.utc_now(),
        }
        storage.write_json("users.json", users)
        storage.append_log(f"Cuenta creada: {username}")
        return {"success": True, "message": "Cuenta creada correctamente"}

    def login(self, username: str, password: str) -> dict:
        username = (username or "").strip()
        password = password or ""
        now = time.monotonic()
        users = self._load_users()

        # Registration rejects duplicates case-insensitively, so a login with
        # different capitalisation must resolve to the same account instead of
        # looking like a wrong password.
        record = users.get(username)
        if not isinstance(record, dict):
            for name, candidate_record in users.items():
                if name.lower() == username.lower():
                    username, record = name, candidate_record
                    break

        locked_until = self._locked_until.get(username, 0.0)
        if locked_until > now:
            remaining = int(locked_until - now) + 1
            return {
                "success": False,
                "message": f"Demasiados intentos fallidos. Espera {remaining} s",
            }

        if not isinstance(record, dict) or len(password) > MAX_PASSWORD:
            _digest(password[:MAX_PASSWORD], _DUMMY_SALT)
            self._register_failure(username, now)
            return {"success": False, "message": "Usuario o contraseña incorrectos"}

        try:
            salt = bytes.fromhex(record["salt"])
            expected = record["hash"]
            iterations = int(record.get("iterations", ITERATIONS))
        except (KeyError, TypeError, ValueError):
            return {"success": False, "message": "Registro de usuario dañado"}

        candidate = _digest(password, salt, iterations)
        if not hmac.compare_digest(candidate, expected):
            self._register_failure(username, now)
            return {"success": False, "message": "Usuario o contraseña incorrectos"}

        self._failures.pop(username, None)
        self._locked_until.pop(username, None)
        self._current_user = username
        storage.append_log(f"Inicio de sesión correcto: {username}")
        return {"success": True, "message": f"Bienvenido, {username}"}

    def _register_failure(self, username: str, now: float) -> None:
        failures = self._failures.get(username, 0) + 1
        self._failures[username] = failures
        storage.append_log(
            f"Intento de inicio de sesión fallido para {username or '(vacío)'}",
            "warning",
        )
        if failures >= MAX_FAILURES:
            self._locked_until[username] = now + LOCK_SECONDS
            self._failures[username] = 0
            storage.append_log(
                f"Cuenta bloqueada temporalmente por intentos fallidos: {username}",
                "warning",
            )

    def change_password(
        self, old_password: str, new_password: str, new_password_confirm: str
    ) -> dict:
        if not self._current_user:
            return {"success": False, "message": "No hay una sesión iniciada"}

        users = self._load_users()
        record = users.get(self._current_user)
        if not isinstance(record, dict):
            return {"success": False, "message": "Usuario no encontrado"}

        try:
            salt = bytes.fromhex(record["salt"])
            iterations = int(record.get("iterations", ITERATIONS))
            expected = record["hash"]
        except (KeyError, TypeError, ValueError):
            return {"success": False, "message": "Registro de usuario dañado"}

        old_password = old_password or ""
        if len(old_password) > MAX_PASSWORD:
            return {"success": False, "message": "La contraseña actual no es correcta"}
        if not hmac.compare_digest(_digest(old_password, salt, iterations), expected):
            return {"success": False, "message": "La contraseña actual no es correcta"}

        problem = _validate_password(new_password or "", new_password_confirm or "")
        if problem:
            return {"success": False, "message": problem}
        if new_password == old_password:
            return {"success": False, "message": "La nueva contraseña debe ser distinta"}

        new_salt = secrets.token_bytes(SALT_BYTES)
        record.update(
            {
                "salt": new_salt.hex(),
                "hash": _digest(new_password, new_salt),
                "iterations": ITERATIONS,
                "updated_at": storage.utc_now(),
            }
        )
        users[self._current_user] = record
        storage.write_json("users.json", users)
        storage.append_log(f"Contraseña actualizada: {self._current_user}")
        return {"success": True, "message": "Contraseña actualizada correctamente"}
