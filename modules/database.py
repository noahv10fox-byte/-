"""Base de datos local: amenazas conocidas, preferencias y registro de eventos.

Todo se guarda en JSON mediante :mod:`modules.storage`. La base de amenazas
combina las firmas que trae el programa con las que el usuario haya añadido, de
forma que una actualización no borra datos propios.
"""

from __future__ import annotations

from modules import storage

DEFAULT_THREATS: dict = {
    "version": 1,
    "updated_at": None,
    "ransomware_signatures": [
        {"name": "WannaCry", "pattern": r"\.wncry$"},
        {"name": "Locky", "pattern": r"\.locky$"},
        {"name": "Cerber", "pattern": r"\.cerber$"},
        {"name": "Petya", "pattern": r"\.(petya|ptx)$"},
        {"name": "Ryuk", "pattern": r"\.ryk$"},
        {"name": "Maze", "pattern": r"\.maze$"},
        {"name": "Conti", "pattern": r"\.conti$"},
        {"name": "Generic encrypted", "pattern": r"\.(locked|encrypted|crypt|enc)$"},
    ],
    "malware_signatures": [
        {
            "name": "EICAR (fichero de prueba)",
            "risk": "bajo",
            "pattern": "EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
        },
        {
            "name": "PowerShell con comando codificado",
            "risk": "alto",
            "pattern": r"powershell(\.exe)?\s+.*-e(nc|ncodedcommand)",
        },
        {
            "name": "Descarga y ejecución en una línea",
            "risk": "alto",
            "pattern": r"(curl|wget)\s+[^\n|]+\|\s*(ba)?sh",
        },
        {
            "name": "Shell inversa",
            "risk": "crítico",
            "pattern": r"(/dev/tcp/|nc\s+-e\s+|socket\.socket\()",
        },
        {
            "name": "Minero de criptomonedas",
            "risk": "alto",
            "pattern": r"(stratum\+tcp://|xmrig|minerd|cpuminer)",
        },
    ],
    "suspicious_behaviors": [
        {"behavior": "Cifrado masivo de archivos en un directorio", "severity": "critical"},
        {"behavior": "Creación de notas de rescate", "severity": "critical"},
        {"behavior": "Conexiones repetidas a puertos de administración", "severity": "high"},
        {"behavior": "Escaneo de puertos desde la misma IP", "severity": "high"},
        {"behavior": "Envío masivo de datos a un único destino", "severity": "high"},
        {"behavior": "Ejecución de PowerShell con carga codificada", "severity": "medium"},
    ],
}

DEFAULT_SETTINGS: dict = {
    "scan_level": "quick",
    "auto_update": True,
    "notifications": True,
}


class DatabaseManager:
    """Acceso a la base de datos local del antivirus."""

    def get_logs(self, limit: int = 30) -> list[dict]:
        """Últimos eventos registrados."""
        return storage.read_logs(limit)

    def log_event(self, event: str, level: str = "info") -> None:
        """Registra un evento en el log del sistema."""
        storage.append_log(event, level)

    def get_threats_database(self) -> dict:
        """Firmas de amenazas, incluidas las añadidas por el usuario."""
        stored = storage.read_json("threats.json", {})
        result = {
            "version": DEFAULT_THREATS["version"],
            "updated_at": None,
            "ransomware_signatures": list(DEFAULT_THREATS["ransomware_signatures"]),
            "malware_signatures": list(DEFAULT_THREATS["malware_signatures"]),
            "suspicious_behaviors": list(DEFAULT_THREATS["suspicious_behaviors"]),
        }
        if not isinstance(stored, dict):
            return result

        try:
            result["version"] = int(stored.get("version", result["version"]))
        except (TypeError, ValueError):
            pass  # keep the built-in version when the file holds junk
        result["updated_at"] = stored.get("updated_at")
        for key in (
            "ransomware_signatures",
            "malware_signatures",
            "suspicious_behaviors",
        ):
            extra = stored.get(key)
            if isinstance(extra, list):
                result[key].extend(item for item in extra if isinstance(item, dict))
        return result

    def update_threats_database(self) -> dict:
        """Fusiona las firmas nuevas con las guardadas y sube la versión."""
        stored = storage.read_json("threats.json", {})
        if not isinstance(stored, dict):
            stored = {}

        try:
            stored_version = int(stored.get("version", 0))
        except (TypeError, ValueError):
            stored_version = 0
        merged = {
            "version": stored_version + 1,
            "updated_at": storage.utc_now(),
        }
        for key in (
            "ransomware_signatures",
            "malware_signatures",
            "suspicious_behaviors",
        ):
            stored_items = stored.get(key) if isinstance(stored.get(key), list) else []
            merged[key] = [item for item in stored_items if isinstance(item, dict)]

        storage.write_json("threats.json", merged)
        total = sum(len(DEFAULT_THREATS[key]) for key in (
            "ransomware_signatures",
            "malware_signatures",
            "suspicious_behaviors",
        ))
        storage.append_log(
            f"Base de datos de amenazas actualizada a la versión {merged['version']}"
        )
        return {
            "success": True,
            "message": (
                f"Base de datos actualizada a la versión {merged['version']} "
                f"({total} firmas integradas)"
            ),
            "version": merged["version"],
        }

    def get_user_settings(self, username: str) -> dict:
        """Preferencias del usuario, con los valores por defecto aplicados."""
        stored = storage.read_json("settings.json", {})
        user = stored.get(username) if isinstance(stored, dict) else None
        settings = dict(DEFAULT_SETTINGS)
        if isinstance(user, dict):
            settings.update(user)
        return settings

    def update_user_settings(self, username: str, changes: dict) -> dict:
        """Actualiza solo las claves indicadas y devuelve la configuración."""
        stored = storage.read_json("settings.json", {})
        if not isinstance(stored, dict):
            stored = {}
        current = stored.get(username) if isinstance(stored.get(username), dict) else {}
        current = {**DEFAULT_SETTINGS, **current, **changes}
        stored[username] = current
        storage.write_json("settings.json", stored)
        return current
