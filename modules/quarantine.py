"""Cuarentena de archivos con amenazas, con restauración.

Los archivos se mueven al directorio de datos y se registran en
``quarantine.json`` junto a su ruta original, tamaño y hash SHA-256. Solo se
aceptan archivos cuyo análisis se completó o cubrió al menos el inicio: un
archivo ``skipped`` (demasiado grande o ilegible) no se mueve nunca, porque no
se sabe qué contiene.

La restauración comprueba el hash antes de devolver el archivo y se niega a
sobrescribir algo que ya exista en la ruta original.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import uuid
from pathlib import Path

from modules import storage

INDEX_NAME = "quarantine.json"
REVIEWED_STATUSES = {"scanned", "partial"}
MAX_STORED_NAME = 120


class Quarantine:
    """Gestor de archivos en cuarentena."""

    def __init__(self) -> None:
        self.root = storage.data_dir() / "quarantine"
        self.files_dir = self.root / "files"
        self.files_dir.mkdir(parents=True, exist_ok=True)

    # -- API ------------------------------------------------------------
    def quarantine_file(
        self,
        path: str | Path,
        threats: list[dict],
        *,
        status: str,
        level: str = "quick",
    ) -> dict:
        """Mueve ``path`` a cuarentena si se revisó y tiene amenazas."""
        source = Path(path)
        if status not in REVIEWED_STATUSES:
            return {
                "success": False,
                "reason": "not_reviewed",
                "error": (
                    "El archivo no se revisó por completo "
                    f"(estado: {status or 'desconocido'}); no se mueve a cuarentena"
                ),
            }
        if not threats:
            return {
                "success": False,
                "reason": "no_threats",
                "error": "No hay amenazas que justifiquen mover el archivo",
            }
        if not source.is_file() or source.is_symlink():
            return {
                "success": False,
                "reason": "missing",
                "error": "El archivo ya no existe o no es un archivo normal",
            }

        entry_id = uuid.uuid4().hex
        try:
            size = source.stat().st_size
            digest = self._sha256(source)
            stored_name = f"{entry_id}_{self._safe_name(source.name)}"
            destination = self.files_dir / stored_name
            shutil.move(str(source), str(destination))
        except OSError as error:
            return {
                "success": False,
                "reason": "io_error",
                "error": f"No se pudo mover el archivo: {error}",
            }

        entry = {
            "id": entry_id,
            "original_path": str(source.resolve()),
            "stored_name": stored_name,
            "size": size,
            "sha256": digest,
            "threats": [
                {
                    "name": str(threat.get("name", "desconocida")),
                    "type": str(threat.get("type", "unknown")),
                    "severity": str(threat.get("severity", "unknown")),
                }
                for threat in threats
            ],
            "level": level,
            "scan_status": status,
            "quarantined_at": storage.utc_now(),
            "restored_at": None,
        }
        entries = self._load()
        entries.append(entry)
        storage.write_json(INDEX_NAME, entries)
        storage.append_log(
            f"Archivo en cuarentena: {entry['original_path']} "
            f"({', '.join(item['name'] for item in entry['threats'])})",
            "warning",
        )
        return {"success": True, "entry": entry}

    def active_entries(self) -> list[dict]:
        """Entradas todavía en cuarentena, de la más reciente a la más antigua."""
        entries = [entry for entry in self._load() if not entry.get("restored_at")]
        return sorted(
            entries, key=lambda entry: entry.get("quarantined_at", ""), reverse=True
        )

    def restore(self, entry_id: str) -> dict:
        """Devuelve a su ruta original el archivo con id ``entry_id``."""
        entries = self._load()
        for entry in entries:
            if entry.get("id") == entry_id:
                break
        else:
            return {
                "success": False,
                "reason": "missing",
                "error": "No hay ninguna entrada con ese identificador",
            }

        if entry.get("restored_at"):
            return {
                "success": False,
                "reason": "already_restored",
                "error": "Ese archivo ya se restauró",
            }

        stored_name = str(entry.get("stored_name", ""))
        if not stored_name or Path(stored_name).name != stored_name:
            return {
                "success": False,
                "reason": "invalid_entry",
                "error": "La entrada de cuarentena no es válida",
            }
        stored = self.files_dir / stored_name
        original = Path(str(entry.get("original_path", "")))
        if not stored.is_file():
            return {
                "success": False,
                "reason": "missing_copy",
                "error": "La copia en cuarentena ya no existe",
            }
        if original.exists():
            return {
                "success": False,
                "reason": "target_exists",
                "error": f"Ya existe un archivo en {original}; no se sobrescribe",
            }
        if not original.parent.is_dir():
            return {
                "success": False,
                "reason": "missing_target_dir",
                "error": f"La carpeta original ya no existe: {original.parent}",
            }
        if self._sha256(stored) != entry.get("sha256"):
            return {
                "success": False,
                "reason": "integrity_error",
                "error": "La copia en cuarentena no coincide con el hash registrado",
            }

        try:
            shutil.move(str(stored), str(original))
        except OSError as error:
            return {
                "success": False,
                "reason": "io_error",
                "error": f"No se pudo restaurar el archivo: {error}",
            }

        entry["restored_at"] = storage.utc_now()
        storage.write_json(INDEX_NAME, entries)
        storage.append_log(f"Archivo restaurado desde cuarentena: {original}")
        return {"success": True, "entry": entry, "message": f"Restaurado en {original}"}

    # -- utilidades -----------------------------------------------------
    @staticmethod
    def _load() -> list[dict]:
        entries = storage.read_json(INDEX_NAME, [])
        if not isinstance(entries, list):
            return []
        return [entry for entry in entries if isinstance(entry, dict)]

    @staticmethod
    def _safe_name(name: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name).strip("._")
        return (cleaned or "archivo")[:MAX_STORED_NAME]

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
