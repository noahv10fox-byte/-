"""Detección de ransomware por extensiones, notas de rescate y entropía.

No cifra ni descifra nada: solo inspecciona nombres, fechas y contenido para
avisar de un posible secuestro de datos en curso.
"""

from __future__ import annotations

import math
import time
from collections import Counter
from pathlib import Path

from modules import storage

RANSOM_EXTENSIONS = {
    ".locked", ".encrypted", ".crypt", ".crypto", ".enc", ".wcry", ".wncry",
    ".cerber", ".locky", ".zepto", ".odin", ".thor", ".aaa", ".abc", ".zzz",
    ".micro", ".xxx", ".ttt", ".ecc", ".ezz", ".exx", ".bcd", ".xtbl",
    ".ryk", ".maze", ".conti", ".petya", ".ptx",
}

RANSOM_NOTE_NAMES = {
    "how_to_decrypt.txt",
    "how_to_decrypt.html",
    "decrypt_instructions.txt",
    "decrypt_instructions.html",
    "readme_for_decrypt.txt",
    "restore_files.txt",
    "help_decrypt.html",
    "help_restore_files.txt",
    "your_files_are_encrypted.txt",
}

HIGH_ENTROPY = 7.5
RECENT_SECONDS = 3600
MASS_ENCRYPTION_FILES = 15
SKIP_DIRECTORIES = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def _looks_encrypted(path: Path) -> bool:
    """Archivo grande con distribución de bytes casi uniforme."""
    try:
        if path.stat().st_size < 1024:
            return False
        with path.open("rb") as handle:
            data = handle.read(64 * 1024)
    except OSError:
        return False
    return len(data) >= 1024 and _entropy(data) >= HIGH_ENTROPY


def _iter_files(root: Path):
    for candidate in sorted(root.rglob("*")):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            relative = candidate.relative_to(root)
        except ValueError:  # pragma: no cover - rglob only yields children
            continue
        # Skip dependency/build folders inside the scanned tree only; the root
        # itself may legitimately be called ``build`` or ``dist``.
        if any(part.lower() in SKIP_DIRECTORIES for part in relative.parts[:-1]):
            continue
        yield candidate


class RansomwareDetector:
    """Analiza un directorio en busca de señales de ransomware."""

    def perform_full_ransomware_scan(self, directory: str | Path) -> dict:
        """Combina actividad sospechosa y cifrado masivo en un solo informe."""
        root = Path(directory)
        if not root.is_dir():
            return {
                "directory": str(directory),
                "is_safe": True,
                "total_alerts": 0,
                "alerts": [],
                "error": "La ruta no es un directorio",
            }

        alerts = self.detect_ransomware_activity(root) + self.detect_mass_encryption(root)
        unique: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for alert in alerts:
            key = (alert.get("file", alert.get("directory", "")), alert["reason"])
            if key not in seen:
                seen.add(key)
                unique.append(alert)

        storage.append_log(
            f"Análisis de ransomware en {root}: {len(unique)} alertas",
            "warning" if unique else "info",
        )
        return {
            "directory": str(root),
            "is_safe": not unique,
            "total_alerts": len(unique),
            "alerts": unique,
            "scanned_at": storage.utc_now(),
        }

    def detect_ransomware_activity(self, directory: str | Path) -> list[dict]:
        """Busca extensiones secuestradas, notas de rescate y archivos cifrados."""
        root = Path(directory)
        alerts: list[dict] = []
        if not root.is_dir():
            return alerts

        now = time.time()
        for candidate in _iter_files(root):
            if candidate.suffix.lower() in RANSOM_EXTENSIONS:
                alerts.append(
                    {
                        "reason": "Extensión típica de ransomware",
                        "file": str(candidate),
                        "severity": "critical",
                    }
                )
                continue

            if candidate.name.lower() in RANSOM_NOTE_NAMES:
                alerts.append(
                    {
                        "reason": "Nota de rescate de ransomware",
                        "file": str(candidate),
                        "severity": "critical",
                    }
                )
                continue

            try:
                modified_recently = now - candidate.stat().st_mtime <= RECENT_SECONDS
            except OSError:
                continue
            if modified_recently and _looks_encrypted(candidate):
                alerts.append(
                    {
                        "reason": "Archivo reciente con contenido cifrado",
                        "file": str(candidate),
                        "severity": "high",
                    }
                )
        return alerts

    def detect_mass_encryption(self, directory: str | Path) -> list[dict]:
        """Detecta muchos archivos cifrados o con la misma extensión nueva."""
        root = Path(directory)
        if not root.is_dir():
            return []

        now = time.time()
        per_directory: Counter[Path] = Counter()
        extensions: Counter[str] = Counter()

        for candidate in _iter_files(root):
            try:
                if now - candidate.stat().st_mtime > RECENT_SECONDS:
                    continue
            except OSError:
                continue
            if _looks_encrypted(candidate):
                per_directory[candidate.parent] += 1
                extensions[candidate.suffix.lower()] += 1

        alerts: list[dict] = []
        for folder, count in per_directory.items():
            if count >= MASS_ENCRYPTION_FILES:
                alerts.append(
                    {
                        "reason": f"{count} archivos cifrados en la última hora",
                        "directory": str(folder),
                        "severity": "critical",
                    }
                )

        known = RANSOM_EXTENSIONS | {".txt", ".md", ".json", ".log", ".py", ".jpg", ".png"}
        for suffix, count in extensions.items():
            if suffix and suffix not in known and count >= 5:
                alerts.append(
                    {
                        "reason": f"Extensión desconocida {suffix} repetida en {count} archivos",
                        "directory": str(root),
                        "severity": "high",
                    }
                )
        return alerts
