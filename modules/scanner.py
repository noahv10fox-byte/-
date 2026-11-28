"""Escáner antimalware con firmas, heurística y análisis de entropía.

Tres niveles:

* ``quick``: extensión peligrosa, doble extensión y firma EICAR.
* ``slow``: además lee el contenido y aplica reglas (shell inversa, PowerShell
  codificado, mineros, descargas ejecutadas al vuelo...).
* ``deep``: además calcula entropía para detectar cargas cifradas o empaquetadas
  y cabeceras ejecutables escondidas tras extensiones inocentes.

El escaneo es de solo lectura: nunca borra ni modifica archivos.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from modules import storage

EICAR = (
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "ps1", "psm1", "hta", "jar", "msi", "reg", "lnk", "dll",
}

CONTENT_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "PowerShell con comando codificado",
        "script",
        "high",
        re.compile(r"powershell(?:\.exe)?\s+.*?-(?:enc|encodedcommand)\b", re.I),
    ),
    (
        "Descarga y ejecución remota",
        "script",
        "high",
        re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:ba|z)?sh\b", re.I),
    ),
    (
        "Shell inversa",
        "backdoor",
        "critical",
        re.compile(
            r"(?:/dev/tcp/|nc\s+-e\s+|ncat\s+-e\s+|socket\.socket\([^)]*\)[^\n]{0,80}(?:sh|cmd))",
            re.I,
        ),
    ),
    (
        "Minero de criptomonedas",
        "miner",
        "high",
        re.compile(r"(?:stratum\+tcp://|xmrig|minerd|cpuminer)", re.I),
    ),
    (
        "Credenciales embebidas",
        "credential",
        "medium",
        re.compile(
            r"(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*['\"][^'\"]{12,}['\"]",
            re.I,
        ),
    ),
)

SKIP_DIRECTORIES = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_CONTENT_BYTES = 4 * 1024 * 1024
HIGH_ENTROPY = 7.5


def _entropy(data: bytes) -> float:
    """Entropía de Shannon en bits por byte (0-8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


class Scanner:
    """Escáner de archivos y directorios."""

    def scan_file(self, path: str | Path, level: str = "quick") -> dict:
        """Analiza un archivo y devuelve amenazas encontradas."""
        path = Path(path)
        level = level if level in {"quick", "slow", "deep"} else "quick"
        threats: list[dict] = []

        try:
            size = path.stat().st_size
        except OSError as error:
            return {
                "file": str(path),
                "size": 0,
                "is_safe": True,
                "threats_found": [],
                "error": f"No se pudo leer el archivo: {error}",
            }

        name_lower = path.name.lower()
        self._check_name(path, threats)

        if size <= MAX_FILE_BYTES:
            data = self._read(path, MAX_CONTENT_BYTES)
            if data:
                if EICAR.encode() in data:
                    threats.append(
                        {
                            "name": "EICAR (fichero de prueba)",
                            "type": "test",
                            "severity": "low",
                            "detail": "Firma estándar de prueba de antivirus",
                        }
                    )
                if level in {"slow", "deep"}:
                    self._check_content(data, threats)
                if level == "deep":
                    self._check_binary(path, data, size, threats)

        unique = self._dedupe(threats)
        if unique:
            storage.append_log(
                f"Amenazas en {path}: {', '.join(item['name'] for item in unique)}",
                "warning",
            )

        return {
            "file": str(path),
            "size": size,
            "is_safe": not unique,
            "threats_found": unique,
            "level": level,
            "scanned_at": storage.utc_now(),
        }

    def scan_directory(
        self, path: str | Path, level: str = "quick", recursive: bool = True
    ) -> dict:
        """Recorre un directorio y resume los hallazgos."""
        root = Path(path)
        files_scanned = 0
        threats: list[dict] = []
        errors = 0

        if not root.is_dir():
            return {
                "directory": str(root),
                "files_scanned": 0,
                "is_safe": True,
                "threats_found": 0,
                "threats": [],
                "errors": 1,
                "error": "La ruta no es un directorio",
                "level": level,
                "scanned_at": storage.utc_now(),
            }

        for candidate in self._walk(root, recursive):
            files_scanned += 1
            result = self.scan_file(candidate, level)
            if result.get("error"):
                errors += 1
            for threat in result.get("threats_found", []):
                threats.append({**threat, "file": str(candidate)})

        storage.append_log(
            f"Escaneo {level} de {root}: {files_scanned} archivos, "
            f"{len(threats)} amenazas"
        )
        return {
            "directory": str(root),
            "files_scanned": files_scanned,
            "is_safe": not threats,
            "threats_found": len(threats),
            "threats": threats,
            "errors": errors,
            "level": level,
            "scanned_at": storage.utc_now(),
        }

    # -- utilidades -----------------------------------------------------
    @staticmethod
    def _walk(root: Path, recursive: bool):
        if not root.is_dir():
            return
        iterator = root.rglob("*") if recursive else root.glob("*")
        for candidate in sorted(iterator):
            if candidate.is_symlink() or not candidate.is_file():
                continue
            try:
                relative = candidate.relative_to(root)
            except ValueError:  # pragma: no cover - rglob only yields children
                continue
            # Only directories *below* the scan root are skipped: a project that
            # happens to live inside a folder called ``build`` must still be scanned.
            if any(part.lower() in SKIP_DIRECTORIES for part in relative.parts[:-1]):
                continue
            yield candidate

    @staticmethod
    def _read(path: Path, limit: int) -> bytes:
        try:
            with path.open("rb") as handle:
                return handle.read(limit)
        except OSError:
            return b""

    @staticmethod
    def _check_name(path: Path, threats: list[dict]) -> None:
        suffixes = [suffix.lower().lstrip(".") for suffix in path.suffixes]
        if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXTENSIONS:
            threats.append(
                {
                    "name": "Doble extensión ejecutable",
                    "type": "heuristic",
                    "severity": "high",
                    "detail": f"{path.name} se hace pasar por otro tipo de archivo",
                }
            )

    @staticmethod
    def _check_content(data: bytes, threats: list[dict]) -> None:
        text = data.decode("latin-1", "ignore")
        for name, kind, severity, pattern in CONTENT_RULES:
            if pattern.search(text):
                threats.append(
                    {
                        "name": name,
                        "type": kind,
                        "severity": severity,
                        "detail": "Patrón detectado en el contenido",
                    }
                )

    @staticmethod
    def _check_binary(path: Path, data: bytes, size: int, threats: list[dict]) -> None:
        suffix = path.suffix.lower().lstrip(".")
        if data.startswith(b"MZ") and suffix not in EXECUTABLE_EXTENSIONS:
            threats.append(
                {
                    "name": "Ejecutable Windows camuflado",
                    "type": "heuristic",
                    "severity": "high",
                    "detail": f"Cabecera MZ en un archivo .{suffix or 'sin extensión'}",
                }
            )
        if size > 4096 and _entropy(data) >= HIGH_ENTROPY:
            threats.append(
                {
                    "name": "Contenido cifrado o empaquetado",
                    "type": "entropy",
                    "severity": "medium",
                    "detail": "Entropía superior a 7,5 bits por byte",
                }
            )

    @staticmethod
    def _dedupe(threats: list[dict]) -> list[dict]:
        seen: set[tuple[str, str]] = set()
        result: list[dict] = []
        for threat in threats:
            key = (threat["name"], threat.get("detail", ""))
            if key not in seen:
                seen.add(key)
                result.append(threat)
        return result
