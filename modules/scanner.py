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
import os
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
MAX_REPORTED_DIRECTORIES = 20

STATUS_SCANNED = "scanned"
STATUS_PARTIAL = "partial"
STATUS_SKIPPED = "skipped"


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
        """Analiza un archivo y devuelve amenazas y cobertura del análisis.

        ``status`` vale ``scanned`` (revisado por completo), ``partial`` (solo
        se leyó el inicio del contenido) o ``skipped`` (no se pudo revisar).
        Un archivo omitido nunca se informa como seguro: ``is_safe`` solo es
        cierto cuando el análisis cubrió el archivo entero y no hubo hallazgos.
        """
        path = Path(path)
        level = level if level in {"quick", "slow", "deep"} else "quick"
        threats: list[dict] = []
        scanned_at = storage.utc_now()

        try:
            if path.is_dir():
                raise IsADirectoryError("La ruta es un directorio")
            size = path.stat().st_size
        except OSError as error:
            return {
                "file": str(path),
                "size": 0,
                "is_safe": False,
                "status": STATUS_SKIPPED,
                "skipped_reason": "unreadable",
                "bytes_scanned": 0,
                "threats_found": [],
                "error": f"No se pudo leer el archivo: {error}",
                "level": level,
                "scanned_at": scanned_at,
            }

        # El nombre se revisa siempre: no requiere leer el contenido.
        self._check_name(path, threats)

        status = STATUS_SCANNED
        skipped_reason = None
        bytes_scanned = 0
        error_message = None

        if size > MAX_FILE_BYTES:
            status = STATUS_SKIPPED
            skipped_reason = "too_large"
            error_message = (
                f"El archivo supera el límite de {MAX_FILE_BYTES} bytes: "
                "su contenido no se revisó"
            )
        else:
            data = self._read(path, MAX_CONTENT_BYTES)
            if data is None:
                status = STATUS_SKIPPED
                skipped_reason = "unreadable"
                error_message = "No se pudo abrir el archivo para leer su contenido"
            else:
                bytes_scanned = len(data)
                if size > MAX_CONTENT_BYTES:
                    status = STATUS_PARTIAL
                    skipped_reason = "content_truncated"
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

        result = {
            "file": str(path),
            "size": size,
            "is_safe": status == STATUS_SCANNED and not unique,
            "status": status,
            "skipped_reason": skipped_reason,
            "bytes_scanned": bytes_scanned,
            "threats_found": unique,
            "level": level,
            "scanned_at": scanned_at,
        }
        if error_message:
            result["error"] = error_message
        return result

    def scan_directory(
        self, path: str | Path, level: str = "quick", recursive: bool = True
    ) -> dict:
        """Recorre un directorio y resume los hallazgos y lo que no se revisó."""
        root = Path(path)
        level = level if level in {"quick", "slow", "deep"} else "quick"
        scanned_at = storage.utc_now()
        files_found = 0
        files_scanned = 0
        partial_files = 0
        skipped_files = 0
        skipped_reasons: dict[str, int] = {}
        unreadable_directories: list[str] = []
        threats: list[dict] = []
        errors = 0

        if not root.is_dir():
            return {
                "directory": str(root),
                "files_found": 0,
                "files_scanned": 0,
                "partial_files": 0,
                "skipped_files": 0,
                "skipped_reasons": {},
                "skipped_directories": 0,
                "unreadable_directories": [],
                "is_safe": False,
                "threats_found": 0,
                "threats": [],
                "errors": 1,
                "error": "La ruta no es un directorio",
                "level": level,
                "scanned_at": scanned_at,
            }

        def collect_directory_error(error: OSError) -> None:
            unreadable_directories.append(str(getattr(error, "filename", None) or "?"))

        for candidate in self._walk(root, recursive, collect_directory_error):
            files_found += 1
            result = self.scan_file(candidate, level)
            status = result.get("status", STATUS_SCANNED)
            if status == STATUS_SKIPPED:
                skipped_files += 1
                reason = result.get("skipped_reason") or "unreadable"
                skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1
                if reason == "unreadable":
                    errors += 1
            else:
                files_scanned += 1
                if status == STATUS_PARTIAL:
                    partial_files += 1
            for threat in result.get("threats_found", []):
                threats.append(
                    {**threat, "file": str(candidate), "scan_status": status}
                )

        storage.append_log(
            f"Escaneo {level} de {root}: {files_scanned} archivos revisados, "
            f"{partial_files} parciales, {skipped_files} omitidos, "
            f"{len(threats)} amenazas"
        )
        return {
            "directory": str(root),
            "files_found": files_found,
            "files_scanned": files_scanned,
            "partial_files": partial_files,
            "skipped_files": skipped_files,
            "skipped_reasons": skipped_reasons,
            "skipped_directories": len(unreadable_directories),
            "unreadable_directories": unreadable_directories[:MAX_REPORTED_DIRECTORIES],
            "is_safe": (
                not threats
                and skipped_files == 0
                and partial_files == 0
                and not unreadable_directories
            ),
            "threats_found": len(threats),
            "threats": threats,
            "errors": errors,
            "level": level,
            "scanned_at": scanned_at,
        }

    # -- utilidades -----------------------------------------------------
    @staticmethod
    def _walk(root: Path, recursive: bool, on_error=None):
        """Recorre archivos sin seguir enlaces simbólicos.

        Los directorios ilegibles se entregan a ``on_error`` en vez de
        ignorarse: un directorio que no se pudo abrir no puede contar como
        revisado, y con ``rglob`` desaparecía del resumen sin avisar.
        """

        def handle(error: OSError) -> None:
            if on_error is not None:
                on_error(error)

        if not recursive:
            try:
                entries = sorted(root.glob("*"))
            except OSError as error:
                handle(error)
                return
            for candidate in entries:
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                yield candidate
            return

        for dirpath, dirnames, filenames in os.walk(root, onerror=handle):
            dirnames[:] = sorted(
                name for name in dirnames if name.lower() not in SKIP_DIRECTORIES
            )
            for name in sorted(filenames):
                candidate = Path(dirpath) / name
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                yield candidate

    @staticmethod
    def _read(path: Path, limit: int) -> bytes | None:
        """Lee como mucho ``limit`` bytes; ``None`` si el archivo no se pudo abrir."""
        try:
            with path.open("rb") as handle:
                return handle.read(limit)
        except OSError:
            return None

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
