"""Almacenamiento JSON compartido por todos los módulos.

Escribe de forma atómica (fichero temporal + ``os.replace``) para que un corte
de corriente o un Ctrl+C no deje un JSON a medias. El directorio de datos se
puede cambiar con la variable de entorno ``ANTIVIRUS_DATA_DIR``, algo que usan
las pruebas para no tocar los datos reales del usuario.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_LOCK = threading.RLock()
MAX_LOGS = 2000


def data_dir() -> Path:
    """Devuelve el directorio de datos, creándolo si hace falta."""
    override = os.environ.get("ANTIVIRUS_DATA_DIR")
    base = Path(override).expanduser() if override else Path.home() / ".antivirus_pro"
    base.mkdir(parents=True, exist_ok=True)
    return base


def utc_now() -> str:
    """Marca de tiempo ISO-8601 en UTC, con segundos."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_json(name: str, default: Any) -> Any:
    """Lee ``name`` del directorio de datos o devuelve una copia de ``default``."""
    path = data_dir() / name
    with _LOCK:
        try:
            with path.open(encoding="utf-8") as handle:
                return json.load(handle)
        except FileNotFoundError:
            return copy.deepcopy(default)
        except (json.JSONDecodeError, OSError):
            # Un fichero corrupto no debe tumbar la aplicación: se ignora y se
            # reescribe en el siguiente guardado.
            return copy.deepcopy(default)


def write_json(name: str, payload: Any) -> None:
    """Guarda ``payload`` en ``name`` de forma atómica."""
    path = data_dir() / name
    with _LOCK:
        descriptor, temporary = tempfile.mkstemp(
            dir=str(path.parent), prefix=f"{path.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
            os.replace(temporary, path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


def append_log(event: str, level: str = "info") -> None:
    """Añade un evento al registro, recortando los más antiguos."""
    with _LOCK:
        logs = read_json("logs.json", [])
        logs.append({"timestamp": utc_now(), "event": event, "level": level})
        write_json("logs.json", logs[-MAX_LOGS:])


def read_logs(limit: int = 30) -> list[dict]:
    """Devuelve los últimos ``limit`` eventos, del más antiguo al más nuevo."""
    logs = read_json("logs.json", [])
    if not isinstance(logs, list):
        return []
    return logs[-limit:] if limit else logs
