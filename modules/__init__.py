"""Módulos del Antivirus Profesional.

Cada módulo es independiente y usa solo la biblioteca estándar. El estado se
guarda en JSON dentro del directorio de datos (ver ``storage.data_dir``), de
modo que el programa no necesita una base de datos externa.
"""

__all__ = [
    "auth",
    "config_analyzer",
    "database",
    "firewall",
    "intrusion_prevention",
    "network_monitor",
    "ransomware_detector",
    "scanner",
    "storage",
]
