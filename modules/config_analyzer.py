"""Análisis de configuración de seguridad y puntuación del sistema.

Comprueba el estado del firewall, sus reglas, los permisos del directorio de
datos, la política de contraseñas y el almacenamiento de credenciales. Todo es
de solo lectura y funciona igual en Windows, Linux y macOS (los permisos POSIX
se omiten en Windows).
"""

from __future__ import annotations

import os
from pathlib import Path

from modules import storage
from modules.auth import ITERATIONS, MIN_PASSWORD
from modules.firewall import FirewallManager
from modules.network_monitor import SUSPICIOUS_PORTS

WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3}


class ConfigAnalyzer:
    """Comprobaciones de configuración y puntuación global."""

    def _check(
        self, name: str, ok: bool, severity: str, recommendation: str, detail: str = ""
    ) -> dict:
        return {
            "name": name,
            "status": "enabled" if ok else "disabled",
            "severity": severity,
            "recommendation": recommendation,
            "detail": detail,
        }

    def analyze_all(self) -> dict:
        """Ejecuta todas las comprobaciones."""
        firewall = FirewallManager()
        enabled = firewall.is_firewall_enabled()
        rules = firewall.get_rules()

        checks = {
            "firewall": self._check(
                "Firewall activo",
                enabled,
                "high",
                "Habilita el firewall desde el menú Firewall",
            ),
            "firewall_rules": self._check(
                "Reglas de firewall sin puertos sensibles abiertos",
                not any(
                    rule.get("action") == "allow" and rule.get("port") in SUSPICIOUS_PORTS
                    for rule in rules
                ),
                "high",
                "Cierra los puertos sensibles que estén permitidos",
                f"{len(rules)} reglas configuradas",
            ),
            "data_permissions": self._check(
                "Permisos del directorio de datos",
                self._data_dir_is_private(),
                "medium",
                "Restringe el directorio de datos al usuario actual (chmod 700)",
                str(storage.data_dir()),
            ),
            "password_policy": self._check(
                "Política de contraseñas",
                MIN_PASSWORD >= 8,
                "medium",
                "Exige contraseñas de al menos 8 caracteres",
                f"Mínimo actual: {MIN_PASSWORD} caracteres",
            ),
            "credential_storage": self._check(
                "Credenciales con derivación robusta",
                ITERATIONS >= 200_000,
                "critical",
                "Usa PBKDF2 con al menos 200 000 iteraciones",
                f"{ITERATIONS} iteraciones PBKDF2-SHA256",
            ),
            "threats_database": self._check(
                "Base de datos de amenazas disponible",
                True,
                "low",
                "Actualiza la base de datos periódicamente",
                "Firmas integradas disponibles sin conexión",
            ),
        }
        return {"checks": checks, "analyzed_at": storage.utc_now()}

    @staticmethod
    def _data_dir_is_private() -> bool:
        if os.name == "nt":
            return True
        path = Path(storage.data_dir())
        try:
            return (path.stat().st_mode & 0o077) == 0
        except OSError:
            return False

    def get_security_score(self) -> dict:
        """Puntuación de 0 a 100 y recuento de vulnerabilidades."""
        checks = self.analyze_all()["checks"]
        vulnerabilities = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for check in checks.values():
            if check["status"] != "enabled":
                vulnerabilities[check["severity"]] += 1

        penalty = sum(
            WEIGHTS[severity] * count for severity, count in vulnerabilities.items()
        )
        score = max(0, 100 - penalty)

        if score >= 90:
            grade = "A - Excelente"
        elif score >= 80:
            grade = "B - Buena"
        elif score >= 70:
            grade = "C - Aceptable"
        elif score >= 60:
            grade = "D - Mejorable"
        else:
            grade = "F - Crítica"

        return {
            "score": score,
            "grade": grade,
            "vulnerabilities": vulnerabilities,
            "checks": checks,
        }

    def get_recommendations(self) -> list[dict]:
        """Solo las comprobaciones que han fallado."""
        checks = self.analyze_all()["checks"]
        return [
            {
                "check": check["name"],
                "severity": check["severity"],
                "recommendation": check["recommendation"],
            }
            for check in checks.values()
            if check["status"] != "enabled"
        ]

    def generate_report(self) -> dict:
        """Informe completo listo para mostrar o guardar."""
        analysis = self.analyze_all()
        score = self.get_security_score()
        recommendations = self.get_recommendations()

        report = {
            "generated_at": storage.utc_now(),
            "security_score": {
                "score": score["score"],
                "grade": score["grade"],
                "vulnerabilities": score["vulnerabilities"],
            },
            "checks": analysis["checks"],
            "recommendations": recommendations,
            "total_recommendations": len(recommendations),
        }
        storage.write_json("last_report.json", report)
        storage.append_log(
            f"Informe de seguridad generado: {score['score']}/100 ({score['grade']})"
        )
        return report
