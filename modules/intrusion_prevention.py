"""Sistema de prevención de intrusiones (IPS) sobre el registro de conexiones.

Reglas:

* Escaneo de puertos: un mismo origen toca 8 o más puertos distintos.
* Fuerza bruta: 5 o más conexiones al mismo puerto de administración (22/3389).
* Puerto sensible: contacto con puertos asociados a malware o servicios viejos.
* IP inválida: origen que no es una dirección IP.

Cada detección se guarda y los escaneos de puertos bloquean el origen de forma
automática, dejando el bloqueo visible y reversible desde el menú.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict

from modules import storage
from modules.network_monitor import SUSPICIOUS_PORTS

ADMIN_PORTS = {22, 3389}
SCAN_DISTINCT_PORTS = 8
BRUTE_FORCE_ATTEMPTS = 5
MAX_EVENTS = 1000


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class IntrusionPrevention:
    """Detección, registro y bloqueo de intentos de intrusión."""

    def _events(self) -> list[dict]:
        events = storage.read_json("ips_events.json", [])
        return events if isinstance(events, list) else []

    def _blocked(self) -> dict:
        blocked = storage.read_json("ips_blocked.json", {})
        return blocked if isinstance(blocked, dict) else {}

    def scan(self) -> list[dict]:
        """Analiza el registro de red y guarda las detecciones nuevas."""
        connections = storage.read_json("network.json", [])
        if not isinstance(connections, list):
            return []

        events = self._events()
        known = {(event.get("type"), event.get("ip")) for event in events}
        new_events: list[dict] = []

        ports_by_source: dict[str, set[int]] = defaultdict(set)
        admin_hits: Counter[str] = Counter()

        for conn in connections:
            source = conn.get("source_ip", "")
            port = conn.get("port")

            if source and not _valid_ip(source):
                self._add(new_events, known, "IP de origen inválida", source, "medium", "registrada")
                continue
            if not isinstance(port, int):
                continue

            ports_by_source[source].add(port)
            if port in ADMIN_PORTS:
                admin_hits[source] += 1
            if port in SUSPICIOUS_PORTS:
                self._add(
                    new_events, known,
                    "Contacto con puerto sensible", source, "medium",
                    f"puerto {port}",
                )

        for source, ports in ports_by_source.items():
            if len(ports) >= SCAN_DISTINCT_PORTS:
                self._add(
                    new_events, known,
                    "Escaneo de puertos", source, "critical",
                    f"{len(ports)} puertos distintos",
                )
                self.block_ip(source, "Escaneo de puertos detectado")

        for source, count in admin_hits.items():
            if count >= BRUTE_FORCE_ATTEMPTS:
                self._add(
                    new_events, known,
                    "Posible fuerza bruta", source, "high",
                    f"{count} intentos en puertos de administración",
                )

        if new_events:
            storage.write_json("ips_events.json", (events + new_events)[-MAX_EVENTS:])
            for event in new_events:
                storage.append_log(
                    f"IPS: {event['type']} desde {event['ip']} ({event['severity']})",
                    "warning",
                )
        return new_events

    @staticmethod
    def _add(
        bucket: list[dict],
        known: set[tuple],
        event_type: str,
        ip: str,
        severity: str,
        action: str,
    ) -> None:
        key = (event_type, ip)
        if key in known or not ip:
            return
        known.add(key)
        bucket.append(
            {
                "type": event_type,
                "ip": ip,
                "severity": severity,
                "action": action,
                "timestamp": storage.utc_now(),
            }
        )

    def get_intrusion_logs(self, limit: int = 20) -> list[dict]:
        """Detecciones registradas (analiza antes el tráfico actual)."""
        self.scan()
        events = self._events()
        return events[-limit:] if limit else events

    def get_blocked_ips(self) -> list[dict]:
        blocked = self._blocked()
        result = [
            {"ip": ip, "reason": data.get("reason", ""), "blocked_at": data.get("blocked_at", "")}
            for ip, data in blocked.items()
            if isinstance(data, dict)
        ]
        return sorted(result, key=lambda item: item["blocked_at"], reverse=True)

    def block_ip(self, ip: str, reason: str = "") -> dict:
        ip = (ip or "").strip()
        if not _valid_ip(ip):
            return {"success": False, "message": f"'{ip}' no es una dirección IP válida"}

        blocked = self._blocked()
        if ip in blocked:
            return {"success": True, "message": f"La IP {ip} ya estaba bloqueada"}

        blocked[ip] = {
            "reason": (reason or "Bloqueo manual").strip()[:120],
            "blocked_at": storage.utc_now(),
        }
        storage.write_json("ips_blocked.json", blocked)
        storage.append_log(f"IP bloqueada: {ip} ({blocked[ip]['reason']})", "warning")
        return {"success": True, "message": f"IP {ip} bloqueada"}

    def unblock_ip(self, ip: str) -> dict:
        ip = (ip or "").strip()
        blocked = self._blocked()
        if ip not in blocked:
            return {"success": False, "message": f"La IP {ip} no está bloqueada"}

        del blocked[ip]
        storage.write_json("ips_blocked.json", blocked)
        storage.append_log(f"IP desbloqueada: {ip}")
        return {"success": True, "message": f"IP {ip} desbloqueada"}

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked()

    def get_statistics(self) -> dict:
        events = self.get_intrusion_logs(limit=0)
        attack_types = Counter(event.get("type", "desconocido") for event in events)
        return {
            "total_attacks_detected": len(events),
            "blocked_ips": len(self._blocked()),
            "attack_types": dict(attack_types),
        }
