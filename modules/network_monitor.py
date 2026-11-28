"""Monitor de red: registro de conexiones, análisis y detección de exfiltración.

Trabaja sobre un registro local de conexiones (reales o simuladas). No captura
paquetes ni abre sockets: clasifica lo que se le entrega, de modo que el módulo
funciona igual en Windows, Linux y macOS sin privilegios.
"""

from __future__ import annotations

import ipaddress
from collections import Counter

from modules import storage

SUSPICIOUS_PORTS = {
    21, 23, 25, 135, 139, 445, 1433, 1521, 3306, 3389, 4444, 5900, 6667, 31337,
}

MAX_CONNECTIONS = 2000
EXFIL_CONNECTIONS = 10
EXFIL_CONNECTIONS_CRITICAL = 50


def _is_public(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_global


def _is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


class NetworkMonitor:
    """Registro y análisis de conexiones."""

    def _connections(self) -> list[dict]:
        connections = storage.read_json("network.json", [])
        return connections if isinstance(connections, list) else []

    def log_connection(
        self,
        source_ip: str,
        dest_ip: str,
        port: int,
        protocol: str = "TCP",
        process: str = "",
    ) -> dict:
        """Añade una conexión al registro."""
        source_ip = (source_ip or "").strip()
        dest_ip = (dest_ip or "").strip()
        protocol = (protocol or "TCP").strip().upper()

        if not source_ip or not dest_ip:
            return {"success": False, "message": "Las IP de origen y destino son obligatorias"}
        if not isinstance(port, int) or not 1 <= port <= 65535:
            return {"success": False, "message": "El puerto debe estar entre 1 y 65535"}
        if protocol not in {"TCP", "UDP"}:
            return {"success": False, "message": "Protocolo inválido: usa TCP o UDP"}

        connections = self._connections()
        connections.append(
            {
                "source_ip": source_ip,
                "dest_ip": dest_ip,
                "port": port,
                "protocol": protocol,
                "process": (process or "").strip()[:80],
                "timestamp": storage.utc_now(),
            }
        )
        storage.write_json("network.json", connections[-MAX_CONNECTIONS:])
        storage.append_log(f"Conexión registrada: {source_ip} -> {dest_ip}:{port}/{protocol}")
        return {"success": True, "message": "Conexión registrada"}

    def get_active_connections(self) -> list[dict]:
        """Conexiones registradas, de la más reciente a la más antigua."""
        return list(reversed(self._connections()))[:50]

    def analyze_traffic(self) -> dict:
        """Resumen con IPs, puertos y anomalías detectadas."""
        connections = self._connections()
        suspicious_ports = sorted(
            {conn["port"] for conn in connections if conn.get("port") in SUSPICIOUS_PORTS}
        )
        suspicious_ips = sorted(
            {
                conn.get("dest_ip", "")
                for conn in connections
                if conn.get("port") in SUSPICIOUS_PORTS and conn.get("dest_ip")
            }
        )
        invalid_ips = sorted(
            {
                ip
                for conn in connections
                for ip in (conn.get("source_ip", ""), conn.get("dest_ip", ""))
                if ip and not _is_valid_ip(ip)
            }
        )

        anomalies: list[str] = []
        if suspicious_ports:
            anomalies.append(
                f"Puertos sensibles contactados: {', '.join(map(str, suspicious_ports))}"
            )
        if invalid_ips:
            anomalies.append(f"Direcciones IP inválidas: {', '.join(invalid_ips)}")

        per_destination = Counter(conn.get("dest_ip", "") for conn in connections)
        noisy = [
            f"{ip} ({count} conexiones)"
            for ip, count in per_destination.items()
            if ip and count >= EXFIL_CONNECTIONS
        ]
        if noisy:
            anomalies.append(f"Destinos con tráfico repetido: {', '.join(noisy)}")

        return {
            "total_connections": len(connections),
            "suspicious_ips": suspicious_ips,
            "suspicious_ports": suspicious_ports,
            "anomalies": anomalies,
        }

    def detect_exfiltration(self) -> list[dict]:
        """Destinos públicos que reciben muchas conexiones."""
        connections = self._connections()
        per_destination = Counter(
            conn.get("dest_ip", "")
            for conn in connections
            if _is_public(conn.get("dest_ip", ""))
        )

        alerts: list[dict] = []
        for destination, count in per_destination.items():
            if count < EXFIL_CONNECTIONS:
                continue
            severity = "critical" if count >= EXFIL_CONNECTIONS_CRITICAL else "high"
            alerts.append(
                {
                    "type": "Posible exfiltración de datos",
                    "destination": destination,
                    "connection_count": count,
                    "severity": severity,
                }
            )
        return sorted(alerts, key=lambda alert: alert["connection_count"], reverse=True)

    def get_network_statistics(self) -> dict:
        """Totales, protocolos y destinos/puertos más usados."""
        connections = self._connections()
        ports = Counter(conn.get("port") for conn in connections)
        destinations = Counter(conn.get("dest_ip", "") for conn in connections)
        protocols = sorted({conn.get("protocol", "TCP") for conn in connections})

        return {
            "total_connections": len(connections),
            "unique_destinations": len([ip for ip in destinations if ip]),
            "protocols_used": protocols or ["TCP"],
            "top_ports": ports.most_common(5),
            "top_destinations": destinations.most_common(5),
        }
