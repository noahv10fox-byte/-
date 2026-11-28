"""Firewall de reglas simulado.

Gestiona una lista de reglas (entrante/saliente, TCP/UDP, puerto y acción) y un
interruptor de encendido. No modifica el firewall del sistema operativo: es una
capa de política que el resto del programa consulta antes de permitir tráfico.
"""

from __future__ import annotations

from modules import storage

DEFAULT_RULES: list[dict] = [
    {
        "type": "inbound",
        "protocol": "TCP",
        "port": 23,
        "action": "block",
        "reason": "Telnet sin cifrar",
    },
    {
        "type": "inbound",
        "protocol": "TCP",
        "port": 445,
        "action": "block",
        "reason": "SMB expuesto a la red",
    },
    {
        "type": "inbound",
        "protocol": "TCP",
        "port": 3389,
        "action": "block",
        "reason": "Escritorio remoto expuesto",
    },
    {
        "type": "inbound",
        "protocol": "TCP",
        "port": 21,
        "action": "block",
        "reason": "FTP sin cifrar",
    },
]

VALID_TYPES = {"inbound", "outbound"}
VALID_PROTOCOLS = {"TCP", "UDP"}
VALID_ACTIONS = {"allow", "block"}


class FirewallManager:
    """Reglas persistentes y estado del firewall."""

    def _state(self) -> dict:
        state = storage.read_json("firewall.json", {})
        if not isinstance(state, dict):
            state = {}
        if not isinstance(state.get("rules"), list):
            state["rules"] = [dict(rule) for rule in DEFAULT_RULES]
        else:
            # A hand-edited firewall.json must not crash rule lookups.
            state["rules"] = [rule for rule in state["rules"] if isinstance(rule, dict)]
        if not isinstance(state.get("enabled"), bool):
            state["enabled"] = True
        return state

    def _save(self, state: dict) -> None:
        storage.write_json("firewall.json", state)

    def get_rules(self) -> list[dict]:
        """Reglas actuales, ordenadas por tipo y puerto."""
        rules = self._state()["rules"]
        return sorted(rules, key=lambda rule: (rule.get("type", ""), rule.get("port", 0)))

    def add_rule(
        self, rule_type: str, protocol: str, port: int, action: str, reason: str = ""
    ) -> dict:
        rule_type = (rule_type or "").strip().lower()
        protocol = (protocol or "").strip().upper()
        action = (action or "").strip().lower()

        if rule_type not in VALID_TYPES:
            return {"success": False, "message": "Tipo inválido: usa inbound o outbound"}
        if protocol not in VALID_PROTOCOLS:
            return {"success": False, "message": "Protocolo inválido: usa TCP o UDP"}
        if action not in VALID_ACTIONS:
            return {"success": False, "message": "Acción inválida: usa allow o block"}
        if not isinstance(port, int) or not 1 <= port <= 65535:
            return {"success": False, "message": "El puerto debe estar entre 1 y 65535"}

        state = self._state()
        for rule in state["rules"]:
            if (
                rule.get("type") == rule_type
                and rule.get("protocol") == protocol
                and rule.get("port") == port
            ):
                return {
                    "success": False,
                    "message": f"Ya existe una regla {rule_type} {protocol}/{port}",
                }

        state["rules"].append(
            {
                "type": rule_type,
                "protocol": protocol,
                "port": port,
                "action": action,
                "reason": (reason or "Sin motivo indicado").strip()[:120],
            }
        )
        self._save(state)
        storage.append_log(f"Regla de firewall añadida: {rule_type} {protocol}/{port} {action}")
        return {"success": True, "message": f"Regla {rule_type} {protocol}/{port} añadida"}

    def remove_rule(self, port: int, rule_type: str) -> dict:
        rule_type = (rule_type or "").strip().lower()
        if not isinstance(port, int) or not 1 <= port <= 65535:
            return {"success": False, "message": "El puerto debe estar entre 1 y 65535"}
        state = self._state()
        remaining = [
            rule
            for rule in state["rules"]
            if not (rule.get("port") == port and rule.get("type") == rule_type)
        ]
        if len(remaining) == len(state["rules"]):
            return {"success": False, "message": f"No hay reglas {rule_type} para el puerto {port}"}

        state["rules"] = remaining
        self._save(state)
        storage.append_log(f"Regla de firewall eliminada: {rule_type}/{port}")
        return {"success": True, "message": f"Regla {rule_type}/{port} eliminada"}

    def is_firewall_enabled(self) -> bool:
        return bool(self._state()["enabled"])

    def enable_firewall(self) -> dict:
        state = self._state()
        state["enabled"] = True
        self._save(state)
        storage.append_log("Firewall habilitado")
        return {"success": True, "message": "Firewall habilitado"}

    def disable_firewall(self) -> dict:
        state = self._state()
        state["enabled"] = False
        self._save(state)
        storage.append_log("Firewall deshabilitado", "warning")
        return {"success": True, "message": "Firewall deshabilitado"}

    def is_allowed(self, rule_type: str, port: int, protocol: str = "TCP") -> bool:
        """Consulta la política para un tráfico concreto."""
        if not self.is_firewall_enabled():
            return True
        for rule in self.get_rules():
            if (
                rule.get("type") == rule_type
                and rule.get("port") == port
                and rule.get("protocol") == protocol.upper()
            ):
                return rule.get("action") == "allow"
        return True
