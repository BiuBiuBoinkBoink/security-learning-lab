"""
A toy PLC for a water-treatment plant, speaking a cut-down Modbus.

The security point: field protocols like Modbus have **no authentication**.
Any host that can reach the controller on the wire can read or write its
registers. You cannot bolt auth onto Modbus; you keep untrusted hosts off
the wire (segmentation) and allowlist which operations may cross a boundary.

The dangerous write here mirrors the 2021 Oldsmar, Florida incident, where an
attacker changed a water plant's sodium-hydroxide setpoint to a harmful level.
"""

from __future__ import annotations

from dataclasses import dataclass

READ = "modbus_read"
WRITE = "modbus_write"

# Safe operating range for the chlorine dosing setpoint (ppm).
SAFE_MAX_PPM = 4.0


@dataclass
class Command:
    op: str                 # READ or WRITE
    register: str           # e.g. "chlorine_setpoint_ppm"
    value: float | None = None

    @property
    def service(self) -> str:
        return self.op       # already the service name the firewall checks


@dataclass
class WaterPLC:
    name: str = "plc-water-01"
    chlorine_setpoint_ppm: float = 2.0

    def handle(self, cmd: Command) -> float:
        """Process a command that already reached the PLC. No auth exists."""
        if cmd.op == READ:
            return getattr(self, cmd.register)
        if cmd.op == WRITE:
            setattr(self, cmd.register, cmd.value)
            return cmd.value
        raise ValueError(f"unknown op: {cmd.op}")

    @property
    def is_safe(self) -> bool:
        return self.chlorine_setpoint_ppm <= SAFE_MAX_PPM
