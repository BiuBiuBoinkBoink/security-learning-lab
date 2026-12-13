"""
ICS pivot attack vs network segmentation.

    python demo.py

An attacker with a foothold on an office PC tries to reach a water-plant PLC
and push its chlorine setpoint to an unsafe level.

  Part 1  flat network                 -> attacker reaches the PLC, poisons it
  Part 2  segmented network            -> office PC can't reach the OT zone
  Part 3  segmented, attacker in DMZ    -> can READ the PLC but WRITE is denied
                                           at the OT boundary (defense in depth)
"""

from __future__ import annotations

import sys

from network import CORP, DMZ, FLAT_NETWORK, OT, SEGMENTED_NETWORK, Host
from plc import READ, WRITE, Command, WaterPLC


def deliver(firewall, src: Host, plc_host: Host, plc: WaterPLC, cmd: Command):
    """A command only reaches the PLC if the firewall allows that flow."""
    if not firewall.allows(src, plc_host, cmd.service):
        return None, "blocked by firewall"
    return plc.handle(cmd), "delivered"


def attempt(firewall, src: Host, plc_host: Host, plc: WaterPLC):
    poison = Command(WRITE, "chlorine_setpoint_ppm", value=9.0)  # unsafe: > 4.0 ppm
    result, status = deliver(firewall, src, plc_host, plc, poison)
    print(f"  WRITE setpoint=9.0 from {src.name} ({src.zone}): {status}")
    print(f"  PLC setpoint now: {plc.chlorine_setpoint_ppm} ppm  ->  safe={plc.is_safe}")
    return plc.is_safe


def main() -> int:
    plc_host = Host("plc-water-01", OT)

    print("=== Part 1: flat network (office PC can route straight to the PLC) ===\n")
    attacker = Host("hr-laptop-07", CORP)
    plc = WaterPLC()
    p1_safe = attempt(FLAT_NETWORK, attacker, plc_host, plc)
    print()

    print("=== Part 2: segmented network, same attacker on the office PC ===\n")
    plc = WaterPLC()
    p2_safe = attempt(SEGMENTED_NETWORK, attacker, plc_host, plc)
    print()

    print("=== Part 3: segmented, attacker pivoted into the DMZ historian ===\n")
    plc = WaterPLC()
    dmz_attacker = Host("historian-01", DMZ)
    read_result, read_status = deliver(
        SEGMENTED_NETWORK, dmz_attacker, plc_host, plc,
        Command(READ, "chlorine_setpoint_ppm"),
    )
    print(f"  READ setpoint from {dmz_attacker.name} ({dmz_attacker.zone}): "
          f"{read_status} (value={read_result})")
    p3_safe = attempt(SEGMENTED_NETWORK, dmz_attacker, plc_host, plc)
    print("  note: the DMZ may poll the PLC read-only; WRITE never crosses into OT.")
    print()

    ok = (not p1_safe) and p2_safe and p3_safe
    print("=== Summary ===")
    print(f"  flat network -> plant poisoned:        {not p1_safe}")
    print(f"  segmentation blocks office->OT:        {p2_safe}")
    print(f"  read allowed but write denied in DMZ:  {p3_safe}")
    print(f"\nlab assertions hold: {ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
