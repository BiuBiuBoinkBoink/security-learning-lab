"""
A toy segmented network and a firewall policy engine.

Models the Purdue-style zoning used to protect industrial control systems
(ICS): an IT/office zone, a DMZ, and an isolated OT (operational technology)
zone where the controllers live. The whole lab is about one question --
*can this host reach that controller?* -- so the network is just hosts in
zones plus a policy that allows or denies flows between them.

Services are named so the policy can be protocol-aware: `modbus_read` and
`modbus_write` are distinct, which matters for the defense-in-depth layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Purdue model, collapsed to three zones for the lab.
CORP = "CORP"  # Level 4/5: office IT, email, the internet-facing stuff
DMZ = "DMZ"    # Level 3.5: the controlled crossing point (e.g. a historian)
OT = "OT"      # Level 0-2: PLCs, sensors, actuators. Should be isolated.


@dataclass(frozen=True)
class Host:
    name: str
    zone: str


@dataclass(frozen=True)
class Rule:
    src_zone: str
    dst_zone: str
    service: str


@dataclass
class Firewall:
    """default_deny=False is a flat network; True + rules is segmentation."""

    default_deny: bool
    rules: set = field(default_factory=set)

    def allows(self, src: Host, dst: Host, service: str) -> bool:
        if src.zone == dst.zone:
            return True  # intra-zone traffic isn't what we're modeling
        if not self.default_deny:
            return True  # flat network: everything can reach everything
        return Rule(src.zone, dst.zone, service) in self.rules


# A flat network: the office PC can talk straight to a PLC. This is the
# configuration behind many real ICS incidents.
FLAT_NETWORK = Firewall(default_deny=False)

# Segmented: default-deny, with only the flows operations actually needs.
# Note what is NOT here: no CORP -> OT rule at all, and the DMZ may only
# READ from the OT zone, never WRITE to it.
SEGMENTED_NETWORK = Firewall(
    default_deny=True,
    rules={
        Rule(CORP, DMZ, "https"),        # office staff view dashboards
        Rule(DMZ, OT, "modbus_read"),    # historian polls the PLC, read-only
    },
)
