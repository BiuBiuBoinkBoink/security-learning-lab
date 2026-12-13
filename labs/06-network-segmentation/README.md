# Lab 06 — ICS network segmentation (stopping a pivot to a PLC)

**Goal:** show how an attacker with a foothold on an office PC reaches an
industrial controller and sabotages a physical process, then show Purdue-style
network segmentation and a protocol allowlist shutting that path down. All
in-process and deterministic.

```
python demo.py
```

## Why this lab exists

Malaysia's NACSA raised the National Cyber Security Threat Level from **Low to
Medium** (effective 4 Nov 2026) and warned that attacks on **industrial
control systems in healthcare, energy, water supply and supply chain** now
threaten day-to-day services, with the data-centre boom widening the country's
exposure. ICS/OT is where a cyber attack becomes a physical safety problem.

The scenario here is the **2021 Oldsmar, Florida** pattern: an attacker
reaches a water plant's controller and changes a chemical dosing setpoint to a
dangerous level. The lab recreates the *network* conditions that make that
possible — and the ones that don't.

## The core problem: field protocols have no auth

`plc.py` speaks a cut-down Modbus. Like the real thing, it has **no
authentication** — any host that can reach it on the wire can read or write its
registers. You can't bolt auth onto Modbus. So ICS security is about *who can
reach the controller at all*, enforced at the network, not the device.

## What the demo shows

| Part | Network | Attacker at | Result |
|---|---|---|---|
| 1 | **flat** | office PC (CORP) | WRITE delivered → setpoint 9.0 ppm → **unsafe** |
| 2 | **segmented** | office PC (CORP) | no CORP→OT rule → **blocked**, plant safe |
| 3 | **segmented** | DMZ historian | READ allowed, **WRITE denied** at the OT edge |

Part 1 is the flat network behind many real incidents: the office LAN can
route straight to the OT zone. Part 2 adds default-deny segmentation — there is
simply no rule permitting CORP→OT, so the pivot dies at the firewall. Part 3 is
the honest case: assume the attacker gets into the DMZ, which legitimately
talks to the PLC. The historian may **poll read-only**, but `modbus_write`
never crosses into OT, so the attacker can look but not touch.

## The controls (`network.py`)

1. **Zone the network (Purdue model).** CORP / DMZ / OT, default-deny between
   zones. The office network should never have a route to a controller.
2. **Allowlist flows, not just zones.** Permit only what operations need:
   here, DMZ→OT is `modbus_read` only. Make writes to OT a deliberate, narrow
   exception (ideally none from outside OT).
3. **Treat the protocol as the control point.** Since the device can't
   authenticate, the boundary distinguishes read from write and denies the
   dangerous verb.

Defense in depth: segmentation (Part 2) stops the easy path; the read/write
allowlist (Part 3) contains the attacker who gets past the first layer.

## Real-world references

- NACSA threat-level raise and ICS warning, Malaysia (Nov–Dec 2026).
- Oldsmar, FL water-treatment intrusion (2021) — the chemical-setpoint change.
- ISA/IEC 62443 and the Purdue Enterprise Reference Architecture — the zoning model.
- CISA ICS advisories on exposed/unsegmented OT.

## Ties to the rest of the repo

- This is the physical-world counterpart to **Lab 03** (network perimeter of a
  self-hosted service) and **Lab 04** (isolating what an agent can reach): the
  same principle — keep untrusted hosts off the wire and allowlist what crosses
  a boundary — applied to an air-gapped / isolated deployment, which is the
  strongest control for the on-prem systems PrivaSi builds.

## What I'd explore next

- Add Level 1/2 hosts (sensors, HMI) and a multi-hop pivot to show lateral
  movement within OT once an attacker is inside the zone.
- Model a unidirectional gateway (data diode) for the historian feed and show
  why it makes the Part 3 write physically impossible, not just policy-denied.
