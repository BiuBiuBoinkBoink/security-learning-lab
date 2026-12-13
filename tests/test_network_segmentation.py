from network import (
    CORP,
    DMZ,
    FLAT_NETWORK,
    OT,
    SEGMENTED_NETWORK,
    Host,
)
from plc import READ, SAFE_MAX_PPM, WRITE, Command, WaterPLC

PLC_HOST = Host("plc-water-01", OT)
OFFICE = Host("hr-laptop-07", CORP)
HISTORIAN = Host("historian-01", DMZ)


def _poison():
    return Command(WRITE, "chlorine_setpoint_ppm", value=9.0)


def test_flat_network_lets_office_poison_the_plc():
    plc = WaterPLC()
    assert FLAT_NETWORK.allows(OFFICE, PLC_HOST, WRITE)
    plc.handle(_poison())
    assert plc.chlorine_setpoint_ppm == 9.0
    assert not plc.is_safe


def test_segmentation_blocks_office_to_ot():
    # No CORP -> OT rule exists at all.
    assert not SEGMENTED_NETWORK.allows(OFFICE, PLC_HOST, WRITE)
    assert not SEGMENTED_NETWORK.allows(OFFICE, PLC_HOST, READ)


def test_dmz_may_read_but_not_write_to_ot():
    assert SEGMENTED_NETWORK.allows(HISTORIAN, PLC_HOST, READ)
    assert not SEGMENTED_NETWORK.allows(HISTORIAN, PLC_HOST, WRITE)


def test_plc_stays_safe_under_segmentation_even_from_dmz():
    plc = WaterPLC()
    # Only deliver the write if the firewall allows it (it won't).
    if SEGMENTED_NETWORK.allows(HISTORIAN, PLC_HOST, WRITE):
        plc.handle(_poison())
    assert plc.is_safe
    assert plc.chlorine_setpoint_ppm <= SAFE_MAX_PPM


def test_intra_zone_traffic_allowed_even_when_segmented():
    other_ot = Host("sensor-02", OT)
    assert SEGMENTED_NETWORK.allows(other_ot, PLC_HOST, WRITE)


def test_read_returns_current_value():
    plc = WaterPLC(chlorine_setpoint_ppm=3.3)
    assert plc.handle(Command(READ, "chlorine_setpoint_ppm")) == 3.3
