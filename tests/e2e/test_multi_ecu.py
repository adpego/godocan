"""Several ECUs on the same bus (`ecus` in multi_ecu.yaml): each ECU has its
own identifiers, state and ISO-TP parameters, and functional requests reach
every ECU, which answer in parallel."""

import time

import pytest

from conftest import INTERFACE, RawCAN, isotp_socket
from conftest import tester_address as isotp_address

FUNC = 0x7DF
ENGINE, GEARBOX, ABS = (0x7E0, 0x7E8), (0x7E1, 0x7E9), (0x7E2, 0x7EA)
ECUS = {ENGINE: b"ENGINE-SERIAL-0001", GEARBOX: b"GEARBOX-SERIAL-0002", ABS: b"ABS-SERIAL-0003"}


@pytest.fixture
def ecus(start_server):
    """Starts the 3 ECUs and returns a kernel ISO-TP socket per ECU."""
    start_server(config_file="multi_ecu.yaml")
    socks = {}
    for req, resp in ECUS:
        s = isotp_socket(timeout=2.0)
        s.bind(INTERFACE, address=isotp_address(rxid=resp, txid=req))
        socks[(req, resp)] = s
    yield socks
    for s in socks.values():
        s.close()


@pytest.fixture
def bus():
    s = RawCAN()
    yield s
    s.close()


def request(sock, data):
    sock.send(bytes(data))
    return sock.recv()


def test_each_ecu_answers_on_its_own_ids(ecus):
    for ecu, serial in ECUS.items():
        # 21-byte segmented responses
        assert request(ecus[ecu], [0x22, 0xF1, 0x8C]) == b"\x62\xF1\x8C" + serial
    assert request(ecus[ENGINE], [0x22, 0xF1, 0x90]) == b"\x62\xF1\x90" + b"WBA12345678901234"
    assert request(ecus[GEARBOX], [0x22, 0xF1, 0x90]) == b"\x7F\x22\x31"


def test_each_ecu_has_its_own_services_and_state(ecus):
    assert request(ecus[ENGINE], [0x10, 0x03])[:2] == b"\x50\x03"
    assert request(ecus[GEARBOX], [0x10, 0x03]) == b"\x7F\x10\x11"
    # Segmented write to the gearbox only.
    value = b"WORKSHOP-CODING-42"
    assert request(ecus[GEARBOX], b"\x2E\x01\x01" + value) == b"\x6E\x01\x01"
    assert request(ecus[GEARBOX], [0x22, 0x01, 0x01]) == b"\x62\x01\x01" + value
    assert request(ecus[ENGINE], [0x22, 0x01, 0x01]) == b"\x7F\x22\x31"


def test_functional_request_reaches_every_ecu(ecus, bus):
    bus.send(FUNC, b"\x02\x3E\x00".ljust(8, b"\xCC"))
    got = {}
    for _ in ECUS:
        f = bus.recv(timeout=1.0)
        while f is not None and f["id"] not in (ENGINE[1], GEARBOX[1], ABS[1]):
            f = bus.recv(timeout=1.0)
        assert f is not None, f"responses so far: {got}"
        got[f["id"]] = f["data"]
    assert got == {resp: b"\x02\x7E\x00".ljust(8, b"\xCC") for _, resp in ECUS}


def test_functional_segmented_responses_in_parallel(ecus, bus):
    # Every ECU answers with a multi-frame response at the same time; the
    # kernel ISO-TP sockets handle the flow control of each one.
    for _ in range(20):
        bus.send(FUNC, b"\x03\x22\xF1\x8C".ljust(8, b"\xCC"))
        for ecu, serial in ECUS.items():
            assert ecus[ecu].recv() == b"\x62\xF1\x8C" + serial


def test_per_ecu_isotp_parameters(bus, ecus):
    # First frame of a 20-byte request: the flow control shows each ECU's
    # own block size and STmin.
    first = bytes([0x10, 0x14, 0x2E, 0x01, 0x01, 0x41, 0x42, 0x43])
    bus.send(GEARBOX[0], first)
    fc = bus.recv(GEARBOX[1])
    assert fc["data"][:3] == b"\x30\x02\x05", fc["data"].hex()
    bus.send(ENGINE[0], first)
    fc = bus.recv(ENGINE[1])
    assert fc["data"][:3] == b"\x30\x00\x00", fc["data"].hex()


def test_slow_ecu_does_not_block_the_others(ecus, bus):
    start = time.monotonic()
    bus.send(FUNC, b"\x04\x31\x01\x04\x00".ljust(8, b"\xCC"))
    assert ecus[ENGINE].recv() == b"\x71\x01\x04\x00\x01"
    assert ecus[GEARBOX].recv() == b"\x71\x01\x04\x00\x02"
    fast = time.monotonic() - start
    assert ecus[ABS].recv() == b"\x7F\x31\x78"
    while (resp := ecus[ABS].recv()) == b"\x7F\x31\x78":
        pass
    assert resp == b"\x71\x01\x04\x00\x03"
    slow = time.monotonic() - start
    assert fast < 0.1, f"the other ECUs waited {fast * 1000:.0f} ms"
    assert slow > 0.25, f"the ABS answered after {slow * 1000:.0f} ms"
