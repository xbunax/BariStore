"""Vision Pro: Settings › General › Remote Devices advertises the manual pairing service.
Only ask this device, never browse the LAN or dial an address from an advertisement.
"""

import socket
import struct
import time

from ..device import rppairing, session
from . import flow, mdns, netinfo

MANUAL = "_remotepairing-manual-pairing._tcp.local"


def addresses(info):
    wifi = info["wifi"]
    if wifi:
        yield wifi["addr"]
        if info["v6"] and wifi["ifindex"]:
            yield f'{info["v6"]}%{wifi["ifindex"]}'


def local_port(address):
    """A connected UDP socket accepts only the local responder's replies, including a separate SRV answer."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.bind((address, 0))
            sock.connect((address, mdns.PORT))
            sock.send(mdns.question(MANUAL, mdns.PTR))
            return _answer(sock, time.monotonic() + 1)
    except OSError:
        return None


def _answer(sock, deadline):
    instances, ports = set(), {}
    while (left := deadline - time.monotonic()) > 0:
        sock.settimeout(left)
        try:
            flags, _, records = mdns.parse(sock.recv(9000))
        except (struct.error, IndexError, UnicodeDecodeError):
            continue
        if not flags & 0x8000:
            continue
        missing = set()
        for _, owner, kind, cls, ttl, data, target in records:
            if not ttl or cls & 0x7fff != 1:
                continue
            owner = owner.lower()
            if kind == mdns.PTR and owner == MANUAL and target and target.lower().endswith("." + MANUAL):
                if target.lower() not in instances:
                    missing.add(target.lower())
                    instances.add(target.lower())
            elif kind == mdns.SRV and owner.endswith("." + MANUAL) and len(data) >= 7:
                ports[owner] = int.from_bytes(data[4:6], "big")
        for instance in instances:
            if ports.get(instance):
                return ports[instance]
        for instance in missing:
            sock.send(mdns.question(instance, mdns.SRV))
    return None


OPEN = "Keep Settings › General › Remote Devices open beside BariStore."
NO_SERVICE = "No pairing service found on this device."
FAILED = "Could not pair with this device. Reopen Remote Devices and try again."
NOT_SAVED = "Could not verify the connection. The pairing was not saved."


def _find(app):
    app.step(OPEN)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        app.check_cancel()
        info = netinfo.discover()
        if not info["wifi"]:
            raise flow.Failed(session.NO_WIFI)
        for address in addresses(info):
            app.check_cancel()
            port = local_port(address)
            if port:
                return address, port
        app.cancelled.wait(0.5)
    raise flow.Failed(NO_SERVICE + " " + OPEN)


def pair(app):
    """Settings shows the PIN. The new record stays in memory until App verifies the normal tunnel."""
    def pin(_name):
        code = app.ask("pin", "Pairing code", "Enter the code shown in Remote Devices.")
        if code is None:
            raise flow.Failed(flow.CANCELLED)
        code = "".join(code.split())
        if not code.isascii() or not code.isdigit():
            raise flow.Failed("Wrong code")
        app.step("Pairing")
        return code

    for attempt in range(flow.TRIES):
        address, port = _find(app)
        app.step("Pairing")
        try:
            try:
                return rppairing.Control.pair(address, port, flow.DISPLAY_NAME, pin)
            except rppairing.Refused:
                # Some system listeners accept connections only through the loopback VPN.
                app.check_cancel()
                return rppairing.Control.pair(session.LOOPBACK, port, flow.DISPLAY_NAME, pin)
        except rppairing.WrongPin:
            if attempt + 1 == flow.TRIES:
                break
            if app.ask("choice", "Wrong code", OPEN, ["Try again", "Cancel"]) != "Try again":
                raise flow.Failed(flow.CANCELLED) from None
        except (rppairing.VerifyError, OSError, ValueError) as exc:
            raise flow.Failed(FAILED) from exc
    raise flow.Failed("Pairing failed after three tries")
