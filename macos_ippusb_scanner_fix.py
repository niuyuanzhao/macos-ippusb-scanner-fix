#!/usr/bin/env python3
"""Make macOS's own IPP-USB eSCL scanners visible to Image Capture.

macOS serves the eSCL scanner of a USB multifunction printer on
``localhost:<port>`` and registers a local-only ``_uscan._tcp`` record for it,
but Image Capture (icdd) does not hand that record to apps.  This tool registers
one local-only copy of each such record with a derived UUID; Image Capture
lists the copy, and apps that use the Apple scanning stack can reach the
scanner.

Scope: it only publishes Bonjour records.  It forwards no traffic, exposes
nothing to the network, and does not touch printers, CUPS or drivers.
Standard library only.
"""

from __future__ import annotations

import argparse
import ctypes
import select
import signal
import socket
import sys
import time
import uuid
from dataclasses import dataclass

SERVICE_TYPES = ("_uscan._tcp", "_uscans._tcp")
LOCAL_ONLY = 0xFFFFFFFF  # kDNSServiceInterfaceIndexLocalOnly
FLAG_ADD = 0x2
MIRROR_KEY = b"ippusb_mirror"
UUID_KEY = b"UUID"
UUID_SEED = "ippusb-scan-mirror:"
NAME_SUFFIX = " (USB)"
MAX_LABEL = 63  # DNS label limit for the instance name

TxtItems = list[tuple[bytes, "bytes | None"]]


# --- pure helpers ---------------------------------------------------------

def parse_txt(data: bytes) -> TxtItems:
    """Split a DNS TXT record into (key, value) pairs; value None means a bare key."""
    items: TxtItems = []
    i = 0
    while i < len(data):
        n = data[i]
        chunk = data[i + 1:i + 1 + n]
        i += 1 + n
        if not chunk:
            continue
        key, sep, value = chunk.partition(b"=")
        items.append((key, value if sep else None))
    return items


def build_txt(items: TxtItems) -> bytes:
    out = bytearray()
    for key, value in items:
        chunk = key if value is None else key + b"=" + value
        if len(chunk) > 255:
            raise ValueError(f"TXT entry too long: {key!r}")
        out.append(len(chunk))
        out += chunk
    return bytes(out)


def txt_get(items: TxtItems, key: bytes) -> bytes | None:
    for k, v in items:
        if k.lower() == key.lower():
            return v
    return None


def is_ippusb_original(interface: int, host: str, items: TxtItems) -> bool:
    """True for the record macOS's IPP-USB bridge registers, never for our copies."""
    if interface != LOCAL_ONLY:
        return False
    if host.rstrip(".").lower() != "localhost":
        return False
    keys = [k.lower() for k, _ in items]
    if MIRROR_KEY in keys:
        return False
    return any(k.startswith(b"usb_") for k in keys) and bool(txt_get(items, UUID_KEY))


def derive_uuid(original: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, UUID_SEED + original.strip().lower()))


def mirror_name(name: str) -> str:
    raw = name.encode()
    room = MAX_LABEL - len(NAME_SUFFIX.encode())
    while len(raw) > room:
        name = name[:-1]
        raw = name.encode()
    return name + NAME_SUFFIX


@dataclass(frozen=True)
class MirrorSpec:
    name: str
    regtype: str
    port: int
    txt: bytes


def mirror_spec(name: str, regtype: str, port: int, items: TxtItems) -> MirrorSpec:
    original = (txt_get(items, UUID_KEY) or b"").decode()
    new_items: TxtItems = []
    for k, v in items:
        if k.lower() == UUID_KEY.lower():
            new_items.append((k, derive_uuid(original).encode()))
        else:
            new_items.append((k, v))
    new_items.append((MIRROR_KEY, b"1"))
    return MirrorSpec(mirror_name(name), regtype, port, build_txt(new_items))


# --- state ------------------------------------------------------------------

class Mirror:
    """Tracks original records and keeps exactly one copy registered per original.

    ``backend`` provides resolve(name, regtype, domain, interface, on_resolved),
    register(spec), and close(handle).
    """

    def __init__(self, backend, log=print):
        self.backend = backend
        self.log = log
        self.resolving: dict[tuple, object] = {}
        self.copies: dict[tuple, tuple[MirrorSpec, object]] = {}

    def on_browse(self, flags: int, interface: int, name: str, regtype: str, domain: str) -> None:
        key = (name, regtype, domain, interface)
        if flags & FLAG_ADD:
            if key not in self.resolving:
                self.resolving[key] = self.backend.resolve(
                    name, regtype, domain, interface,
                    lambda iface, host, port, txt, k=key: self.on_resolved(k, iface, host, port, txt))
            return
        handle = self.resolving.pop(key, None)
        if handle is not None:
            self.backend.close(handle)
        self._drop(key)

    def on_resolved(self, key: tuple, interface: int, host: str, port: int, txt: bytes) -> None:
        items = parse_txt(txt)
        if not is_ippusb_original(interface, host, items):
            self._drop(key)
            return
        spec = mirror_spec(key[0], key[1], port, items)
        current = self.copies.get(key)
        if current and current[0] == spec:
            return
        if current:
            self.backend.close(current[1])
        self.copies[key] = (spec, self.backend.register(spec))
        self.log(f"mirror {spec.name!r} -> localhost:{port} uuid={txt_get(parse_txt(spec.txt), UUID_KEY).decode()}")

    def _drop(self, key: tuple) -> None:
        current = self.copies.pop(key, None)
        if current:
            self.backend.close(current[1])
            self.log(f"removed {current[0].name!r}")

    def close(self) -> None:
        for spec, handle in list(self.copies.values()):
            self.backend.close(handle)
        for handle in list(self.resolving.values()):
            self.backend.close(handle)
        self.copies.clear()
        self.resolving.clear()


# --- DNS-SD (libSystem) -----------------------------------------------------

class DnsSd:
    """Thin ctypes wrapper over the dns_sd C API that ships in libSystem."""

    def __init__(self):
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        ref_p = ctypes.POINTER(ctypes.c_void_p)
        self.BrowseReply = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32,
                                            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p)
        self.ResolveReply = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32,
                                             ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint16,
                                             ctypes.POINTER(ctypes.c_ubyte), ctypes.c_void_p)
        self.RegisterReply = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32,
                                              ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p)
        lib.DNSServiceBrowse.argtypes = [ref_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p,
                                         self.BrowseReply, ctypes.c_void_p]
        lib.DNSServiceResolve.argtypes = [ref_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p,
                                          ctypes.c_char_p, self.ResolveReply, ctypes.c_void_p]
        lib.DNSServiceRegister.argtypes = [ref_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p,
                                           ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint16,
                                           ctypes.c_void_p, self.RegisterReply, ctypes.c_void_p]
        lib.DNSServiceRefSockFD.argtypes = [ctypes.c_void_p]
        lib.DNSServiceProcessResult.argtypes = [ctypes.c_void_p]
        lib.DNSServiceRefDeallocate.argtypes = [ctypes.c_void_p]
        for fn in ("DNSServiceBrowse", "DNSServiceResolve", "DNSServiceRegister", "DNSServiceProcessResult"):
            getattr(lib, fn).restype = ctypes.c_int32
        lib.DNSServiceRefSockFD.restype = ctypes.c_int
        self.lib = lib
        self.live: dict[int, ctypes.c_void_p] = {}  # fd -> ref
        self.keep: dict[int, object] = {}  # fd -> callback, kept alive while the ref lives

    def _track(self, ref: ctypes.c_void_p, callback) -> int:
        fd = self.lib.DNSServiceRefSockFD(ref)
        self.live[fd] = ref
        self.keep[fd] = callback
        return fd

    @staticmethod
    def _check(err: int, what: str) -> None:
        if err:
            raise OSError(f"{what} failed: DNSServiceErrorType {err}")

    def browse(self, regtype: str, on_event) -> int:
        def cb(_ref, flags, iface, err, name, rtype, domain, _ctx):
            if err:
                print(f"browse {regtype}: error {err}", file=sys.stderr)
                return
            on_event(flags, iface, name.decode(), rtype.decode(), domain.decode())
        callback = self.BrowseReply(cb)
        ref = ctypes.c_void_p()
        self._check(self.lib.DNSServiceBrowse(ctypes.byref(ref), 0, LOCAL_ONLY, regtype.encode(), b"local.",
                                              callback, None), f"browse {regtype}")
        return self._track(ref, callback)

    def resolve(self, name: str, regtype: str, domain: str, interface: int, on_resolved) -> int:
        def cb(_ref, _flags, iface, err, _fullname, host, port_be, txt_len, txt_ptr, _ctx):
            if err:
                print(f"resolve {name}: error {err}", file=sys.stderr)
                return
            txt = ctypes.string_at(txt_ptr, txt_len) if txt_len else b""
            on_resolved(iface, host.decode(), socket.ntohs(port_be), txt)
        callback = self.ResolveReply(cb)
        ref = ctypes.c_void_p()
        self._check(self.lib.DNSServiceResolve(ctypes.byref(ref), 0, interface, name.encode(), regtype.encode(),
                                               domain.encode(), callback, None), f"resolve {name}")
        return self._track(ref, callback)

    def register(self, spec: MirrorSpec) -> int:
        def cb(_ref, _flags, err, name, _rtype, _domain, _ctx):
            if err:
                print(f"register {spec.name}: error {err}", file=sys.stderr)
        callback = self.RegisterReply(cb)
        ref = ctypes.c_void_p()
        txt = ctypes.create_string_buffer(spec.txt, len(spec.txt))
        self._check(self.lib.DNSServiceRegister(ctypes.byref(ref), 0, LOCAL_ONLY, spec.name.encode(),
                                                spec.regtype.encode(), b"local.", b"localhost.",
                                                socket.htons(spec.port), len(spec.txt), txt, callback, None),
                    f"register {spec.name}")
        return self._track(ref, callback)

    def close(self, fd: int) -> None:
        ref = self.live.pop(fd, None)
        self.keep.pop(fd, None)
        if ref is not None:
            self.lib.DNSServiceRefDeallocate(ref)

    def poll(self, timeout: float) -> None:
        if not self.live:
            time.sleep(timeout)
            return
        ready, _, _ = select.select(list(self.live), [], [], timeout)
        for fd in ready:
            ref = self.live.get(fd)
            if ref is not None:
                self._check(self.lib.DNSServiceProcessResult(ref), "process result")

    def close_all(self) -> None:
        for fd in list(self.live):
            self.close(fd)


# --- commands ---------------------------------------------------------------

def _log(msg: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def cmd_run(_args) -> int:
    dns = DnsSd()
    mirror = Mirror(dns, log=_log)
    stop = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.append(True))
    for regtype in SERVICE_TYPES:
        dns.browse(regtype, mirror.on_browse)
    _log("watching local-only " + ", ".join(SERVICE_TYPES))
    try:
        while not stop:
            dns.poll(1.0)
    finally:
        mirror.close()
        dns.close_all()
    return 0


def cmd_status(args) -> int:
    dns = DnsSd()
    found: dict[tuple, tuple] = {}

    def on_browse(flags, iface, name, regtype, domain):
        if flags & FLAG_ADD:
            dns.resolve(name, regtype, domain, iface,
                        lambda i, host, port, txt: found.__setitem__((name, regtype), (i, host, port, parse_txt(txt))))

    for regtype in SERVICE_TYPES:
        dns.browse(regtype, on_browse)
    deadline = time.monotonic() + args.seconds
    while time.monotonic() < deadline:
        dns.poll(0.2)
    dns.close_all()
    if not found:
        print("no local-only scanner records")
        return 0
    for (name, regtype), (iface, host, port, items) in sorted(found.items()):
        if is_ippusb_original(iface, host, items):
            kind = "original (hidden by Image Capture)"
        elif txt_get(items, MIRROR_KEY):
            kind = "mirror"
        else:
            kind = "other"
        print(f"{kind:36} {name!r} {regtype} {host}:{port} UUID={(txt_get(items, UUID_KEY) or b'').decode()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="macos-ippusb-scanner-fix", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="keep a visible copy of every IPP-USB scanner record (foreground)")
    status = sub.add_parser("status", help="list local-only scanner records and exit")
    status.add_argument("--seconds", type=float, default=3.0)
    args = parser.parse_args(argv)
    return {"run": cmd_run, "status": cmd_status}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
