"""Offline tests: no Bonjour traffic, no launchd."""

import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import macos_ippusb_scanner_fix as m  # noqa: E402

ORIG_UUID = "11111111-2222-4333-8444-555555555555"
NAME = "Example Printer 1000 [ABC123]"


def ippusb_txt(**extra):
    items = [(b"txtvers", b"1"), (b"rs", b"eSCL"), (b"ty", b"Example Printer 1000"),
             (b"UUID", ORIG_UUID.encode()), (b"is", b"platen,adf"), (b"usb_SN", b"TESTSERIAL01"),
             (b"usb_VID", b"1008")]
    items += [(k.encode(), v.encode()) for k, v in extra.items()]
    return m.build_txt(items)


class FakeBackend:
    def __init__(self):
        self.calls = []
        self.resolvers = {}
        self.n = 0

    def _handle(self):
        self.n += 1
        return self.n

    def resolve(self, name, regtype, domain, interface, on_resolved):
        h = self._handle()
        self.resolvers[h] = on_resolved
        self.calls.append(("resolve", name, h))
        return h

    def register(self, spec):
        h = self._handle()
        self.calls.append(("register", spec, h))
        return h

    def close(self, handle):
        self.calls.append(("close", handle))

    def registered(self):
        live = {}
        for call in self.calls:
            if call[0] == "register":
                live[call[2]] = call[1]
            elif call[0] == "close":
                live.pop(call[1], None)
        return list(live.values())


class TxtTests(unittest.TestCase):
    def test_roundtrip_keeps_order_bare_keys_and_empty_values(self):
        items = [(b"a", b"1"), (b"bare", None), (b"note", b""), (b"ty", b"Example Printer 1000")]
        self.assertEqual(m.parse_txt(m.build_txt(items)), items)

    def test_empty_strings_are_skipped(self):
        self.assertEqual(m.parse_txt(b"\x00\x03a=1"), [(b"a", b"1")])

    def test_oversized_entry_rejected(self):
        with self.assertRaises(ValueError):
            m.build_txt([(b"k", b"x" * 300)])

    def test_txt_get_is_case_insensitive(self):
        self.assertEqual(m.txt_get([(b"uuid", b"x")], b"UUID"), b"x")


class OriginalFilterTests(unittest.TestCase):
    def items(self, **extra):
        return m.parse_txt(ippusb_txt(**extra))

    def test_macos_ippusb_record_is_original(self):
        self.assertTrue(m.is_ippusb_original(m.LOCAL_ONLY, "localhost.", self.items()))

    def test_network_interface_is_not_original(self):
        self.assertFalse(m.is_ippusb_original(4, "localhost.", self.items()))

    def test_real_host_is_not_original(self):
        self.assertFalse(m.is_ippusb_original(m.LOCAL_ONLY, "printer-example.local.", self.items()))

    def test_without_usb_keys_is_not_original(self):
        items = [(k, v) for k, v in self.items() if not k.startswith(b"usb_")]
        self.assertFalse(m.is_ippusb_original(m.LOCAL_ONLY, "localhost.", items))

    def test_without_uuid_is_not_original(self):
        items = [(k, v) for k, v in self.items() if k != b"UUID"]
        self.assertFalse(m.is_ippusb_original(m.LOCAL_ONLY, "localhost.", items))

    def test_our_own_copy_is_never_original(self):
        spec = m.mirror_spec(NAME, "_uscan._tcp", 55153, self.items())
        self.assertFalse(m.is_ippusb_original(m.LOCAL_ONLY, "localhost.", m.parse_txt(spec.txt)))


class SpecTests(unittest.TestCase):
    def test_uuid_is_replaced_by_stable_derived_value(self):
        spec = m.mirror_spec(NAME, "_uscan._tcp", 55153, m.parse_txt(ippusb_txt()))
        got = m.txt_get(m.parse_txt(spec.txt), b"UUID").decode()
        self.assertNotEqual(got, ORIG_UUID)
        self.assertEqual(got, str(uuid.uuid5(uuid.NAMESPACE_URL, "ippusb-scan-mirror:" + ORIG_UUID)))
        self.assertEqual(m.derive_uuid(ORIG_UUID.upper()), got)

    def test_other_fields_and_port_are_kept(self):
        items = m.parse_txt(ippusb_txt())
        spec = m.mirror_spec(NAME, "_uscan._tcp", 55153, items)
        copied = [(k, v) for k, v in m.parse_txt(spec.txt) if k not in (b"UUID", m.MIRROR_KEY)]
        self.assertEqual(copied, [(k, v) for k, v in items if k != b"UUID"])
        self.assertEqual(spec.port, 55153)
        self.assertEqual(spec.regtype, "_uscan._tcp")

    def test_name_gets_suffix_and_fits_label(self):
        self.assertEqual(m.mirror_name(NAME), NAME + " (USB)")
        long = "扫" * 40
        self.assertLessEqual(len(m.mirror_name(long).encode()), 63)
        self.assertTrue(m.mirror_name(long).endswith(" (USB)"))


class MirrorStateTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.mirror = m.Mirror(self.backend, log=lambda *_: None)

    def add(self, name=NAME, iface=m.LOCAL_ONLY):
        self.mirror.on_browse(m.FLAG_ADD, iface, name, "_uscan._tcp.", "local.")
        return [c for c in self.backend.calls if c[0] == "resolve"][-1][2]

    def resolved(self, h, port=55153, host="localhost.", iface=m.LOCAL_ONLY, txt=None):
        self.backend.resolvers[h](iface, host, port, txt if txt is not None else ippusb_txt())

    def test_original_gets_exactly_one_copy(self):
        h = self.add()
        self.resolved(h)
        self.resolved(h)  # repeated identical resolve result
        self.mirror.on_browse(m.FLAG_ADD, m.LOCAL_ONLY, NAME, "_uscan._tcp.", "local.")  # duplicate add
        regs = self.backend.registered()
        self.assertEqual(len(regs), 1)
        self.assertEqual(regs[0].port, 55153)

    def test_port_change_replaces_copy(self):
        h = self.add()
        self.resolved(h, port=55153)
        self.resolved(h, port=60001)
        regs = self.backend.registered()
        self.assertEqual([r.port for r in regs], [60001])

    def test_removal_withdraws_copy_and_stops_resolving(self):
        h = self.add()
        self.resolved(h)
        self.mirror.on_browse(0, m.LOCAL_ONLY, NAME, "_uscan._tcp.", "local.")
        self.assertEqual(self.backend.registered(), [])
        self.assertIn(("close", h), self.backend.calls)

    def test_record_that_stops_qualifying_is_withdrawn(self):
        h = self.add()
        self.resolved(h)
        self.resolved(h, host="printer-example.local.")
        self.assertEqual(self.backend.registered(), [])

    def test_own_copy_is_not_mirrored_again(self):
        h = self.add()
        self.resolved(h)
        copy = self.backend.registered()[0]
        h2 = self.add(name=copy.name)
        self.resolved(h2, txt=copy.txt)
        self.assertEqual(len(self.backend.registered()), 1)

    def test_close_releases_everything(self):
        h = self.add()
        self.resolved(h)
        self.mirror.close()
        self.assertEqual(self.backend.registered(), [])
        self.assertIn(("close", h), self.backend.calls)


if __name__ == "__main__":
    unittest.main()
