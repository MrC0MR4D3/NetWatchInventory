import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from netwatch_inventory.core import (InputError, compare, load_allowlist,
    load_snapshot, normalize_ip, normalize_mac, summary_only)

A = "02:00:00:00:00:01"
B = "02:00:00:00:00:02"
C = "02:00:00:00:00:03"
D = "02:00:00:00:00:04"
HEADER = "mac,ip,hostname\n"


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.counter = 0

    def write(self, content):
        self.counter += 1
        file = self.path / f"snapshot{self.counter}.csv"
        file.write_bytes(content if isinstance(content, bytes) else content.encode())
        return file

    def load(self, rows):
        return load_snapshot(self.write(HEADER + rows))

    def test_mac_formats(self):
        for form in (A, "02-00-00-00-00-01", "0200.0000.0001", "020000000001"):
            self.assertEqual(normalize_mac(form), A)

    def test_mac_invalid(self):
        for form in ("00:00:00:00:00:00", "01:00:00:00:00:01", "ff:ff:ff:ff:ff:ff",
                     "02-00:00-00:00-01", "02000000000", "G20000000001"):
            with self.subTest(form=form), self.assertRaises(InputError):
                normalize_mac(form)

    def test_mac_case(self):
        self.assertEqual(normalize_mac(" AA:BB:CC:DD:EE:FF "), "aa:bb:cc:dd:ee:ff")

    def test_ip_ipv6_and_mapped(self):
        self.assertEqual(normalize_ip("2001:0DB8:0000::1"), "2001:db8::1")
        self.assertEqual(normalize_ip("::ffff:192.0.2.1"), "192.0.2.1")

    def test_ip_invalid(self):
        for value in ("192.0.2.999", "0.0.0.0", "::", "224.0.0.1", "ff02::1",
                      "127.0.0.1", "::1", "255.255.255.255", "fe80::2%eth0",
                      "::ffff:127.0.0.1"):
            with self.subTest(value=value), self.assertRaises(InputError):
                normalize_ip(value)

    def test_bom_and_aliases(self):
        file = self.write(("\ufeffMAC Address,ADDRESS,Host_Name,ignored\r\n" +
                           "020000000001,192.0.2.1,Device.,secret\r\n").encode())
        snapshot = load_snapshot(file)
        self.assertEqual(snapshot[A].hostnames, {"device"})
        self.assertEqual(snapshot[A].ips, {"192.0.2.1"})

    def test_duplicate_rows_and_multiple_ips(self):
        snapshot = self.load(f"{A},192.0.2.1,PC\n{A},192.0.2.1,pc.\n{A},2001:db8::1,PC\n")
        self.assertEqual(len(snapshot), 1)
        self.assertEqual(snapshot[A].as_dict(),
                         {"ips": ["192.0.2.1", "2001:db8::1"], "hostnames": ["pc"]})

    def test_empty_snapshot_and_blank_lines(self):
        self.assertEqual(self.load("\n\n"), {})
        self.assertEqual(load_snapshot(self.write("mac,ip\n")), {})

    def test_missing_header(self):
        for value in ("", "hostname,ip\npc,192.0.2.1\n", "mac,hostname\n"):
            with self.subTest(value=value), self.assertRaises(InputError):
                load_snapshot(self.write(value))

    def test_duplicate_or_ambiguous_headers(self):
        for value in ("mac,MAC,ip\n", "mac,mac-address,ip\n", "mac,ip,address\n", "mac,ip,\n"):
            with self.subTest(value=value), self.assertRaises(InputError):
                load_snapshot(self.write(value))

    def test_malformed_records(self):
        for rows in (f"{A},192.0.2.1\n", f"{A},192.0.2.1,pc,extra\n",
                     f'{A},192.0.2.1,"unterminated', f"{A},not-ip,pc\n"):
            with self.subTest(rows=rows), self.assertRaises(InputError):
                self.load(rows)

    def test_invalid_utf8_nul(self):
        for data in (b"\xff", b"mac,ip\n\x00"):
            with self.subTest(data=data), self.assertRaises(InputError):
                load_snapshot(self.write(data))

    def test_host_control_and_length(self):
        for host in ('"pc\nname"', '"pc\x1b"', "x" * 254):
            with self.subTest(host=host), self.assertRaises(InputError):
                self.load(f"{A},192.0.2.1,{host}\n")

    def test_size_and_record_limit(self):
        with patch("netwatch_inventory.core.MAX_BYTES", 5):
            with self.assertRaisesRegex(InputError, "exceeds"):
                self.load("")
        with patch("netwatch_inventory.core.MAX_ROWS", 1):
            with self.assertRaisesRegex(InputError, "exceeds"):
                self.load(f"{A},192.0.2.1,a\n{B},192.0.2.2,b\n")

    def test_change_categories_and_review_flags(self):
        before = self.load(f"{A},192.0.2.1,a\n{B},192.0.2.2,b\n{C},192.0.2.3,c\n")
        after = self.load(f"{A},192.0.2.9,a\n{B},192.0.2.2,b\n{D},192.0.2.2,d\n")
        report = compare(before, after, {A, B, C})
        self.assertTrue(report["needs_review"])
        self.assertEqual(report["summary"], {
            "before_devices": 3, "current_devices": 3, "new_devices": 1,
            "not_observed": 1, "changed_devices": 1, "unchanged_devices": 1,
            "shared_ip_claims": 1, "outside_allowlist": 1})
        self.assertEqual(report["new_devices"][0]["mac"], D)
        self.assertEqual(report["not_observed"][0]["mac"], C)
        self.assertTrue(report["changed_devices"][0]["ip_changed"])
        self.assertFalse(report["changed_devices"][0]["hostname_changed"])
        self.assertEqual(report["shared_ip_claims"], [{"ip": "192.0.2.2", "macs": [B, D]}])
        self.assertEqual(report["outside_allowlist"], [D])

    def test_hostname_only_change(self):
        before = self.load(f"{A},192.0.2.1,a\n")
        after = self.load(f"{A},192.0.2.1,b\n")
        change = compare(before, after)["changed_devices"][0]
        self.assertFalse(change["ip_changed"])
        self.assertTrue(change["hostname_changed"])

    def test_case_and_row_order_stable(self):
        before = self.load(f"{A},192.0.2.1,PC.\n{B},192.0.2.2,printer\n")
        after = self.load(f"{B},192.0.2.2,PRINTER\n{A},192.0.2.1,pc\n")
        self.assertFalse(compare(before, after)["needs_review"])

    def test_allowlist_absent_vs_empty(self):
        after = self.load(f"{A},192.0.2.1,a\n")
        self.assertFalse(compare(after, after)["needs_review"])
        self.assertIsNone(compare(after, after)["outside_allowlist"])
        self.assertTrue(compare(after, after, set())["needs_review"])
        self.assertEqual(compare(after, after, set())["outside_allowlist"], [A])

    def test_allowlist_alias_and_dedup(self):
        file = self.write("MAC Address,owner\n020000000001,a\n02-00-00-00-00-01,b\n")
        self.assertEqual(load_allowlist(file), {A})

    def test_shared_ip_mapped(self):
        snap = self.load(f"{A},192.0.2.1,pc\n{B},::ffff:192.0.2.1,other\n")
        self.assertEqual(compare(snap, snap)["summary"]["shared_ip_claims"], 1)
        self.assertTrue(compare(snap, snap)["needs_review"])

    def test_summary_leaks_no_values(self):
        before = self.load(f"{A},192.0.2.1,private-marker\n")
        after = self.load(f"{B},192.0.2.2,new-secret\n")
        result = json.dumps(summary_only(compare(before, after, {A})))
        for value in (A, B, "192.0.2.1", "192.0.2.2", "private-marker", "new-secret"):
            self.assertNotIn(value, result)

    def test_read_only(self):
        file = self.write(HEADER + f"{A},192.0.2.1,pc\n")
        content = file.read_bytes()
        load_snapshot(file)
        self.assertEqual(file.read_bytes(), content)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "netwatch_inventory", *map(str, args)],
                              text=True, capture_output=True, timeout=15, check=False)

    def test_cli_stable_code_zero(self):
        a = self.write(HEADER + f"{A},192.0.2.1,pc\n")
        proc = self.cli(a, a)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(json.loads(proc.stdout)["needs_review"])

    def test_cli_changes_code_one_summary(self):
        a, b = self.write(HEADER), self.write(HEADER + f"{B},192.0.2.2,pc\n")
        proc = self.cli(a, b, "--summary-only")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["summary"]["new_devices"], 1)
        self.assertNotIn(B, proc.stdout)

    def test_cli_invalid_before_current_allowlist(self):
        bad = self.write("malformed-secret\n")
        valid = self.write(HEADER)
        for args in ((bad, valid), (valid, bad), (valid, valid, "--allowlist", bad)):
            with self.subTest(args=args):
                proc = self.cli(*args)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, "")
                self.assertNotIn("malformed-secret", proc.stderr)

    def test_cli_missing_input(self):
        valid = self.write(HEADER)
        missing = self.path / "private-path-marker.csv"
        proc = self.cli(valid, missing)
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("private-path-marker", proc.stderr)

if __name__ == "__main__":
    unittest.main()
