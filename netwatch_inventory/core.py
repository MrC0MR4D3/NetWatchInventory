"""Input validation and deterministic inventory comparison."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

MAX_BYTES = 4 * 1024 * 1024
MAX_ROWS = 50_000
ALIASES = {
    "mac": {"mac", "mac-address", "macaddress", "hardware-address"},
    "ip": {"ip", "ip-address", "address", "ipaddress"},
    "hostname": {"hostname", "host-name", "device-name"},
}
MAC_PATTERN = re.compile(
    r"(?:[0-9a-fA-F]{12}|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}|"
    r"[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}|"
    r"[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2})\Z"
)


class InputError(Exception):
    """Invalid or unreadable input; messages never include row values."""


def normalize_mac(value: str) -> str:
    value = value.strip()
    if not MAC_PATTERN.fullmatch(value):
        raise InputError("invalid MAC address")
    raw = re.sub(r"[:-]|\.", "", value).lower()
    if raw == "0" * 12 or int(raw[:2], 16) & 1:
        raise InputError("MAC must be a nonzero unicast address")
    return ":".join(raw[i:i+2] for i in range(0, 12, 2))


def normalize_ip(value: str) -> str:
    value = value.strip()
    if "%" in value:
        raise InputError("IPv6 zone IDs are not supported")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise InputError("invalid IP address") from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise InputError("IP must be an assigned unicast network address")
    if isinstance(ip, ipaddress.IPv4Address) and int(ip) == 0xFFFFFFFF:
        raise InputError("limited broadcast address is not a device IP")
    return str(ip)


def normalize_hostname(value: str) -> str:
    if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        raise InputError("invalid hostname length or control character")
    value = value.strip()
    if len(value) > 253:
        raise InputError("invalid hostname length or control character")
    return value.casefold().rstrip(".")


def _header(value: str) -> str:
    return re.sub(r"[\s_]+", "-", value.strip().casefold())


def _rows(path: Path, required: set[str], optional: set[str]):
    """Yield line number and normalized field names; bound memory/input size."""
    try:
        with path.open("rb") as f:
            data = f.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise InputError("input exceeds 4 MiB")
        decoded = data.decode("utf-8-sig")
        stream = io.StringIO(decoded, newline="")
    except (OSError, UnicodeError):
        raise InputError("cannot read UTF-8 CSV input") from None
    if "\x00" in decoded:
        raise InputError("NUL byte in CSV input")
    try:
        reader = csv.reader(stream, strict=True)
        fields = next(reader, None)
        if fields is None:
            raise InputError("missing CSV header")
        names = [_header(x) for x in fields]
        if any(not x for x in names) or len(set(names)) != len(names):
            raise InputError("blank or duplicate CSV header")
        mapping = {}
        for field in required | optional:
            matches = [i for i, name in enumerate(names) if name in ALIASES[field]]
            if len(matches) > 1:
                raise InputError("ambiguous CSV header aliases")
            if not matches and field in required:
                raise InputError("missing required CSV column: " + field)
            if matches:
                mapping[field] = matches[0]
        for n, row in enumerate(reader, 1):
            if n > MAX_ROWS:
                raise InputError("input exceeds 50,000 CSV records")
            if not row or all(not x.strip() for x in row):
                continue
            if len(row) != len(names):
                raise InputError(f"CSV line {reader.line_num}: mismatched column count")
            yield reader.line_num, {key: row[i] for key, i in mapping.items()}
    except csv.Error:
        raise InputError("malformed CSV or oversized field") from None


@dataclass
class Device:
    ips: set[str] = field(default_factory=set)
    hostnames: set[str] = field(default_factory=set)

    def as_dict(self) -> dict:
        return {
            "ips": sorted(self.ips, key=lambda x: (ipaddress.ip_address(x).version,
                                                  int(ipaddress.ip_address(x)))),
            "hostnames": sorted(self.hostnames),
        }


def load_snapshot(path: Path) -> dict[str, Device]:
    records: dict[str, Device] = {}
    for line, row in _rows(path, {"mac", "ip"}, {"hostname"}):
        try:
            mac = normalize_mac(row["mac"])
            ip = normalize_ip(row["ip"])
            hostname = normalize_hostname(row.get("hostname", ""))
        except InputError as exc:
            raise InputError(f"CSV line {line}: {exc}") from None
        d = records.setdefault(mac, Device())
        d.ips.add(ip)
        if hostname:
            d.hostnames.add(hostname)
    return records


def load_allowlist(path: Path) -> set[str]:
    result = set()
    for line, row in _rows(path, {"mac"}, set()):
        try:
            result.add(normalize_mac(row["mac"]))
        except InputError as exc:
            raise InputError(f"CSV line {line}: {exc}") from None
    return result


def compare(before: dict[str, Device], after: dict[str, Device],
            allowlist: set[str] | None = None) -> dict:
    added = sorted(after.keys() - before.keys())
    missing = sorted(before.keys() - after.keys())
    changed = sorted(mac for mac in before.keys() & after.keys() if
                     before[mac] != after[mac])
    stable = len(before.keys() & after.keys()) - len(changed)
    claims: dict[str, set[str]] = defaultdict(set)
    for mac, device in after.items():
        for ip in device.ips:
            claims[ip].add(mac)
    shared_ips = [
        {"ip": ip, "macs": sorted(claims[ip])}
        for ip in sorted(claims, key=lambda x: (ipaddress.ip_address(x).version,
                                                int(ipaddress.ip_address(x))))
        if len(claims[ip]) > 1
    ]
    outside = sorted(after.keys() - allowlist) if allowlist is not None else []
    counts = {"before_devices": len(before), "current_devices": len(after),
              "new_devices": len(added), "not_observed": len(missing),
              "changed_devices": len(changed), "unchanged_devices": stable,
              "shared_ip_claims": len(shared_ips),
              "outside_allowlist": len(outside) if allowlist is not None else None}
    needs_review = bool(added or missing or changed or shared_ips or outside)
    return {
        "schema_version": 1, "needs_review": needs_review,
        "summary": counts,
        "new_devices": [{"mac": mac, **after[mac].as_dict()} for mac in added],
        "not_observed": [{"mac": mac, **before[mac].as_dict()} for mac in missing],
        "changed_devices": [
            {"mac": mac, "before": before[mac].as_dict(), "current": after[mac].as_dict(),
             "ip_changed": before[mac].ips != after[mac].ips,
             "hostname_changed": before[mac].hostnames != after[mac].hostnames}
            for mac in changed
        ],
        "shared_ip_claims": shared_ips,
        "outside_allowlist": outside if allowlist is not None else None,
    }


def summary_only(report: dict) -> dict:
    return {key: report[key] for key in ("schema_version", "needs_review", "summary")}
