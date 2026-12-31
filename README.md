# NetWatch Inventory

A local-first, read-only Python CLI for reviewing changes between two network asset inventory snapshots. It is intended for IT staff managing a network they own or are authorized to administer. It never scans, connects to routers, collects credentials, transmits data, changes access controls, or blocks devices.

## Why?

The [CIS Controls inventory safeguard](https://www.cisecurity.org/controls/inventory-and-control-of-enterprise-assets) emphasizes keeping an accurate asset inventory. [CIS Control 1.4](https://cas.docs.cisecurity.org/en/latest/source/Controls1/) specifically discusses DHCP logging/IPAM as an inventory source. NetWatch Inventory is a small review aid when you already have two comparable exports, rather than a network discovery or monitoring service.

## Quick start

Python 3.11 or newer; no runtime dependencies. Clone/download and run:

```sh
python -m netwatch_inventory examples/before.csv examples/current.csv --allowlist examples/allowlist.csv
python -m netwatch_inventory examples/before.csv examples/current.csv --allowlist examples/allowlist.csv --summary-only
```

Both sample commands deliberately report changes and exit 1. To install locally: `python -m pip install .` and use `netwatch-inventory`.

### Input files

Use a CSV export or normalize a DHCP lease table, router inventory, or other authorized device record into UTF-8 CSV. Required columns: `mac,ip`; optional `hostname`. For MikroTik or a different device, map the lease table's MAC Address, Address and Host Name fields into these columns; this project does **not** log in or provide a router-specific export adapter. Actual router exports must be adapted and checked by the operator.

- Headers are case-insensitive, with hyphen/underscore/space equivalents. Recognized aliases include `mac-address`, `address`, `ip-address`, and `host-name`.
- Unknown columns are ignored, not printed. Ambiguous headers, wrong column counts, malformed or invalid records fail instead of silently classifying them as devices.
- MAC addresses may be colon, hyphen, dotted, or plain hex. Nonzero unicast MACs only; locally administered (including random/private) MACs are accepted.
- IPv4/IPv6 supported; no IPv6 zone IDs. Multiple rows per MAC form sets of IPs and hostnames. Identical rows are deduplicated.
- An optional separate allowlist CSV requires only a `mac` column and represents an operator-reviewed list. Without it, there is no authorization judgment. An explicitly empty allowlist means every observed MAC is outside it.
- Use snapshots of the **same network segment/scope**, with comparable visibility. Each input limit is 4 MiB and 50,000 data records. A header-only snapshot is valid and means nothing was observed.

### Review output

The JSON report includes:

- Newly observed MACs, previously observed MACs not in the current snapshot, changed IP/hostname sets, and counts of unchanged devices.
- Shared IP claims: the same IP appears for multiple MAC addresses in the current snapshot; the operator should verify whether it is a true simultaneous conflict or stale/reused address data.
- Current devices outside the optional allowlist (including those previously seen).

A new MAC is **not** evidence of an intruder. MAC randomization, DHCP reuse, incomplete exports and disconnected devices cause normal differences. Missing means not observed, not necessarily disconnected. MACs and hostnames do not prove device identity; MAC addresses can be spoofed. This does not detect all unmanaged devices, track live activity, enforce an ACL, or replace a properly scoped asset inventory. Use appropriate operational procedures before changing any network controls.

Exit codes: `0` no review conditions; `1` changes or review flags; `2` invalid/unreadable input. This supports periodic comparison by the operator's own scheduler. There is no background daemon or real-time notification.

## Privacy

Detailed JSON includes MACs, IPs and hostnames from selected files and is for local use. Treat it as potentially sensitive. Use `--summary-only` to omit all input identifiers and values; counts can still reveal inventory size. Input is read-only. No telemetry, network requests, router authentication, scanning, or subprocesses. Examples are fictional (documentation IP range, synthetic locally administered MACs). Never upload real inventory or device identifiers to a public issue.

## Development

```sh
python -m unittest discover -s tests -v
```

Early-stage AI-assisted open-source utility, MIT licensed. Contributions welcome: report reproducible issues using synthetic CSVs and include regression tests. Not audited or certified as CIS compliant.
