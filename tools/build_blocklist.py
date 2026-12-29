"""Build blocklist.bin, the sorted list of domain hashes the ESP32 searches.

Usage:
    python tools/build_blocklist.py                    # download the default lists
    python tools/build_blocklist.py --source my.txt    # use a local file or another URL

Only the Python standard library is needed.

File format (all integers little-endian unless noted):
    0   4  magic "DNSB"
    4   1  format version (1)
    5   1  bytes per hash (5)
    6   2  reserved, zero
    8   4  number of blocked hashes
    12  4  number of allowed hashes
    16  4  CRC-32 of everything after the header
    20  12 reserved, zero
    32  .. blocked hashes, then allowed hashes, each part sorted

Hashes are stored big-endian, so comparing bytes compares numbers.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterable, Iterator

ROOT = Path(__file__).resolve().parent.parent

MAGIC = b"DNSB"
VERSION = 1
HASH_BYTES = 5
HEADER = struct.Struct("<4sBBHIII12x")

# Must match the size of the "blocklist" row in partitions.csv.
PARTITION_SIZE = 0x290000
MAX_HASHES = (PARTITION_SIZE - HEADER.size) // HASH_BYTES

HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
DEFAULT_SOURCES = [
    HAGEZI + "pro.plus-onlydomains.txt",  # ads and trackers
    HAGEZI + "tif.medium-onlydomains.txt",  # malware and phishing
]

LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\Z")
HOSTS_ADDRESSES = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def domain_hash(domain: str) -> int:
    """40-bit hash: FNV-1a 64 with the top 24 bits folded in.

    The firmware computes the same value in lib/dnsblock/dnsblock.cpp.
    """
    value = 0xCBF29CE484222325
    for byte in domain.encode("ascii"):
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return (value ^ (value >> 40)) & 0xFFFFFFFFFF


def normalize(text: str) -> str | None:
    """Return a clean lowercase domain, or None if it is not one."""
    domain = text.strip().lower().removeprefix("*.").strip(".")
    if not domain.isascii():
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = domain.split(".")
    # A single label would block a whole top-level domain.
    if len(labels) < 2 or len(domain) > 253:
        return None
    if labels[-1].isdigit() or not all(LABEL.match(label) for label in labels):
        return None
    return domain


def parse_line(line: str) -> str | None:
    """Read a plain domain, a hosts entry or a simple ||domain^ rule."""
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith("!"):
        return None
    if line.startswith("||") and line.endswith("^"):
        return normalize(line[2:-1])
    fields = line.split()
    if len(fields) >= 2 and fields[0] in HOSTS_ADDRESSES:
        return normalize(fields[1])
    return normalize(fields[0]) if len(fields) == 1 else None


def parse(lines: Iterable[str]) -> set[str]:
    return {domain for line in lines if (domain := parse_line(line))}


def parents(domain: str) -> Iterator[str]:
    """Yield the parent domains, without the top-level domain."""
    while domain.count(".") >= 2:
        domain = domain.split(".", 1)[1]
        yield domain


def drop_covered(blocked: set[str], allowed: set[str]) -> set[str]:
    """Remove entries a blocked parent already covers.

    An entry below an allowed domain is kept: the parent does not reach it.
    """

    def covered(domain: str) -> bool:
        for parent in parents(domain):
            if parent in allowed:
                return False
            if parent in blocked:
                return True
        return False

    return {domain for domain in blocked if not covered(domain)}


def pack(blocked: Iterable[str], allowed: Iterable[str]) -> bytes:
    block_hashes = sorted({domain_hash(domain) for domain in blocked})
    allow_hashes = sorted({domain_hash(domain) for domain in allowed})
    total = len(block_hashes) + len(allow_hashes)
    if total > MAX_HASHES:
        raise ValueError(f"{total} domains do not fit: the limit is {MAX_HASHES}")
    body = b"".join(
        value.to_bytes(HASH_BYTES, "big") for value in block_hashes + allow_hashes
    )
    header = HEADER.pack(
        MAGIC,
        VERSION,
        HASH_BYTES,
        0,
        len(block_hashes),
        len(allow_hashes),
        zlib.crc32(body),
    )
    return header + body


def read_source(source: str) -> list[str]:
    if source.startswith("https://"):
        request = urllib.request.Request(
            source, headers={"User-Agent": "esp32-dns-blocker"}
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read().decode("utf-8", "replace").splitlines()
    return Path(source).read_text(encoding="utf-8").splitlines()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--source",
        action="append",
        help="file or https URL of a domain list; repeat it for several lists",
    )
    parser.add_argument("--allowlist", type=Path, default=ROOT / "allowlist.txt")
    parser.add_argument("--output", type=Path, default=ROOT / "blocklist.bin")
    args = parser.parse_args()

    blocked: set[str] = set()
    sources = args.source or DEFAULT_SOURCES
    with ThreadPoolExecutor() as pool:
        downloads = [(source, pool.submit(read_source, source)) for source in sources]
    for source, download in downloads:
        try:
            domains = parse(download.result())
        except OSError as error:
            print(f"Cannot read {source}: {error}", file=sys.stderr)
            return 1
        if not domains:
            print(f"No domain found in {source}", file=sys.stderr)
            return 1
        print(f"{len(domains):>8}  {source}")
        blocked |= domains

    allowed = (
        parse(read_source(str(args.allowlist))) if args.allowlist.exists() else set()
    )
    blocked = drop_covered(blocked - allowed, allowed)

    try:
        data = pack(blocked, allowed)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    args.output.write_bytes(data)
    print(f"{len(blocked):>8}  blocked domains, {len(allowed)} allowed")
    print(f"{len(data):>8}  bytes in {args.output} ({MAX_HASHES} domains at most)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
