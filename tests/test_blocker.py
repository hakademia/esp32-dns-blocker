"""Checks that the Python tool and the board's C++ code agree.

Usage: python -m unittest discover tests
Needs a C++ compiler; set CXX to choose one other than g++.
"""

import csv
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_blocklist as tool  # noqa: E402


def message(labels, qtype=1, flags=0x0100, questions=1, extra=b""):
    name = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    header = struct.pack(">HHHHHH", 0x1234, flags, questions, 0, 0, 0)
    return header + name + struct.pack(">HH", qtype, 1) + extra


class HostTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.host = cls.folder / "host.exe"
        subprocess.run(
            [
                os.environ.get("CXX", "g++"),
                *"-std=c++11 -O2 -Wall -Wextra -Werror".split(),
                *(["-static"] if os.name == "nt" else []),
                *os.environ.get("CXXFLAGS", "").split(),
                f"-I{ROOT / 'lib/dnsblock'}",
                str(ROOT / "tests/host.cpp"),
                str(ROOT / "lib/dnsblock/dnsblock.cpp"),
                "-o",
                str(cls.host),
            ],
            check=True,
        )

    def run_host(self, *args, lines=()):
        result = subprocess.run(
            [str(self.host), *args],
            input="".join(f"{line}\n" for line in lines),
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout.splitlines()

    def lookup(self, data, names):
        path = self.folder / "list.bin"
        path.write_bytes(data)
        return self.run_host("lookup", str(path), lines=names)

    def verdicts(self, blocked, allowed, names):
        data = tool.pack(tool.drop_covered(blocked, allowed), allowed)
        return [line.split()[1] for line in self.lookup(data, names)]

    def test_same_hash_and_every_domain_found(self):
        rng = random.Random(1)
        letters = "abcdefghijklmnopqrstuvwxyz0123456789"
        names = [
            "".join(rng.choices(letters, k=rng.randint(1, 30))) + ".example"
            for _ in range(20000)
        ]
        blocked = set(names[:10000])
        out = self.lookup(tool.pack(blocked, []), names)
        for name, line in zip(names, out, strict=True):
            expected = "blocked" if name in blocked else "not-listed"
            self.assertEqual(line, f"{tool.domain_hash(name):010x} {expected}")

    def test_parents_and_allowlist(self):
        cases = {
            "ads.com": "blocked",
            "a.b.ads.com": "blocked",
            "notads.com": "not-listed",
            "com": "not-listed",
            "": "not-listed",
            "good.ads.com": "allowed",
            "www.good.ads.com": "allowed",
            "bad.good.ads.com": "blocked",
        }
        got = self.verdicts(
            {"ads.com", "x.ads.com", "bad.good.ads.com"}, {"good.ads.com"}, cases
        )
        self.assertEqual(dict(zip(cases, got, strict=True)), cases)

    def test_empty_list(self):
        self.assertEqual(self.verdicts(set(), set(), ["a.com"]), ["not-listed"])

    def test_damaged_files_are_refused(self):
        good = tool.pack({"a.com", "b.com"}, [])
        flipped = good[:-1] + bytes([good[-1] ^ 1])
        huge = good[:8] + b"\xff" * 8 + good[16:]
        for data in (b"", good[:20], good[:-1], flipped, huge, b"\xff" * 4096):
            self.assertEqual(self.lookup(data, []), ["invalid"])
        # The partition is larger than the file: erased flash follows it.
        self.assertEqual(len(self.lookup(good + b"\xff" * 99, ["a.com"])), 1)

    def test_blocked_reply(self):
        query = message([b"Ads", b"Example"], qtype=28, extra=b"\0" * 11)
        name, qtype, hostname, reply = self.run_host(
            "question", "query", lines=[query.hex()]
        )[0].split()
        self.assertEqual((name, qtype, hostname), ("ads.example", "28", "1"))
        # Same id and question, "no such domain", no records.
        expected = message([b"Ads", b"Example"], qtype=28, flags=0x8183)
        self.assertEqual(reply, expected.hex())

    def test_odd_queries(self):
        longest = [b"a" * 63] * 3 + [b"b" * 61]
        bad = [
            b"",
            message([b"a"])[:-1],
            message([b"a"], questions=2),
            message([b"a"], flags=0x8180),
            message([b"a" * 63] * 4),
            message([])[:12] + b"\xc0\x0c\0\1\0\1",
        ]
        out = self.run_host("question", "query", lines=[m.hex() for m in bad])
        self.assertEqual(out, ["invalid"] * len(bad))
        good = [message(longest), message([b"a.b", b"com"])]
        out = self.run_host("question", "query", lines=[m.hex() for m in good])
        self.assertEqual(len(out[0].split()[0]), 253)
        # A dot inside a label must not match the real domain a.b.com.
        self.assertEqual(out[1].split()[2], "0")

    def test_fuzz(self):
        self.run_host("fuzz")


class ToolTest(unittest.TestCase):
    def test_parse_line(self):
        cases = {
            "Ads.Example.COM.": "ads.example.com",
            "0.0.0.0 ads.com # note": "ads.com",
            "||ads.com^": "ads.com",
            "*.ads.com": "ads.com",
            "bücher.example": "xn--bcher-kva.example",
            "com": None,
            "# note": None,
            "! note": None,
            "1.2.3.4": None,
            "bad domain.com": None,
            "a..com": None,
            "": None,
        }
        self.assertEqual({line: tool.parse_line(line) for line in cases}, cases)

    def test_too_many_domains(self):
        with self.assertRaises(ValueError):
            tool.pack((f"{i}.example" for i in range(tool.MAX_HASHES + 100)), [])

    def test_partition_table_matches(self):
        lines = (ROOT / "partitions.csv").read_text().splitlines()
        rows = {
            row[0].strip(): [int(value, 16) for value in row[3:5]]
            for row in csv.reader(l for l in lines if not l.startswith("#"))
        }
        offset, size = rows["blocklist"]
        self.assertEqual(size, tool.PARTITION_SIZE)
        self.assertEqual(sum(rows["app"]), offset)
        self.assertEqual(offset + size, 4 * 1024 * 1024)
        script = (ROOT / "scripts/upload_list.py").read_text()
        self.assertEqual(int(re.search(r'OFFSET = "(\w+)"', script)[1], 16), offset)


if __name__ == "__main__":
    unittest.main()
