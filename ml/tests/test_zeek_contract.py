"""Shared boundary cases for labeled TSV preprocessing and desktop Zeek JSON."""

import json
from pathlib import Path

from preprocess import closed_flow

CASES = json.loads(Path(__file__).with_name("zeek_contract.json").read_text(encoding="utf-8"))
FIELDS = {
    "ts": 0,
    "id.orig_h": 2,
    "id.resp_h": 4,
    "proto": 6,
    "duration": 8,
    "conn_state": 11,
    "orig_pkts": 16,
    "orig_ip_bytes": 17,
    "resp_pkts": 18,
    "resp_ip_bytes": 19,
}


def test_zeek_contract_matches_desktop():
    for name, expected in (("valid", True), ("invalid", False)):
        for change in CASES[name]:
            parts = ["-"] * 23
            parts[21] = "Benign"
            for field, value in (CASES["base"] | change).items():
                parts[FIELDS[field]] = "-" if value is None else str(value)
            try:
                accepted = closed_flow(parts) is not None
            except ValueError:
                accepted = False
            assert accepted is expected, change
