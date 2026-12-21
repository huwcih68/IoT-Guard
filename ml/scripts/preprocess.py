"""Independent contracts for IoT-23, N-BaIoT and UNSW. Never join across datasets."""

import argparse
import csv
import io
import math
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from ipaddress import ip_address
from tempfile import TemporaryDirectory

import pandas as pd
from readers import iot_logs, nbaiot_logs, unsw_logs
from workspace import INTERIM, PROCESSED, RAW, digest, now, save_json

FLOW = [
    "connections",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "orig_packets",
    "resp_packets",
    "failed_connections",
    "tcp_connections",
    "udp_connections",
    "icmp_connections",
    "duration_seconds",
]
NBI = [
    prefix + "_" + k
    for prefix in ("H_L1", "HH_L1", "HpHp_L1", "H_L0.1", "HH_L0.1", "HpHp_L0.1")
    for k in ("weight", "mean")
]
DEVICE = ["packets", "bytes", "tcp", "udp", "dns", "ntp", "https", "small", "large"]
LABEL = {"Benign": 0, "Malicious": 1}
FAILED_STATES = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}
VALID_STATES = FAILED_STATES | {"S1", "S2", "S3", "SF", "RSTO", "RSTR", "OTH"}
PROTOCOLS = {"tcp", "udp", "icmp"}
UNITS = {
    "orig_ip_bytes": "bytes",
    "resp_ip_bytes": "bytes",
    "duration_seconds": "s",
    "bytes": "bytes",
}
UNITS.update({k: "decayed count" if k.endswith("weight") else "bytes" for k in NBI})
CONTRACTS = {"iot23": FLOW, "nbaiot": NBI, "unsw": DEVICE}


def closed_flow(parts):
    if len(parts) < 23 or parts[21] not in LABEL:
        raise ValueError("Unknown IoT-23 label or schema")
    proto = parts[6].lower()
    if proto not in PROTOCOLS or parts[11] not in VALID_STATES:
        raise ValueError("Unsupported Zeek protocol or connection state")
    # These fields identify a bucket, never input features. Match Rust's numeric
    # IP parser and reject IPv6 zone IDs (accepted by Python's ip_address).
    if "%" in parts[2] or "%" in parts[4]:
        raise ValueError("Scoped addresses are unsupported")
    origin = str(ip_address(parts[2]))
    ip_address(parts[4])
    start = float(parts[0])
    if not (0 <= start < 253_402_300_800 and math.floor(start * 1000 + 0.5) <= 253_402_300_799_999):
        raise ValueError("Invalid Zeek timestamp")
    if "-" in parts[16:20]:
        return None
    tx, txb, rx, rxb = map(int, parts[16:20])
    if min(tx, txb, rx, rxb) < 0 or max(tx, txb, rx, rxb) > 100_000_000_000:
        raise ValueError("Zeek counter outside the supported range")
    if parts[8] == "-" and tx + rx != 1:
        return None
    duration = 0.0 if parts[8] == "-" else float(parts[8])
    if not 0 <= duration <= 31_536_000 or start + duration >= 253_402_300_800:
        raise ValueError("Invalid Zeek duration or connection end")
    bucket = math.floor((start + duration) / 60)
    values = [
        1,
        txb,
        rxb,
        tx,
        rx,
        int(parts[11] in FAILED_STATES),
        int(proto == "tcp"),
        int(proto == "udp"),
        int(proto == "icmp"),
        duration,
        LABEL[parts[21]],
    ]
    return (bucket, origin), values


def flow_rows(full):
    # Disk-backed buckets also handle unordered Zeek log rotation and large captures.
    for session, f in iot_logs(full):
        print("Aggregate", session, flush=True)
        with (
            TemporaryDirectory(dir=INTERIM) as tmp,
            closing(sqlite3.connect(tmp + "/buckets.db")) as db,
        ):
            fields = FLOW + ["label"]
            names = ",".join(fields)
            db.execute(
                f"CREATE TABLE windows (ts INTEGER,host TEXT,{names},PRIMARY KEY(ts,host)) WITHOUT ROWID"
            )
            sql = (
                "INSERT INTO windows VALUES("
                + ",".join("?" for _ in range(len(fields) + 2))
                + ") ON CONFLICT(ts,host) DO UPDATE SET "
                + ",".join(f"{k}={k}+excluded.{k}" for k in fields)
            )
            buckets = defaultdict(lambda: [0] * (len(FLOW) + 1))

            def flush(db=db, sql=sql, buckets=buckets):
                db.executemany(sql, ((*key, *values) for key, values in buckets.items()))
                buckets.clear()

            skipped = 0
            count = 0
            validated = False
            for raw in f:
                if raw.startswith(b"#fields"):
                    header = raw.decode("ascii").split()[1:]
                    if header[:4] != ["ts", "uid", "id.orig_h", "id.orig_p"] or header[16:22] != [
                        "orig_pkts",
                        "orig_ip_bytes",
                        "resp_pkts",
                        "resp_ip_bytes",
                        "tunnel_parents",
                        "label",
                    ]:
                        raise ValueError("Unexpected Zeek header")
                    validated = True
                if raw.startswith(b"#"):
                    continue
                if not validated:
                    raise ValueError("No #fields header")
                count += 1
                parsed = closed_flow(raw.decode("ascii").split())
                if parsed is None:
                    skipped += 1
                    continue
                key, values = parsed
                acc = buckets[key]
                for i, v in enumerate(values):
                    acc[i] += v
                if len(buckets) >= 50_000:
                    flush()
            flush()
            print(count, "flow records,", skipped, "skipped", flush=True)
            low, high = db.execute("SELECT min(ts),max(ts) FROM windows").fetchone()
            for ts, *values, label in db.execute(
                f"SELECT ts,{names} FROM windows ORDER BY ts,host"
            ):
                yield [partition((ts - low) / max(1, high - low)), *values, int(label > 0)]


def partition(fraction):
    return "train" if fraction < 0.6 else ("validation" if fraction < 0.8 else "test")


def nbaiot_rows(full):
    for name, label, f in nbaiot_logs(full):
        print("Read", name, flush=True)
        # Separate attack captures across partitions, with contiguous benign segments.
        kind = name.rsplit("/", 1)[-1]
        nrows = None if full else (10_000 if label else 50_000)
        chunks = pd.read_csv(f, usecols=NBI, nrows=nrows, chunksize=8192)
        # Member lengths are bounded. Full mode streams held-out devices instead of splitting rows.
        for i, df in enumerate(chunks):
            if full:
                device = name.split("/")[0]
                split = {"Danmini_Doorbell": "test", "Ecobee_Thermostat": "validation"}.get(
                    device, "train"
                )
            elif label:
                split = {"scan.csv": "validation", "syn.csv": "test"}.get(kind, "train")
            for offset, row in enumerate(df[NBI].itertuples(index=False, name=None)):
                if not full and not label:
                    j = i * 8192 + offset
                    if 29_500 <= j < 30_000 or 39_500 <= j < 40_000:
                        continue
                    split = partition(j / 50_000)
                if all(math.isfinite(x) for x in row):
                    yield [split, *row, label]


CATEGORIES = {
    "Camera": r"camera|smartcam|dropcam|netatmo welcome|baby monitor",
    "Smart Plug": r"wemo switch|smart plug",
    "Sensor": r"sensor|smoke alarm|weather station|smart scale|pressure meter",
    "Smart Light": r"smart bulb",
    "Smart Speaker": r"amazon echo|triby speaker",
    "Mobile Device": r"galaxy tab|android phone|^iphone$",
    "Computer": r"^laptop$|^macbook$",
}


def device_labels(text):
    mapping = {}
    for line in text.splitlines():
        match = re.search(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", line, re.IGNORECASE)
        if not match:
            continue
        name = line[: match.start()].strip()
        for category, pattern in CATEGORIES.items():
            if re.search(pattern, name, re.IGNORECASE):
                mapping[match.group().lower()] = category
                break
    return mapping


def device_rows(full):
    labels = device_labels((RAW / "devices.txt").read_text())
    for day, (name, f) in enumerate(unsw_logs(full)):
        print("Profile", name, flush=True)
        split = partition(day / (20 if full else 5))
        buckets = defaultdict(lambda: [0] * len(DEVICE))
        rows = csv.DictReader(io.TextIOWrapper(f, encoding="utf8"))
        if not {"TIME", "Size", "eth.src", "IP.proto", "port.dst"}.issubset(rows.fieldnames):
            raise ValueError("Unexpected UNSW schema")
        for row in rows:
            mac = row["eth.src"].lower()
            if mac not in labels:
                continue
            size = int(row["Size"])
            proto = row["IP.proto"]
            port = row["port.dst"]
            acc = buckets[(int(row["TIME"]) // 300, mac)]
            values = (
                1,
                size,
                proto == "6",
                proto == "17",
                port == "53",
                port == "123",
                port == "443",
                size <= 96,
                size >= 1000,
            )
            for i, x in enumerate(values):
                acc[i] += x
        for (_, mac), values in sorted(buckets.items()):
            if values[0] >= 5:
                yield [split, *values, labels[mac]]


def process(dataset, full):
    path = PROCESSED / f"{dataset}.csv"
    tmp = path.with_suffix(".tmp")
    counts = Counter()
    with tmp.open("w", newline="", encoding="ascii") as f:
        out = csv.writer(f)
        out.writerow(["split", *CONTRACTS[dataset], "label"])
        for row in {"iot23": flow_rows, "nbaiot": nbaiot_rows, "unsw": device_rows}[dataset](full):
            counts[(row[0], row[-1])] += 1
            out.writerow(row)
    if len({s for s, _ in counts}) != 3:
        raise ValueError(f"{dataset} has insufficient time coverage")
    tmp.replace(path)
    meta = {
        "created_at": now(),
        "mode": "full" if full else "sample",
        "sha256": digest(path),
        "counts": {f"{s}/{k}": v for (s, k), v in sorted(counts.items())},
    }
    save_json(path.with_suffix(".json"), meta)
    print(dataset, meta, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset", choices=["all", *CONTRACTS], default="all")
    p.add_argument("--mode", choices=["sample", "full"], default="sample")
    args = p.parse_args()
    errors = {}
    for name in ["iot23", "unsw", "nbaiot"] if args.dataset == "all" else [args.dataset]:
        try:
            process(name, args.mode == "full")
        except Exception as exc:  # noqa: BLE001 - collect per-source failures and return nonzero
            errors[name] = repr(exc)
            print(name, repr(exc), flush=True)
    if errors:
        raise SystemExit(str(errors))
