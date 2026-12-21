"""Verify each required input, detecting missing files as well as changed bytes."""

import argparse
from datetime import date, timedelta

from readers import verify
from workspace import RAW


def required_inputs(dataset, mode):
    full = mode == "full"
    if dataset in ("all", "iot23"):
        yield "iot23.tar.gz" if full else "iot23.prefix.gz"
    if dataset in ("all", "nbaiot"):
        yield "nbaiot.zip" if full else "nbaiot.prefix"
    if dataset in ("all", "unsw"):
        yield "devices.txt"
        for i in range(20 if full else 5):
            yield (date(2016, 9, 23) + timedelta(days=i)).strftime("%y-%m-%d") + ".csv.zip"


def verify_inputs(dataset, mode, raw=RAW):
    for name in required_inputs(dataset, mode):
        meta = verify(raw / name)
        print(name, meta["bytes"], meta["license"], meta["sha256"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", choices=["iot23", "nbaiot", "unsw", "all"], default="all")
    parser.add_argument("--mode", choices=["sample", "full"], default="sample")
    args = parser.parse_args()
    verify_inputs(args.dataset, args.mode)
