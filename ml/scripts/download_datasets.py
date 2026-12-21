"""Download public research inputs from a fixed URL allowlist. Nothing is executed."""

import argparse
import re
import shutil
import time
import zipfile
from datetime import date, timedelta
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from workspace import RAW, digest, now, read_json, save_json

IOT = "https://zenodo.org/api/records/4743746/files/iot_23_datasets_full.tar.gz/content"
NBI = "https://archive.ics.uci.edu/static/public/442/detection+of+iot+botnet+attacks+n+baiot.zip"
UNSW = "https://iotanalytics.unsw.edu.au/"
MIB = 1024**2


class HTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlparse(newurl).scheme != "https":
            raise ValueError("Insecure redirect refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(filename: str, url: str, license: str, limit: int | None = None, md5: str | None = None):
    path = RAW / filename
    record = RAW / (filename + ".json")
    if path.exists() and record.exists():
        expected = read_json(record)
        if expected["url"] != url or digest(path) != expected["sha256"]:
            raise ValueError(f"File changed, refusing overwrite: {path}")
        print("Verified cached", filename, flush=True)
        return
    part = RAW / (filename + ".part")
    if path.exists():
        raise FileExistsError(f"{path} has no provenance")
    if shutil.disk_usage(RAW).free < (limit or (22_000 if md5 else 2_000) * MIB) + 300 * MIB:
        raise OSError("Insufficient space including reserve")
    # Reuse cached prefix when switching to full mode on range-capable hosts.
    prefix_name = {"iot23.tar.gz": "iot23.prefix.gz", "nbaiot.zip": "nbaiot.prefix"}.get(filename)
    if prefix_name and not part.exists() and (RAW / prefix_name).is_file():
        cached = RAW / prefix_name
        info = read_json(RAW / (prefix_name + ".json"))
        if info["url"] == url and info["sha256"] == digest(cached):
            shutil.copyfile(cached, part)
    # Byte ranges are checked before appending. Servers without range support restart.
    for attempt in range(4):
        start = part.stat().st_size if part.exists() else 0
        if start == limit:
            break
        try:
            req = Request(
                url,
                headers={
                    "User-Agent": "IoTGuardResearch/1",
                    "Accept-Encoding": "identity",
                    "Range": f"bytes={start}-{limit - 1 if limit else ''}",
                },
            )
            with build_opener(HTTPSRedirect).open(req, timeout=90) as r:
                cr = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", r.headers.get("Content-Range", ""))
                if r.status == 206:
                    if not cr or int(cr[1]) != start:
                        raise ValueError("Incorrect partial response")
                    target = int(cr[3])
                elif r.status == 200:
                    start = 0
                    target = int(r.headers.get("Content-Length", 0)) or None
                else:
                    raise ValueError("Unexpected HTTP response")
                target = limit if limit and (not target or limit < target) else target
                if target and shutil.disk_usage(RAW).free < target - start + 300 * MIB:
                    raise OSError("Insufficient disk")
                with part.open("ab" if start else "wb") as out:
                    n = start
                    while not target or n < target:
                        data = r.read(min(MIB, target - n) if target else MIB)
                        if not data:
                            break
                        out.write(data)
                        n += len(data)
                        if n // MIB % 16 == 0 or n == target:
                            print(filename, n, "/", target or "unknown", flush=True)
                        if shutil.disk_usage(RAW).free < 300 * MIB:
                            raise OSError("Disk reserve reached")
                if target and n != target:
                    raise OSError(f"Short response: {n}/{target}")
            break
        except (OSError, TimeoutError) as exc:
            print(filename, exc, flush=True)
            if attempt == 3:
                raise
            time.sleep(2**attempt)
    if md5 and digest(part, "md5") != md5:
        raise ValueError("Publisher checksum failed")
    if filename.endswith(".zip") and not zipfile.is_zipfile(part):
        raise ValueError("Corrupt ZIP")
    if filename.endswith(".gz"):
        with part.open("rb") as f:
            if f.read(2) != b"\x1f\x8b":
                raise ValueError("Invalid gzip")
    if filename == "devices.txt" and "MAC ADDRESS" not in part.read_text():
        raise ValueError("Invalid labels")
    meta = {
        "file": filename,
        "url": url,
        "license": license,
        "downloaded_at": now(),
        "bytes": part.stat().st_size,
        "sha256": digest(part),
        "publisher_md5": md5,
        "prefix_bytes": limit,
    }
    save_json(record, meta)
    part.replace(path)


def download(dataset, mode):
    full = mode == "full"
    if dataset == "iot23":
        fetch(
            "iot23.tar.gz" if full else "iot23.prefix.gz",
            IOT,
            "CC-BY-4.0",
            None if full else 48 * MIB,
            "7132e603f9750b8580b6cebdbcd43e9c" if full else None,
        )
    elif dataset == "nbaiot":
        fetch(
            "nbaiot.zip" if full else "nbaiot.prefix", NBI, "CC-BY-4.0", None if full else 210 * MIB
        )
    elif dataset == "unsw":
        fetch("devices.txt", UNSW + "resources/List_Of_Devices.txt", "MIT-0")
        for i in range(20 if full else 5):
            name = (date(2016, 9, 23) + timedelta(days=i)).strftime("%y-%m-%d") + ".csv.zip"
            fetch(name, UNSW + "iottestbed/csv/" + name, "MIT-0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", choices=["iot23", "nbaiot", "unsw", "all"], default="all")
    parser.add_argument("--mode", choices=["sample", "full"], default="sample")
    args = parser.parse_args()
    errors = {}
    for dataset in ["iot23", "unsw", "nbaiot"] if args.dataset == "all" else [args.dataset]:
        try:
            download(dataset, args.mode)
        except Exception as exc:  # noqa: BLE001 - collect per-source failures and return nonzero
            errors[dataset] = str(exc)
            print(dataset, exc, flush=True)
    if errors:
        raise SystemExit(str(errors))
