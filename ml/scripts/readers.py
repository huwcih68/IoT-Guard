"""Read only known data members. Never extract paths or payload captures from archives."""

import os
import re
import tarfile
import zipfile
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryFile

from workspace import INTERIM, RAW, REPORTS, digest, read_json


def verify(path):
    meta = read_json(path.with_name(path.name + ".json"))
    if (
        path.name != meta["file"]
        or path.stat().st_size != meta["bytes"]
        or digest(path) != meta["sha256"]
    ):
        raise ValueError(f"Provenance mismatch: {path.name}")
    if meta["publisher_md5"] and digest(path, "md5") != meta["publisher_md5"]:
        raise ValueError("Publisher MD5 mismatch")
    recorded = {m["file"]: m for m in read_json(REPORTS / "sample_sources.json")}
    if path.name in recorded and any(
        recorded[path.name][key] != meta[key] for key in ("bytes", "sha256", "url", "license")
    ):
        raise ValueError(f"Input differs from the recorded sample: {path.name}")
    if path.name == "iot23.tar.gz" and meta["publisher_md5"] != "7132e603f9750b8580b6cebdbcd43e9c":
        raise ValueError("Unexpected Zenodo digest")
    return meta


def iot_logs(full=False):
    archive = RAW / ("iot23.tar.gz" if full else "iot23.prefix.gz")
    verify(archive)
    with tarfile.open(archive, mode="r|gz", bufsize=1024 * 512) as tf:
        for m in tf:
            if not (m.isfile() and m.name.endswith("/bro/conn.log.labeled")):
                continue
            session = m.name.split("/")[-3]
            if not re.fullmatch(r"CTU-[A-Za-z0-9-]+", session):
                raise ValueError("Unknown capture")
            with tf.extractfile(m) as f:
                yield session, f
            if not full:
                return


def libarchive_module():
    if os.name == "nt":
        dll = Path(os.environ["SystemRoot"]) / "System32" / "archiveint.dll"
        if dll.is_file():
            os.environ["LIBARCHIVE"] = str(dll)
    import libarchive

    return libarchive


@contextmanager
def member_file(entry):
    if not entry.isfile or not 0 < entry.size < 600_000_000:
        raise ValueError("Invalid member or size")
    with TemporaryFile(dir=INTERIM) as f:
        for block in entry.get_blocks(block_size=1024 * 256):
            f.write(block)
            if f.tell() > entry.size:
                raise ValueError("Invalid size")
        if f.tell() != entry.size:
            raise ValueError("Truncated member")
        f.seek(0)
        yield f


def nbaiot_logs(full=False):
    archive = RAW / ("nbaiot.zip" if full else "nbaiot.prefix")
    verify(archive)
    libarchive = libarchive_module()
    with libarchive.file_reader(str(archive), format_name="zip", block_size=1024 * 256) as files:
        for entry in files:
            name = entry.pathname
            if name.endswith("/benign_traffic.csv"):
                with member_file(entry) as f:
                    yield name, 0, f
            elif name.endswith(("/mirai_attacks.rar", "/gafgyt_attacks.rar")):
                with (
                    member_file(entry) as rar,
                    libarchive.stream_reader(rar, block_size=1024 * 256) as members,
                ):
                    for member in members:
                        if member.pathname.endswith(".csv"):
                            with member_file(member) as f:
                                yield name + "/" + member.pathname, 1, f
                if not full:
                    return


def unsw_logs(full=False):
    verify(RAW / "devices.txt")
    files = sorted(RAW.glob("16-*.csv.zip"))
    expected = 20 if full else 5
    if len(files) < expected:
        raise FileNotFoundError(f"{expected} UNSW traces required")
    for path in files[:expected]:
        verify(path)
        with zipfile.ZipFile(path) as z:
            member = z.getinfo(path.stem)
            if member.file_size > 1_000_000_000:
                raise ValueError("Unexpected size")
            with z.open(member) as f:
                yield path.stem, f
