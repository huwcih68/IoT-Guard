"""Paths and atomic writes for the isolated research workspace."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

ML = Path(__file__).resolve().parents[1]
DATA = ML.parent / "datasets"
RAW = DATA / "raw"
INTERIM = DATA / "interim"
PROCESSED = DATA / "processed"
REPORTS = ML / "reports"
MODELS = ML / "models"
for path in (RAW, INTERIM, PROCESSED, REPORTS, MODELS):
    path.mkdir(exist_ok=True, parents=True)


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def digest(path, algorithm="sha256"):
    with path.open("rb") as f:
        return hashlib.file_digest(f, algorithm).hexdigest()


def save_json(path, value):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(
        json.dumps(value, indent=2, allow_nan=False, ensure_ascii=False) + "\n", encoding="utf8"
    )
    temp.replace(path)


def read_json(path):
    return json.loads(path.read_text(encoding="utf8"))
