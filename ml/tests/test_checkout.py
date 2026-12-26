"""Guard exact model bytes and migration checksums across Git checkout settings."""

import shutil
import subprocess

import pytest
from workspace import ML, MODELS, digest, read_json

ROOT = ML.parent
GIT = shutil.which("git")


def git(*args):
    return subprocess.run(
        [GIT, *args], cwd=ROOT, capture_output=True, check=True, text=True, timeout=15
    ).stdout.strip()


def test_all_portable_registry_digests_match():
    for entry in read_json(MODELS / "model_registry.json")["models"]:
        primary = MODELS / entry["artifact"]
        # Python-only pickle containers are deliberately excluded from version control.
        if primary.suffix != ".joblib":
            assert digest(primary) == entry["sha256"], primary.name
        if "native_sha256" in entry:
            assert digest(MODELS / (entry["id"] + ".json")) == entry["native_sha256"]
        if "onnx_sha256" in entry:
            assert digest(MODELS / (entry["id"] + ".onnx")) == entry["onnx_sha256"]


@pytest.mark.skipif(not GIT or not (ROOT / ".git").exists(), reason="Git checkout required")
def test_git_clean_filters_preserve_artifact_and_migration_bytes():
    artifacts = sorted(p for p in MODELS.iterdir() if p.suffix in {".json", ".onnx", ".ubj"})
    migrations = sorted((ROOT / "src-tauri/migrations").glob("*.sql"))
    assert artifacts and migrations
    for path in artifacts + migrations:
        name = path.relative_to(ROOT).as_posix()
        if path in artifacts:
            # A compact JSON file might lack line breaks today. Guard future exports too.
            assert git("check-attr", "text", "--", name).endswith(": text: unset"), name
        else:
            assert git("check-attr", "eol", "--", name).endswith(": eol: lf"), name
        # hash-object without -w does not write objects or update the index.
        raw = git("hash-object", "--no-filters", name)
        filtered = git("hash-object", "--path=" + name, name)
        assert filtered == raw, name
