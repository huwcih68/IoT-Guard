"""Data, evaluation and interoperability checks. All tiny fixtures are test-only."""

import json
from typing import ClassVar

import numpy as np
import pandas as pd
import pytest
from evaluate import metrics
from preprocess import CONTRACTS, DEVICE, FLOW, NBI, closed_flow, device_labels, partition
from readers import verify
from train import calibrate, check_frame, device_predict, load
from validate_inference import check
from workspace import MODELS, PROCESSED, digest, read_json

ROW = "119.2 u 10.0.0.1 1234 192.0.2.2 443 tcp ssl 1.5 30 20 S0 - - 0 S 3 80 2 70 (empty) Malicious scan"


def test_closed_bucket_uses_end_time_and_no_identifiers():
    key, values = closed_flow(ROW.split())
    assert key == (2, "10.0.0.1")
    assert values == [1, 80, 70, 3, 2, 1, 1, 0, 0, 1.5, 1]
    _, renamed = closed_flow(
        ROW.replace("10.0.0.1", "192.0.2.5").replace("Malicious", "Benign").split()
    )
    assert values[:-1] == renamed[:-1] and renamed[-1] == 0


@pytest.mark.parametrize(
    "input_row", [ROW.replace("Malicious", "Unknown"), "short", ROW.replace("3 80", "3 -42")]
)
def test_bad_schema_and_labels(input_row):
    with pytest.raises(ValueError):
        closed_flow(input_row.split())


def test_missing_is_not_zero():
    assert closed_flow(ROW.replace("3 80", "3 -").split()) is None
    assert closed_flow(ROW.replace("1.5 30", "- 30").split()) is None
    assert closed_flow(ROW.replace("3 80", "3 0").split())[1][1] == 0


def test_features_have_no_labels_or_raw_ids():
    for names in CONTRACTS.values():
        assert not set(names) & {
            "label",
            "target",
            "split",
            "uid",
            "id.orig_h",
            "TIME",
            "device",
            "MAC",
            "IP.src",
        }
        assert len(names) == len(set(names))


def test_contract_order_and_missing_values():
    df = pd.DataFrame([["train", *range(10), 0]], columns=["split", *FLOW, "label"])
    check_frame(df, FLOW)
    with pytest.raises(ValueError):
        check_frame(df, FLOW[::-1])
    df["connections"] = np.nan
    with pytest.raises(ValueError):
        check_frame(df, FLOW)


def test_partitions_do_not_overlap():
    assert [partition(f) for f in (0, 0.59, 0.60, 0.79, 0.8, 1)] == [
        "train",
        "train",
        "validation",
        "validation",
        "test",
        "test",
    ]


def test_f1_calibration_is_deterministic():
    y = np.array([0, 1, 0, 1])
    scores = np.array([0.1, 0.7, 0.3, 0.8])
    assert calibrate(y, scores) == calibrate(y, scores) == 0.7
    with pytest.raises(ValueError):
        calibrate(np.zeros(4), scores)
    with pytest.raises(ValueError):
        calibrate(y, scores * np.nan)


def test_device_label_exclusion_and_rejection():
    assert device_labels(
        "Laptop 01:02:03:04:05:06 Wireless\nMacBook/Iphone 01:02:03:04:05:07 Wired"
    ) == {"01:02:03:04:05:06": "Computer"}
    assert list(
        device_predict(np.array([[0.6, 0.4], [0.35, 0.65]]), ["Camera", "Sensor"], 0.65)
    ) == ["Unknown", "Sensor"]


def test_metrics_do_not_conflate_score_and_probability():
    result = metrics([0, 1, 0, 1], [0, 1, 1, 0], [-20, 30, 8, 2])
    assert result["confusion_matrix"] == [[1, 1], [1, 1]]
    assert result["fpr"] == result["fnr"] == result["f1"] == 0.5


def test_tampering_detected(tmp_path):
    path = tmp_path / "fixture"
    path.write_bytes(b"abc")
    meta = {"file": "fixture", "sha256": digest(path), "bytes": 3, "publisher_md5": None}
    (tmp_path / "fixture.json").write_text(json.dumps(meta))
    assert verify(path) == meta
    path.write_bytes(b"abd")
    with pytest.raises(ValueError):
        verify(path)


def test_release_guards_and_native_artifacts():
    registry = read_json(MODELS / "model_registry.json")
    assert all(m["status"] == "Offline Only" for m in registry["models"])
    for m in registry["models"]:
        assert m["features"] in [FLOW, NBI, DEVICE]
        assert len(m["features"]) == len(m["units"])
        if m["id"] == "autoencoder":
            assert digest(MODELS / "autoencoder.onnx") == m["onnx_sha256"]
            assert digest(MODELS / "autoencoder.json") == m["sha256"]
        if m["id"] == "random_forest":
            assert digest(MODELS / "random_forest.json") == m["native_sha256"]


def test_onnx_on_exported_vectors():
    m = read_json(MODELS / "autoencoder.json")
    x = np.array([v["input"] for v in m["vectors"]])
    expected = np.array([v["score"] for v in m["vectors"]])
    assert check(x, expected, m["threshold"])["decision_mismatches"] == 0


@pytest.mark.skipif(not (PROCESSED / "iot23.csv").exists(), reason="requires verified local data")
def test_duplicate_accounting_and_reproducible_partition():
    meta = read_json(PROCESSED / "iot23.json")
    a, summary = load("iot23", meta["mode"])
    b, _ = load("iot23", meta["mode"])
    for (x, y), (xx, yy) in zip(a, b, strict=True):
        np.testing.assert_array_equal(x, xx)
        np.testing.assert_array_equal(y, yy)
    training = set(map(tuple, a[0][0]))
    assert summary["repeated_test_vectors"] == sum(row in training for row in map(tuple, a[2][0]))


def test_broken_sample_cannot_report_success(tmp_path):
    from verify_datasets import required_inputs, verify_inputs

    assert len(list(required_inputs("all", "sample"))) == 8
    assert len(list(required_inputs("all", "full"))) == 23
    with pytest.raises(FileNotFoundError):
        verify_inputs("all", "sample", tmp_path)


def test_resume_requires_correct_range(monkeypatch, tmp_path):
    import io

    import download_datasets as download

    class Reply(io.BytesIO):
        status = 206
        headers: ClassVar = {"Content-Range": "bytes 1-3/4"}

    class Opener:
        def open(self, request, timeout):
            assert request.get_header("Range") == "bytes=2-3"
            return Reply(b"bcd")

    monkeypatch.setattr(download, "RAW", tmp_path)
    monkeypatch.setattr(download, "build_opener", lambda _: Opener())
    part = tmp_path / "example.part"
    part.write_bytes(b"ab")
    with pytest.raises(ValueError, match="Incorrect partial"):
        download.fetch("example", "https://example.test/data", "CC-BY-4.0", 4)
    assert part.read_bytes() == b"ab"
    Reply.headers = {"Content-Range": "bytes 2-3/4"}
    monkeypatch.setattr(Opener, "open", lambda self, request, timeout: Reply(b"cd"))
    download.fetch("example", "https://example.test/data", "CC-BY-4.0", 4)
    assert (tmp_path / "example").read_bytes() == b"abcd"


def test_onnx_forest_matches_exported_holdout():
    m = read_json(MODELS / "random_forest.json")
    x = np.array([x for x, _ in m["vectors"]], dtype=np.float64)
    expected = np.array([score for _, score in m["vectors"]])
    registry = read_json(MODELS / "model_registry.json")
    meta = next(row for row in registry["models"] if row["id"] == "random_forest")
    assert digest(MODELS / "random_forest.onnx") == meta["onnx_sha256"]
    assert check(x, expected, m["threshold"], key="random_forest")["decision_mismatches"] == 0


def test_reject_cycle_before_onnx_export(tmp_path):
    from forest_onnx import export_rf

    model = {"trees": [[[0, 0, 0, 0, 0]]], "features": FLOW, "format": "iotguard-rf-v1"}
    (tmp_path / "random_forest.json").write_text(json.dumps(model))
    with pytest.raises(ValueError, match="Invalid tree"):
        export_rf(tmp_path)
