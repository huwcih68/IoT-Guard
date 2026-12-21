"""Test raw, ordered inputs against sklearn's untouched test predictions."""

import numpy as np
import onnxruntime as ort
from workspace import MODELS, PROCESSED, digest, read_json


def check(x, expected, threshold, models=MODELS, key="autoencoder"):
    if key not in ("autoencoder", "random_forest"):
        raise ValueError("Unsupported model")
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    runtime = ort.InferenceSession(
        str(models / (key + ".onnx")), sess_options=options, providers=["CPUExecutionProvider"]
    )
    actual = runtime.run(["score"], {"x": x})[0]
    if not np.isfinite(actual).all():
        raise ValueError("Nonfinite predictions")
    np.testing.assert_allclose(actual, expected, rtol=1e-7, atol=1e-7)
    np.testing.assert_array_equal(actual >= threshold, expected >= threshold)
    return {
        "runtime": "ONNX Runtime CPU",
        "rows": len(x),
        "max_absolute_error": float(abs(actual - expected).max()),
        "max_relative_error": float(
            (abs(actual - expected) / np.maximum(abs(expected), 1e-7)).max()
        ),
        "decision_mismatches": 0,
    }


if __name__ == "__main__":
    metadata = read_json(MODELS / "model_registry.json")["models"]
    with np.load(PROCESSED / "holdout.npz", allow_pickle=False) as f:
        for key in ("autoencoder", "random_forest"):
            model = next(m for m in metadata if m["id"] == key)
            if digest(MODELS / (key + ".onnx")) != model["onnx_sha256"]:
                raise ValueError("Checksum mismatch")
            print(key, check(f["autoencoder_x"], f[key + "_scores"], model["threshold"], key=key))
