"""Create anonymized Zeek rows and sklearn references from the verified IoT-23 sample."""

import json
from collections import defaultdict

import numpy as np
from preprocess import closed_flow
from readers import iot_logs
from workspace import ML, MODELS, PROCESSED, read_json, save_json

FIXTURES = ML.parent / "tests" / "fixtures"


def select_minute():
    # Locate a distinctive benign flow in the first held-out minute of the sample.
    for _, stream in iot_logs():
        for raw in stream:
            if b"\t3.673415\t" in raw and not raw.startswith(b"#"):
                key, _ = closed_flow(raw.decode("ascii").split())
                return key[0]
    raise ValueError("Reference minute not found")


def make_fixture():
    registry = read_json(MODELS / "model_registry.json")
    if registry["mode"] != "sample":
        raise ValueError("Requires sample training")
    first = select_minute()
    groups = defaultdict(list)
    for _, stream in iot_logs():
        for raw in stream:
            if raw.startswith(b"#"):
                continue
            p = raw.decode("ascii").split()
            if float(p[0]) >= (first + 2) * 60:
                continue
            parsed = closed_flow(p)
            if parsed and first <= parsed[0][0] < first + 2:
                key, values = parsed
                groups[key].append((p, values[:-1]))
    print("Anonymizing", len(groups), "windows from the official holdout")
    rows = []
    expected = []
    with np.load(PROCESSED / "holdout.npz", allow_pickle=False) as saved:
        for i, ((minute, host), observations) in enumerate(sorted(groups.items())):
            origin = f"192.0.2.{i + 1}"
            vector = np.sum([part for _, part in observations], axis=0)
            np.testing.assert_allclose(vector, saved["autoencoder_x"][i], rtol=1e-10, atol=1e-10)
            expected.append(
                {"origin": origin, "ts": minute * 60000, "input": vector.tolist(), "index": i}
            )
            for p, _ in observations:
                event = {
                    "_path": "conn",
                    "ts": float(p[0]),
                    "id.orig_h": origin,
                    "id.resp_h": "198.51.100.2",
                    "proto": p[6],
                    "conn_state": p[11],
                    "orig_pkts": int(p[16]),
                    "orig_ip_bytes": int(p[17]),
                    "resp_pkts": int(p[18]),
                    "resp_ip_bytes": int(p[19]),
                }
                if p[8] != "-":
                    event["duration"] = float(p[8])
                rows.append(event)
    output = FIXTURES / "zeek-ml.jsonl"
    with output.open("w", encoding="ascii", newline="\n") as f:
        for row in sorted(rows, key=lambda x: x["ts"]):
            f.write(json.dumps(row, separators=(",", ":")) + "\n")
    save_json(FIXTURES / "zeek-ml-expected.json", expected)
    print(len(rows), "conn records")


def reference(records, models):
    # Compare the same indexes as the forest's bounded parity export.
    xs = records["autoencoder_x"]
    idx = np.linspace(0, len(xs) - 1, min(4096, len(xs)), dtype=int)
    scores = {
        "autoencoder": records["autoencoder_scores"][idx].tolist(),
        "random_forest": records["random_forest_scores"][idx].tolist(),
    }
    save_json(models / "holdout_scores.json", scores)


if __name__ == "__main__":
    make_fixture()
    with np.load(PROCESSED / "holdout.npz", allow_pickle=False) as f:
        reference(f, MODELS)
