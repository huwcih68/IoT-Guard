"""Measure held-out performance excluding feature vectors already seen during fitting."""

import numpy as np
import pandas as pd
from evaluate import metrics
from train import NAMES, load
from workspace import MODELS, PROCESSED, REPORTS, read_json, save_json


def audit():
    registry = read_json(MODELS / "model_registry.json")
    report = {"run_id": registry["run_id"], "datasets": {}}
    with np.load(PROCESSED / "holdout.npz", allow_pickle=False) as records:
        for name in registry["datasets"]:
            parts, _meta = load(name, registry["mode"])
            x = parts[0][0]
            t = parts[2][0]
            train_hash = pd.util.hash_pandas_object(pd.DataFrame(x), index=False)
            test_hash = pd.util.hash_pandas_object(pd.DataFrame(t), index=False)
            novel = ~test_hash.isin(train_hash).to_numpy()
            row = {"seen": int((~novel).sum()), "unseen": int(novel.sum()), "metrics": {}}
            for m in registry["models"] + registry["baselines"]:
                if m["dataset"] != NAMES[name] or not novel.any():
                    continue
                key = m["id"]
                row["metrics"][key] = metrics(
                    records[key + "_y"][novel],
                    records[key + "_pred"][novel],
                    records[key + "_scores"][novel],
                    m["metrics"].get("classes"),
                )
            report["datasets"][name] = row
            print(
                name,
                row["seen"],
                row["unseen"],
                {k: round(v["f1"], 5) for k, v in row["metrics"].items()},
            )
    save_json(REPORTS / "novel_vectors.json", report)


if __name__ == "__main__":
    audit()
