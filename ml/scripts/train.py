"""Fit independent offline pipelines. No external code, models or predictions are loaded."""

import argparse
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import uuid4

import joblib
import numpy as np
import pandas as pd
import psutil
import xgboost
from evaluate import metrics, publish
from export_forest import export_forest
from export_onnx import export, export_rf
from preprocess import CONTRACTS, UNITS
from scoring_fixture import reference
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import f1_score, precision_recall_curve
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits
from validate_inference import check
from workspace import MODELS, PROCESSED, REPORTS, digest, now, read_json, save_json
from xgboost import XGBClassifier

SEED = 1729
NAMES = {"iot23": "IoT-23", "nbaiot": "N-BaIoT", "unsw": "UNSW IoT Traffic Traces"}
SOURCES = {
    "iot23": "IoT-23 closed-origin 60s v1",
    "nbaiot": "N-BaIoT damped statistics v1",
    "unsw": "UNSW origin packet 300s v1",
}


def gpu_device():
    if not xgboost.build_info().get("USE_CUDA"):
        return "cpu"
    # Avoid executing a command from the working directory or from an untrusted PATH.
    cli = next(
        (
            path
            for path in [
                Path("C:/Windows/System32/nvidia-smi.exe"),
                Path("C:/Program Files/NVIDIA Corporation/NVSMI/nvidia-smi.exe"),
                Path("/usr/bin/nvidia-smi"),
            ]
            if path.is_absolute() and path.is_file()
        ),
        None,
    )
    if cli:
        try:
            res = subprocess.run(
                [cli, "--query-gpu=name", "--format=csv,noheader"],
                capture_output=True,
                timeout=5,
                check=True,
            )
            if res.stdout.strip():
                return "cuda"
        except (subprocess.SubprocessError, OSError):
            pass
    return "cpu"


def calibrate(y, scores):
    if set(y) != {0, 1} or not np.isfinite(scores).all():
        raise ValueError("Validation needs finite scores and both classes")
    p, r, t = precision_recall_curve(y, scores)
    f = 2 * p[:-1] * r[:-1] / np.maximum(p[:-1] + r[:-1], 1e-12)
    return float(t[np.argmax(f)])


def check_frame(df, features):
    if list(df) != ["split", *features, "label"]:
        raise ValueError("Feature contract mismatch")
    if not df["split"].isin(["train", "validation", "test"]).all():
        raise ValueError("Invalid partition")
    if df.isna().any().any() or not np.isfinite(df[features].values).all():
        raise ValueError("Incomplete inputs")


def load(dataset, mode):
    path = PROCESSED / (dataset + ".csv")
    meta = read_json(path.with_suffix(".json"))
    if digest(path) != meta["sha256"] or meta["mode"] != mode:
        raise ValueError(f"Run preprocess.py --mode {mode} --dataset {dataset}")
    names = CONTRACTS[dataset]
    # The ingest path streams all source rows. Bound the full-mode estimator working set
    # by reproducible uniform priority sampling within partitions, never across them.
    rng = np.random.default_rng(SEED)
    partitions = {}
    for df in pd.read_csv(path, chunksize=50_000):
        check_frame(df, names)
        df["rank"] = rng.random(len(df))
        for key, group in df.groupby("split"):
            combined = pd.concat([partitions[key], group]) if key in partitions else group
            partitions[key] = (
                combined.nsmallest(250_000, "rank") if len(combined) > 250_000 else combined
            )
    parts = []
    for split in ("train", "validation", "test"):
        part = partitions[split]
        x = part[names].to_numpy(dtype=np.float64)
        y = part.label.to_numpy(dtype=str if dataset == "unsw" else int)
        if dataset != "unsw" and (set(part.label) != {0, 1} or set(y) != {0, 1}):
            raise ValueError("Expected both labels")
        parts.append((x, y))
    train_hash = set(pd.util.hash_pandas_object(partitions["train"][names], index=False))
    overlap = int(
        pd.util.hash_pandas_object(partitions["test"][names], index=False).isin(train_hash).sum()
    )
    meta.update(n_used=[len(y) for _, y in parts], repeated_test_vectors=overlap)
    return parts, meta


def device_predict(prob, classes, threshold):
    p = np.asarray(classes, dtype=str)[prob.argmax(axis=1)]
    return np.where(prob.max(axis=1) >= threshold, p, "Unknown")


def artifact(key, obj, models):
    # Archive only objects trained in this process. No joblib.load exists in the toolchain.
    path = models / (key + ".joblib")
    joblib.dump(obj, path, compress=3)
    return path


def metadata(dataset, key, path, threshold, elapsed, evaluation, valid, importance, pre):
    features = CONTRACTS[dataset]
    return {
        "id": key,
        "version": "1.0",
        "dataset": NAMES[dataset],
        "status": "Offline Only",
        "trained_at": now(),
        "features": features,
        "units": [UNITS.get(k, "count") for k in features],
        "dtype": "float64",
        "source": SOURCES[dataset],
        "preprocessing": pre,
        "missing": "reject incomplete vectors",
        "threshold": threshold,
        "training_seconds": elapsed,
        "size_bytes": path.stat().st_size,
        "artifact": path.name,
        "sha256": digest(path),
        "rss_bytes": psutil.Process().memory_info().rss,
        "metrics": evaluation,
        "validation_f1": valid,
        "importance": importance,
    }


def store(records, key, y, pred, scores):
    records[key + "_y"] = y
    records[key + "_pred"] = pred
    records[key + "_scores"] = scores


def measure(fn, n):
    start = perf_counter()
    value = fn()
    return value, (perf_counter() - start) * 1e6 / n


def train_binary(dataset, parts, report, records, models_dir):
    (x, y), (v, vy), (t, ty) = parts
    forest = RandomForestClassifier(
        n_estimators=80,
        max_depth=12,
        min_samples_leaf=3,
        class_weight="balanced",
        random_state=SEED,
        n_jobs=2,
    )
    models = {
        "random_forest": forest,
        "xgboost": XGBClassifier(
            n_estimators=70,
            max_depth=4,
            learning_rate=0.08,
            n_jobs=2,
            tree_method="hist",
            device=report["device"],
            random_state=SEED,
            scale_pos_weight=float((y == 0).sum() / (y == 1).sum()),
        ),
        "isolation_forest": IsolationForest(n_estimators=80, random_state=SEED, n_jobs=2),
        "autoencoder": MLPRegressor(
            hidden_layer_sizes=(8, 4, 8),
            activation="relu",
            max_iter=300,
            random_state=SEED,
            batch_size=256,
        ),
    }
    classified = {}
    for kind, m in models.items():
        key = ("" if dataset == "iot23" else dataset + "_") + kind
        print("Training", key, flush=True)
        start = perf_counter()
        pre = {"kind": "identity"}
        importance = {}
        if kind == "autoencoder":
            scaler = StandardScaler().fit(x[y == 0])
            clean = scaler.transform(x[y == 0])
            m.fit(clean, clean)
            pre = {
                "kind": "standardize",
                "mean": scaler.mean_.tolist(),
                "scale": scaler.scale_.tolist(),
            }

            def residual(a, scaler=scaler, m=m):
                z = scaler.transform(a)
                return (m.predict(z) - z) ** 2

            def score(a, residual=residual):
                return residual(a).mean(axis=1)
        elif kind == "isolation_forest":
            m.fit(x[y == 0])

            def score(a, m=m):
                return -m.score_samples(a)
        else:
            m.fit(x, y)
            importance = dict(zip(CONTRACTS[dataset], map(float, m.feature_importances_)))

            def score(a, m=m):
                return m.predict_proba(a)[:, 1]

        elapsed = perf_counter() - start
        vs = score(v)
        threshold = calibrate(vy, vs)
        valid = float(f1_score(vy, vs >= threshold))
        scores, latency = measure(lambda: score(t), len(t))
        pred = (scores >= threshold).astype(int)
        evaluation = metrics(ty, pred, scores)
        evaluation["inference_us"] = latency
        store(records, key, ty, pred, scores)
        if kind in ("random_forest", "xgboost"):
            classified[key] = (vs, scores)
        if kind == "autoencoder":
            deviations = residual(t).mean(axis=0)
            importance = dict(
                zip(CONTRACTS[dataset], (deviations / max(deviations.sum(), 1e-12)).tolist())
            )
            path = models_dir / (key + ".json")
            values = {
                "mean": pre["mean"],
                "scale": pre["scale"],
                "weights": [w.tolist() for w in m.coefs_],
                "biases": [b.tolist() for b in m.intercepts_],
                "threshold": threshold,
                "vectors": [
                    {"input": t[i].tolist(), "score": float(scores[i])}
                    for i in np.linspace(0, len(t) - 1, 16, dtype=int)
                ],
            }
            save_json(path, values)
        elif kind == "xgboost":
            path = models_dir / (key + ".ubj")
            m.save_model(path)
        else:
            path = artifact(key, m, models_dir)
        entry = metadata(dataset, key, path, threshold, elapsed, evaluation, valid, importance, pre)
        if kind == "autoencoder":
            entry["iterations"] = m.n_iter_
            entry["iteration_limit"] = m.max_iter
        if key == "random_forest":
            entry["native_sha256"] = export_forest(
                m, CONTRACTS[dataset], threshold, t, scores, models_dir
            )
            try:
                entry["onnx_sha256"] = export_rf(models_dir)
                entry["onnx_parity"] = check(t, scores, threshold, models_dir, key)
            except (ValueError, AssertionError) as exc:
                entry["onnx_status"] = "Unsupported: " + str(exc)[:160]
                entry.pop("onnx_sha256", None)
        if key == "autoencoder":
            records["autoencoder_x"] = t
            entry["onnx_sha256"] = export(values, models_dir)
            entry["onnx_parity"] = check(t, scores, threshold, models_dir)
        report["models"].append(entry)
        print(key, "test F1", evaluation["f1"], flush=True)
    if dataset == "iot23":
        chosen = max(
            (m for m in report["models"] if m["id"] in classified),
            key=lambda m: (m["validation_f1"], -m["size_bytes"]),
        )
        report["selected"] = chosen["id"]
        mv, mt = classified[chosen["id"]]
        # Fixed IOT-009-like comparator, independent from model fit.
        field = CONTRACTS["iot23"].index("failed_connections")
        rule = (t[:, field] >= 10).astype(float)
        hybrid_v = 0.65 * mv + 0.35 * (v[:, field] >= 10)
        hybrid = 0.65 * mt + 0.35 * rule
        for key, scores, threshold in [
            ("rule_failed_ge_10", rule, 0.5),
            ("hybrid", hybrid, calibrate(vy, hybrid_v)),
        ]:
            pred = (scores >= threshold).astype(int)
            store(records, key, ty, pred, scores)
            report["baselines"].append(
                {
                    "id": key,
                    "dataset": NAMES[dataset],
                    "threshold": threshold,
                    "metrics": metrics(ty, pred, scores),
                }
            )


def train_device(parts, report, records, models_dir):
    (x, y), (v, vy), (t, ty) = parts
    accepted = [label for label, n in Counter(y).items() if n >= 100]
    mask = np.isin(y, accepted)
    if len(accepted) < 2:
        raise ValueError("Insufficient supported groups")
    start = perf_counter()
    m = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        min_samples_leaf=3,
        class_weight="balanced",
        random_state=SEED,
        n_jobs=2,
    ).fit(x[mask], y[mask])
    elapsed = perf_counter() - start
    threshold = 0.65
    labels = [*m.classes_, "Unknown"]
    expected = np.where(np.isin(ty, accepted), ty, "Unknown")
    valid = np.where(np.isin(vy, accepted), vy, "Unknown")
    vp = device_predict(m.predict_proba(v), m.classes_, threshold)
    probs, latency = measure(lambda: m.predict_proba(t), len(t))
    pred = device_predict(probs, m.classes_, threshold)
    evaluation = metrics(expected, pred, classes=labels)
    evaluation["inference_us"] = latency
    key = "device_classifier"
    store(records, key, expected, pred, probs)
    report["models"].append(
        metadata(
            "unsw",
            key,
            artifact(key, m, models_dir),
            threshold,
            elapsed,
            evaluation,
            float(f1_score(valid, vp, average="weighted")),
            dict(zip(CONTRACTS["unsw"], m.feature_importances_.tolist())),
            {"kind": "identity", "classes": labels},
        )
    )


def _fit(mode, only_primary, stage):
    models_dir = stage / "models"
    reports_dir = stage / "reports"
    models_dir.mkdir()
    reports_dir.mkdir()
    report = {
        "run_id": uuid4().hex,
        "seed": SEED,
        "mode": mode,
        "models": [],
        "baselines": [],
        "datasets": {},
        "device": gpu_device(),
        "started_at": now(),
    }
    records = {}
    for dataset in ["iot23"] if only_primary else ["iot23", "nbaiot", "unsw"]:
        parts, summary = load(dataset, mode)
        report["datasets"][dataset] = summary
        if dataset == "unsw":
            train_device(parts, report, records, models_dir)
        else:
            train_binary(dataset, parts, report, records, models_dir)
    reference(records, models_dir)
    np.savez_compressed(stage / "holdout.npz", **records)
    report["finished_at"] = now()
    publish(report, reports_dir)
    save_json(models_dir / "model_registry.json", report)
    save_json(
        reports_dir / (report["run_id"] + ".summary.json"),
        {
            "started_at": report["started_at"],
            "finished_at": report["finished_at"],
            "selected": report["selected"],
            "mode": mode,
            "metrics": {m["id"]: m["metrics"]["f1"] for m in report["models"]},
        },
    )
    # Never replace a previous registry during fitting, plotting or validation.
    # Publish with sibling filesystem renames, manifest last.
    (stage / "holdout.npz").replace(PROCESSED / "holdout.npz")
    for origin, destination in [(reports_dir, REPORTS), (models_dir, MODELS)]:
        for f in sorted(origin.iterdir(), key=lambda item: item.name == "model_registry.json"):
            f.replace(destination / f.name)
    print("Completed", report["run_id"], flush=True)


def train(mode, only_primary=False):
    with TemporaryDirectory(dir=MODELS.parent, prefix=".training-") as path:
        _fit(mode, only_primary, Path(path))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=["sample", "full"], default="sample")
    p.add_argument("--only-iot23", action="store_true")
    args = p.parse_args()
    with threadpool_limits(limits=2):
        train(args.mode, args.only_iot23)
