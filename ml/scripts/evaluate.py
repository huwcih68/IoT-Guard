"""Recompute metrics from numeric holdout records. No unpickling."""

import csv
import os

from workspace import ML, MODELS, PROCESSED, REPORTS, read_json, save_json

os.environ["MPLCONFIGDIR"] = str(ML / ".mpl")
os.environ["MPLBACKEND"] = "Agg"
import numpy as np
from sklearn import metrics as sk


def metrics(y, pred, scores=None, classes=None):
    binary = classes is None
    labels = [0, 1] if binary else classes
    cm = sk.confusion_matrix(y, pred, labels=labels)
    result = {
        "accuracy": float(sk.accuracy_score(y, pred)),
        "macro_f1": float(sk.f1_score(y, pred, average="macro", zero_division=0)),
        "weighted_f1": float(sk.f1_score(y, pred, average="weighted", zero_division=0)),
        "confusion_matrix": cm.tolist(),
        "n_test": len(y),
    }
    for name, fn in [
        ("precision", sk.precision_score),
        ("recall", sk.recall_score),
        ("f1", sk.f1_score),
    ]:
        result[name] = float(
            fn(y, pred, average="binary" if binary else "weighted", zero_division=0)
        )
    if binary:
        tn, fp, fn, tp = map(int, cm.ravel())
        result.update(
            fpr=fp / (tn + fp) if tn + fp else None, fnr=fn / (tp + fn) if tp + fn else None
        )
        if len(set(y)) == 2:
            result["roc_auc"] = float(sk.roc_auc_score(y, scores))
            result["pr_auc"] = float(sk.average_precision_score(y, scores))
    else:
        result["coverage"] = float(np.mean(pred != "Unknown"))
        result["classes"] = list(classes)
    return result


def charts(report, reports=REPORTS):
    import matplotlib.pyplot as plt

    m = next(row for row in report["models"] if row["id"] == report["selected"])
    cm = np.array(m["metrics"]["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(5, 4), layout="constrained")
    sk.ConfusionMatrixDisplay(cm, display_labels=["Benign", "Malicious"]).plot(
        ax=ax, cmap="Blues", colorbar=False, values_format="d"
    )
    ax.set_title(f"IoT-23 holdout  /  {m['id']}")
    fig.savefig(reports / "confusion_matrix.png", dpi=160)
    plt.close(fig)
    rf = next(row for row in report["models"] if row["id"] == "random_forest")
    pairs = sorted(rf["importance"].items(), key=lambda item: item[1])
    fig, ax = plt.subplots(figsize=(7, 4), layout="constrained")
    ax.barh([name for name, _ in pairs], [v for _, v in pairs], color="#3478ca")
    ax.set_title("IoT-23  /  Random forest feature importance")
    ax.set_xlabel("Mean decrease in impurity")
    fig.savefig(reports / "feature_importance.png", dpi=160)
    plt.close(fig)


def publish(report, reports=REPORTS):
    rows = []
    md = [
        "# Offline evaluation",
        "",
        f"Run {report['run_id']} · {report['mode']} · seed {report['seed']}",
        "",
        "The validation F1 score selects a supervised IoT-23 candidate. Ties favor the smaller artifact. All models remain offline. See [evaluation notes](../../docs/AI_EVALUATION.md) before interpreting these numbers.",
        "",
        "| Source | Detector | Test rows | Accuracy | Precision | Recall | F1 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for model in report["models"] + report["baselines"]:
        row = {
            k: model.get(k)
            for k in (
                "id",
                "dataset",
                "threshold",
                "training_seconds",
                "size_bytes",
                "rss_bytes",
                "validation_f1",
            )
        }
        row.update({k: v for k, v in model["metrics"].items() if not isinstance(v, list)})
        rows.append(row)
        md.append(
            "| {dataset} | {id} | {n_test} | {accuracy:.5f} | {precision:.5f} | {recall:.5f} | {f1:.5f} |".format(
                **row
            )
        )
    md.extend(
        [
            "",
            f"Selected for review only **{report['selected']}**.",
            "",
            "Binary metrics use malicious as positive. Device metrics are weighted by support and count rejection of a known device as an error. Rule and hybrid comparators use the same IoT-23 windows. No test observations enter threshold fitting.",
            "",
            "## Limits",
            "",
            "Single-scenario results may reflect the structure of the capture. Repeated feature vectors, shared devices and a different traffic mix can make these estimates optimistic. N-BaIoT and UNSW measure different tasks. Their scores have no role in choosing the IoT-23 candidate.",
        ]
    )
    with (reports / "model_comparison.csv").open("w", encoding="utf8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
        w.writeheader()
        w.writerows(rows)
    (reports / "training_report.md").write_text("\n".join(md) + "\n", encoding="utf8")
    charts(report, reports)
    save_json(reports / "metrics.json", report)


def replay():
    report = read_json(MODELS / "model_registry.json")
    with np.load(PROCESSED / "holdout.npz", allow_pickle=False) as f:
        for m in report["models"] + report["baselines"]:
            key = m["id"]
            measured = metrics(
                f[key + "_y"], f[key + "_pred"], f[key + "_scores"], m["metrics"].get("classes")
            )
            for k, v in measured.items():
                if v != m["metrics"][k]:
                    raise ValueError(f"Mismatch in {key}/{k}")
            print("Reproduced", key, measured["f1"])
    publish(report)


if __name__ == "__main__":
    replay()
