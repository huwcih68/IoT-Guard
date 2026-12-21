"""Portable random-forest representation for the bounded Rust evaluator."""

import json

import numpy as np
from workspace import digest


def export_forest(m, features, threshold, x, scores, directory):
    trees = []
    for estimator in m.estimators_:
        tree = estimator.tree_
        nodes = []
        for i in range(tree.node_count):
            dist = tree.value[i, 0]
            if tree.children_left[i] == -1:
                nodes.append([-1, -1, -1, 0.0, float(dist[1] / dist.sum())])
            else:
                nodes.append(
                    [
                        int(tree.feature[i]),
                        int(tree.children_left[i]),
                        int(tree.children_right[i]),
                        float(tree.threshold[i]),
                        0.0,
                    ]
                )
        trees.append(nodes)
    # Numeric aggregates only. No labels, hosts, times, payload or addresses.
    vectors = [
        (x[i].tolist(), float(scores[i]))
        for i in np.linspace(0, len(x) - 1, min(4096, len(x)), dtype=int)
    ]
    payload = {
        "format": "iotguard-rf-v1",
        "features": features,
        "trees": trees,
        "threshold": threshold,
        "vectors": vectors,
    }
    path = directory / "random_forest.json"
    path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="ascii")
    return digest(path)
