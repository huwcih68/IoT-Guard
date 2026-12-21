"""Lower a bounded numeric forest to standard ONNX operations with double accumulation."""

import numpy as np
import onnx
from onnx import TensorProto
from onnx import helper as h
from onnx import numpy_helper as nh
from workspace import digest, read_json


def export_rf(models):
    source = models / "random_forest.json"
    if source.stat().st_size > 16 * 1024**2:
        raise ValueError("Forest too large")
    artifact = read_json(source)
    trees = artifact["trees"]
    if artifact["format"] != "iotguard-rf-v1" or len(artifact["features"]) != 10:
        raise ValueError("Unsupported feature contract")
    if not 1 <= len(trees) <= 128 or sum(map(len, trees)) > 4096:
        raise ValueError("Tree graph exceeds portable ONNX budget")
    nodes = [
        h.make_node("Cast", ["x"], ["x32"], to=TensorProto.FLOAT),
        h.make_node("Cast", ["x32"], ["a"], to=TensorProto.DOUBLE),
    ]
    initial = []

    def constant(value, dtype=np.float64):
        if not np.isfinite(value):
            raise ValueError("Invalid tree constant")
        name = f"v{len(initial)}"
        initial.append(nh.from_array(np.array(value, dtype=dtype), name))
        return name

    def op(kind, *args):
        name = f"n{len(nodes)}"
        nodes.append(h.make_node(kind, list(args), [name]))
        return name

    columns = {}

    def column(field):
        if not isinstance(field, int) or not 0 <= field < 10:
            raise ValueError("Invalid feature index")
        if field not in columns:
            columns[field] = f"f{field}"
            nodes.append(
                h.make_node("Gather", ["a", constant(field, np.int64)], [columns[field]], axis=1)
            )
        return columns[field]

    def walk(tree, index, seen, depth=0):
        if depth > 12 or not 0 <= index < len(tree) or index in seen:
            raise ValueError("Invalid tree")
        seen.add(index)
        field, left, right, split, score = tree[index]
        if field == -1:
            if left != -1 or right != -1 or not 0 <= score <= 1:
                raise ValueError("Bad leaf")
            return constant(score)
        mask = op("LessOrEqual", column(field), constant(split))
        return op(
            "Where", mask, walk(tree, left, seen, depth + 1), walk(tree, right, seen, depth + 1)
        )

    total = op("Mul", column(0), constant(0))
    for tree in trees:
        seen = set()
        total = op("Add", total, walk(tree, 0, seen))
        if len(seen) != len(tree):
            raise ValueError("Orphan node")
    nodes.append(h.make_node("Div", [total, constant(len(trees))], ["score"]))
    graph = h.make_graph(
        nodes,
        "IoTGuard RF",
        [h.make_tensor_value_info("x", TensorProto.DOUBLE, [None, 10])],
        [h.make_tensor_value_info("score", TensorProto.DOUBLE, [None])],
        initial,
    )
    model = h.make_model(graph, opset_imports=[h.make_opsetid("", 17)], ir_version=9)
    onnx.checker.check_model(model)
    path = models / "random_forest.onnx"
    onnx.save(model, path)
    return digest(path)
