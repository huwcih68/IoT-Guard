"""Export only locally computed numeric coefficients. No pickle reader."""

import numpy as np
import onnx
from forest_onnx import export_rf
from onnx import TensorProto
from onnx import helper as h
from onnx import numpy_helper as nh
from workspace import MODELS, digest, read_json


def export(m, models=MODELS):
    width = len(m["mean"])
    if not 1 <= width <= 256 or not 1 <= len(m["weights"]) <= 8:
        raise ValueError("Unsupported dimensions")
    initial = []

    def param(name, array):
        value = np.asarray(array, dtype=np.float64)
        if not np.isfinite(value).all() or value.size > 262144:
            raise ValueError("Invalid tensor")
        initial.append(nh.from_array(value, name))
        return name

    nodes = [
        h.make_node("Sub", ["x", param("mean", m["mean"])], ["centered"]),
        h.make_node("Div", ["centered", param("scale", m["scale"])], ["z"]),
    ]
    last = "z"
    for i, (weights, bias) in enumerate(zip(m["weights"], m["biases"], strict=True)):
        out = f"layer_{i}"
        nodes.append(
            h.make_node(
                "Gemm", [last, param("W" + str(i), weights), param("B" + str(i), bias)], [out]
            )
        )
        last = out
        if i + 1 < len(m["weights"]):
            last = f"relu_{i}"
            nodes.append(h.make_node("Relu", [out], [last]))
    nodes.extend(
        [
            h.make_node("Sub", [last, "z"], ["residual"]),
            h.make_node("Mul", ["residual", "residual"], ["squared"]),
            h.make_node("ReduceMean", ["squared"], ["score"], axes=[1], keepdims=0),
        ]
    )
    graph = h.make_graph(
        nodes,
        "IoTGuard AE",
        [h.make_tensor_value_info("x", TensorProto.DOUBLE, [None, width])],
        [h.make_tensor_value_info("score", TensorProto.DOUBLE, [None])],
        initial,
    )
    model = h.make_model(graph, opset_imports=[h.make_opsetid("", 17)], ir_version=9)
    onnx.checker.check_model(model)
    out = models / "autoencoder.onnx"
    onnx.save(model, out)
    return digest(out)


if __name__ == "__main__":
    print(export(read_json(MODELS / "autoencoder.json")))
    print(export_rf(MODELS))
