"""JSON-serialization helpers shared across the tuning / training / eval steps."""
import numpy as np


def make_json_serializable(params: dict) -> dict:
    """Convert numpy scalar types in *params* to plain Python types."""
    out = {}
    for k, v in params.items():
        if isinstance(v, np.integer):
            out[k] = int(v)
        elif isinstance(v, np.floating):
            out[k] = float(v)
        elif isinstance(v, np.bool_):
            out[k] = bool(v)
        else:
            out[k] = v
    return out
