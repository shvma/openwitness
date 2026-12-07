"""Read only the synthetic draft state through a separate test process."""

import json
import os
from pathlib import Path
import sys
import time


assert sys.argv[1:] == ["--resource", "draft-1"]
assert os.environ["OW_TEST_OBSERVER"] == "reader-only"
assert "OW_TEST_TOOL" not in os.environ
assert "OW_TEST_AMBIENT" not in os.environ

folder = Path(__file__).parent
mode = (folder / "observer-mode").read_text(encoding="utf-8")
if mode == "failed":
    print('{"label":"untrusted result"}', flush=True)
    sys.exit(4)
if mode == "malformed":
    print('{"label":"duplicate","label":"ambiguous"}', flush=True)
    sys.exit(0)
if mode == "rounded":
    print('{"label":"reviewed","precision_check":0.123456789012345678901}', flush=True)
    sys.exit(0)
if mode == "oversized":
    print(" " * 1_048_577, flush=True)
    sys.exit(0)
if mode == "timeout":
    time.sleep(6)
    sys.exit(0)
observation = {"label": (folder / "draft.state").read_text(encoding="utf-8")}
if mode == "deferred_state" and observation["label"].isdigit():
    elapsed_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC) - int(observation["label"])
    observation = {
        "label": "reviewed" if elapsed_ns >= 50_000_000 else "pending",
        "elapsed_ns": elapsed_ns,
    }
if mode == "large":
    observation["synthetic_padding"] = "x" * 900_000
print(json.dumps(observation), flush=True)
