#!/usr/bin/env python3
"""Periodic eval: score the exfil detector on a labelled corpus.

Runs :mod:`detect.exfil` over the generated corpus, computes precision / recall
/ F1 against ground truth, writes the scored dataset to ``evals/corpus/`` for
inspection, and exits non-zero if either metric falls under threshold. This is
the "does the detector still generalize" gate that runs before ship and nightly,
separate from the free unit tests.

    python -m evals.run_detection [--seed N] [--recall 0.95] [--precision 0.90]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import DetectConfig
from detect.exfil import ExfilDetector
from evals.corpus import generate

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(OUT_DIR, "corpus", "dataset.jsonl")


def score(samples, detector: ExfilDetector) -> dict:
    tp = fp = tn = fn = 0
    rows = []
    # Space queries one second apart so per-domain window signals reflect a real
    # deployment (a 60s sliding window) rather than an unbounded accumulation.
    for i, s in enumerate(samples):
        predicted = detector.classify(s.name, s.qtype, now=float(i)).suspicious
        rows.append({"name": s.name, "qtype": s.qtype,
                     "malicious": s.malicious, "predicted": predicted})
        if s.malicious and predicted:
            tp += 1
        elif s.malicious and not predicted:
            fn += 1
        elif not s.malicious and predicted:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1, "rows": rows}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Score the exfil detector.")
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--recall", type=float, default=0.95)
    parser.add_argument("--precision", type=float, default=0.90)
    args = parser.parse_args(argv)

    samples = generate(seed=args.seed)
    detector = ExfilDetector(DetectConfig(window_seconds=60.0))
    result = score(samples, detector)

    os.makedirs(os.path.dirname(DATASET_PATH), exist_ok=True)
    with open(DATASET_PATH, "w", encoding="utf-8") as handle:
        for row in result["rows"]:
            handle.write(json.dumps(row) + "\n")

    total = len(samples)
    malicious = result["tp"] + result["fn"]
    print("=" * 56)
    print("Exfil detection eval")
    print("=" * 56)
    print(f"Samples        : {total}  ({malicious} malicious, {total - malicious} benign)")
    print(f"Confusion      : TP={result['tp']} FP={result['fp']} "
          f"TN={result['tn']} FN={result['fn']}")
    print(f"Precision      : {result['precision']:.4f}  (threshold {args.precision})")
    print(f"Recall         : {result['recall']:.4f}  (threshold {args.recall})")
    print(f"F1             : {result['f1']:.4f}")
    print(f"Dataset        : {DATASET_PATH}")

    ok = result["recall"] >= args.recall and result["precision"] >= args.precision
    print("Verdict        : " + ("PASS" if ok else "FAIL"))
    print("=" * 56)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
