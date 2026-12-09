"""Interleaved A/B runs of benchmark binaries that print "name value unit" lines (tools/bench/prims.goose).

usage: run.py [--cpu N] [--rounds R] [--filter TEXT] LABEL=BINARY ...

Each round runs every binary once, in turn, pinned to one CPU with taskset, so machine noise hits all variants alike.
Prints the median, minimum and maximum of every metric per variant.
"""

import argparse
import statistics
import subprocess
import shutil


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpu", default="5")
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--filter", default="")
    parser.add_argument("variants", nargs="+")
    args = parser.parse_args()
    variants = [v.split("=", 1) for v in args.variants]
    results = {}  # (metric, label) -> list of values
    units = {}
    order = []
    for _ in range(args.rounds):
        for label, binary in variants:
            command = [binary] + ([args.filter] if args.filter else [])
            if shutil.which("taskset"):
                command = ["taskset", "-c", args.cpu] + command
            out = subprocess.run(command, check=True, capture_output=True, text=True).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 3:
                    metric, value, unit = parts
                    if metric not in order:
                        order.append(metric)
                    units[metric] = unit
                    results.setdefault((metric, label), []).append(float(value))
    width = max(len(m) for m in order)
    for metric in order:
        cells = []
        for label, _ in variants:
            values = results.get((metric, label), [])
            if values:
                cells.append(f"{label}: {statistics.median(values):10.1f} [{min(values):.1f}..{max(values):.1f}]")
        print(f"{metric:<{width}}  {units[metric]:<6}  " + "   ".join(cells))


if __name__ == "__main__":
    main()
