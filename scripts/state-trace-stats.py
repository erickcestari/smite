#!/usr/bin/env python3
"""Count the distinct protocol states in Smite state trace logs.

Usage: state-trace-stats.py LOG... [--queue DIR...] [--csv OUT]

LOG is AFL_NYX_LOG output (or scenario stderr) holding `smite-state` lines,
see smite-scenarios/src/executor/state_trace.rs for the format. With --queue,
executions whose input hash matches a queue file count as retained, so states
only discarded inputs reached show up as visited minus retained.
"""

import argparse
import collections
import csv
import hashlib
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
LINE = re.compile(r"smite-state v1 (\S+) (\d+)/(\d+) (\S+) ?(.*)$")
HTLCS = re.compile(r"h(\d+)$")
QUEUE_TIME = re.compile(r"time:(\d+)")

Execution = collections.namedtuple("Execution", "input_hash outcome steps ordinal")


def parse_log(path):
    """Yields executions in log order, reassembling chunked lines."""
    pending = {}
    ordinal = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            text = ANSI.sub("", raw).rstrip("\n")
            start = text.find("smite-state v1 ")
            if start < 0:
                continue
            m = LINE.match(text[start:])
            if not m:
                continue
            input_hash, i, n, outcome, chunk = m.groups()
            i, n = int(i), int(n)
            parts = pending.pop(input_hash, None)
            if i == 1:
                parts = []
            if parts is None or len(parts) != i - 1:
                continue  # A chunk went missing.
            parts.append(chunk)
            if i < n:
                pending[input_hash] = parts
                continue
            steps = [step.split("=", 1) for step in "".join(parts).split()]
            yield Execution(input_hash, outcome, [tuple(s) for s in steps], ordinal)
            ordinal += 1


def bucket(n):
    """Buckets an HTLC count by powers of two, keeping BOLT 2's 483 limit apart."""
    if n >= 483:
        return "483+"
    if n <= 1:
        return str(n)
    low = 1 << (n.bit_length() - 1)
    return f"{low}-{2 * low - 1}"


def tokens(state):
    return [] if state == "-" else state.split(",")


def phase(token):
    """The phase letter and the channel_ready flags, dropping everything else."""
    return token[0] + "".join(c for c in token[1:] if c in "Rr")


def without_htlcs(token):
    return HTLCS.sub("", token)


def bucketed(token):
    return HTLCS.sub(lambda m: "h" + bucket(int(m.group(1))), token)


GRANULARITIES = {
    "phase-set": lambda ts: ",".join(sorted({phase(t) for t in ts})),
    "phase": lambda ts: ",".join(sorted(phase(t) for t in ts)),
    "phase+flags": lambda ts: ",".join(sorted(without_htlcs(t) for t in ts)),
    "full-bucketed": lambda ts: ",".join(sorted(bucketed(t) for t in ts)),
    "full": lambda ts: ",".join(ts),
}


def project(state, granularity):
    return GRANULARITIES[granularity](tokens(state)) or "-"


def queue_hashes(dirs):
    """Maps the input hash of each queue file to its earliest `time:` in ms."""
    times = {}
    for d in dirs:
        for root, dirs, files in os.walk(d):
            dirs[:] = [x for x in dirs if not x.startswith(".")]  # AFL's .state links
            for name in files:
                if "id:" not in name:
                    continue
                with open(os.path.join(root, name), "rb") as f:
                    h = hashlib.sha256(f.read()).hexdigest()[:16]
                m = QUEUE_TIME.search(name)
                t = int(m.group(1)) if m else None
                if h not in times or (t is not None and (times[h] is None or t < times[h])):
                    times[h] = t
    return times


class Counter:
    """Distinct states and transitions at one granularity."""

    def __init__(self, granularity):
        self.granularity = granularity
        self.states = collections.Counter()
        self.transitions = set()

    def add(self, execution):
        prev = "-"
        self.states[prev] += 1  # Every execution starts with no channels.
        for op, state in execution.steps:
            s = project(state, self.granularity)
            self.states[s] += 1
            self.transitions.add((prev, op, s))
            prev = s


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logs", nargs="+")
    parser.add_argument("--queue", action="extend", nargs="+", default=[])
    parser.add_argument("--csv", help="write distinct states over executions here")
    parser.add_argument("--top", type=int, default=15, help="most frequent states to list")
    args = parser.parse_args()

    executions = []
    for path in args.logs:
        executions.extend(parse_log(path))
    if not executions:
        sys.exit("no smite-state lines found")
    # Interleave runners by their own execution count, approximating wall time.
    executions.sort(key=lambda e: e.ordinal)

    queue = queue_hashes(args.queue) if args.queue else None
    visited = {g: Counter(g) for g in GRANULARITIES}
    retained = {g: Counter(g) for g in GRANULARITIES}
    op_seqs, op_seqs_retained = set(), set()
    outcomes = collections.Counter()
    growth = []
    for n, e in enumerate(executions, 1):
        outcomes[e.outcome] += 1
        seq = " ".join(op for op, _ in e.steps)
        op_seqs.add(seq)
        for g in GRANULARITIES:
            visited[g].add(e)
        if queue is not None and e.input_hash in queue:
            op_seqs_retained.add(seq)
            for g in GRANULARITIES:
                retained[g].add(e)
        if args.csv:
            growth.append([n] + [len(visited[g].states) for g in GRANULARITIES])

    unique_inputs = len({e.input_hash for e in executions})
    print(f"executions: {len(executions)} ({unique_inputs} distinct inputs)")
    if queue is not None:
        matched = len({e.input_hash for e in executions} & queue.keys())
        print(f"queue files: {len(queue)} distinct, {matched} seen in the logs")
    print()

    header = f"{'granularity':<14} {'states':>8} {'transitions':>12}"
    if queue is not None:
        header += f" {'retained':>9} {'ret.trans':>10} {'discarded-only':>15}"
    print(header)
    for g in GRANULARITIES:
        v = visited[g]
        row = f"{g:<14} {len(v.states):>8} {len(v.transitions):>12}"
        if queue is not None:
            r = retained[g]
            only = len(v.states.keys() - r.states.keys())
            row += f" {len(r.states):>9} {len(r.transitions):>10} {only:>15}"
        print(row)
    row = f"{'op-sequence':<14} {len(op_seqs):>8} {'':>12}"
    if queue is not None:
        row += f" {len(op_seqs_retained):>9}"
    print(row)

    print("\noutcomes:")
    for outcome, count in outcomes.most_common():
        print(f"  {count:>9}  {outcome}")

    print("\nmost visited states (phase+flags, step count):")
    for state, count in visited["phase+flags"].states.most_common(args.top):
        print(f"  {count:>9}  {state}")

    if queue is not None:
        only = visited["phase+flags"].states.keys() - retained["phase+flags"].states.keys()
        if only:
            print("\nstates only discarded inputs reached (phase+flags, step count):")
            for state in sorted(only, key=lambda s: -visited["phase+flags"].states[s])[: args.top]:
                print(f"  {visited['phase+flags'].states[state]:>9}  {state}")

    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["execution"] + list(GRANULARITIES))
            w.writerows(growth)
        print(f"\ngrowth written to {args.csv}")

    if queue is not None and any(t is not None for t in queue.values()):
        print_time_growth(executions, queue)


def print_time_growth(executions, queue):
    """Prints when the queue first reached each new state, by queue entry time."""
    first = {}
    for e in executions:
        t = queue.get(e.input_hash)
        if t is None:
            continue
        for _, state in e.steps:
            s = project(state, "phase+flags")
            if s not in first or t < first[s]:
                first[s] = t
    if not first:
        return
    times = sorted(first.values())
    print("\ndistinct retained states (phase+flags) by queue entry time:")
    for hours in (0.1, 0.5, 1, 2, 4, 8, 16, 24, 48, 72, 96, 120):
        cutoff = hours * 3_600_000
        count = sum(1 for t in times if t <= cutoff)
        print(f"  {hours:>6}h  {count}")
        if cutoff >= times[-1]:
            break


if __name__ == "__main__":
    main()
