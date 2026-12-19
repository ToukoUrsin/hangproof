"""Confusion counts, rates and the paired bootstrap the bench reports.

Kept free of any tool or I/O so that tests can check every formula on hand-made inputs.
"""
from __future__ import annotations

import random
import statistics
from dataclasses import dataclass

from bench.verdict import ABSTAIN, FLAGGED

BOOTSTRAP_RESAMPLES = 10_000
BOOTSTRAP_SEED = 20261219


@dataclass(frozen=True)
class Confusion:
    """Counts of one tool's verdicts against one kind of truth.

    An abstention on a positive is counted in abstain_positive and as a miss for recall: a
    tool that gives no verdict has not found the hang. Precision only looks at what was flagged.
    """

    tp: int
    fp: int
    fn: int
    tn: int
    abstain_positive: int
    abstain_negative: int

    @property
    def recall(self) -> float | None:
        positives = self.tp + self.fn + self.abstain_positive
        return self.tp / positives if positives else None

    @property
    def precision(self) -> float | None:
        flagged = self.tp + self.fp
        return self.tp / flagged if flagged else None

    def as_dict(self) -> dict:
        return {
            "tp": self.tp, "fp": self.fp, "fn": self.fn, "tn": self.tn,
            "abstain_on_positive": self.abstain_positive,
            "abstain_on_negative": self.abstain_negative,
            "recall": rounded(self.recall),
            "precision": rounded(self.precision),
        }


def confusion(statuses: list[str], truths: list[bool]) -> Confusion:
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "abstain_positive": 0, "abstain_negative": 0}
    for status, positive in zip(statuses, truths, strict=True):
        if status == ABSTAIN:
            key = "abstain_positive" if positive else "abstain_negative"
        elif status == FLAGGED:
            key = "tp" if positive else "fp"
        else:
            key = "fn" if positive else "tn"
        counts[key] += 1
    return Confusion(**counts)


def rounded(value: float | None, digits: int = 3) -> float | None:
    return None if value is None else round(value, digits)


def percentile(values: list[float], fraction: float) -> float | None:
    """Nearest-rank percentile; None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    rank = min(len(ordered) - 1, max(0, round(fraction * len(ordered)) - 1))
    return ordered[rank]


def median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def paired_bootstrap(ours: list[bool], theirs: list[bool], *,
                     resamples: int = BOOTSTRAP_RESAMPLES, seed: int = BOOTSTRAP_SEED) -> dict:
    """95% interval for mean(ours) - mean(theirs), resampling the same items for both.

    Pairing matters: both tools are scored on one set of regexes, so resampling regexes (not
    each tool separately) keeps the correlation between them and gives the honest, narrower
    interval for their difference. Percentile method, fixed seed, so the numbers repeat.
    """
    if len(ours) != len(theirs):
        raise ValueError("paired samples must have the same length")
    if not ours:
        return {"n": 0, "difference": None, "low": None, "high": None}
    generator = random.Random(seed)
    n = len(ours)
    deltas = [int(a) - int(b) for a, b in zip(ours, theirs)]
    estimates = []
    for _ in range(resamples):
        picks = [deltas[generator.randrange(n)] for _ in range(n)]
        estimates.append(sum(picks) / n)
    estimates.sort()
    return {
        "n": n,
        "difference": rounded(sum(deltas) / n),
        "low": rounded(estimates[int(0.025 * resamples)]),
        "high": rounded(estimates[int(0.975 * resamples) - 1]),
        "resamples": resamples,
        "seed": seed,
    }
