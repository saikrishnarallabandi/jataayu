"""Unrelated suffixes must not make a bounded family scan impractically slow."""

import subprocess
import sys


def test_family_window_with_long_unrelated_tail_completes():
    # A subprocess bounds a regression without leaving a regex running in a
    # worker thread. The deadline is deliberately loose, not a latency SLA.
    # The original unbounded suffix search exceeds it on this synthetic input.
    subprocess.run(
        [
            sys.executable,
            "-c",
            "from jataayu.guards.outbound import _COMPILED_PII\n"
            "pattern = next(row[0] for row in _COMPILED_PII "
            'if row[3] == "Family member\'s health/death information")\n'
            "tail = 'z' * 8000\n"
            "benign = 'My sister enjoys painting landscapes in the garden. '\n"
            "assert not list(pattern.finditer(benign + tail))\n"
            "private = 'My sister is sick. '\n"
            "assert list(pattern.finditer(private + tail))\n",
        ],
        check=True,
        timeout=15,
        capture_output=True,
        text=True,
    )
