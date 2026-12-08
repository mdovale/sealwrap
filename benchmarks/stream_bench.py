"""Measure seal and open throughput at several chunk sizes.

Run with the project installed:

    python benchmarks/stream_bench.py --size-mib 512 --repeat 3

Each run seals a file of random bytes to a second file, then opens it to a
third. The best time of each repeat is reported, so page cache warmup and
background noise count as little as possible.
"""

import argparse
import os
import platform
import sys
import tempfile
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path

from sealwrap.crypto import SUITE_NAMES, Suite
from sealwrap.format import open_container, read_exact, start_container, write_all

CHUNK_SIZES = [256 * 1024, 1024 * 1024, 4 * 1024 * 1024]
KEY = bytes(32)
MIB = 1024 * 1024


def seal_file(source: Path, target: Path, suite: Suite, chunk_size: int) -> None:
    with source.open("rb") as src, target.open("wb") as dst:
        writer = start_container(
            dst,
            passphrase=None,
            key=KEY,
            suite=suite,
            chunk_size=chunk_size,
            kdf_params_for_tests=None,
        )
        while piece := read_exact(src, chunk_size):
            writer.write(piece)
        writer.close()


def open_file(source: Path, target: Path) -> None:
    with source.open("rb") as src, target.open("wb") as dst:
        reader = open_container(src, passphrase=None, key=KEY)
        while chunk := reader.read_chunk():
            write_all(dst, chunk)


def best_seconds(action: Callable[[], None], repeat: int) -> float:
    times = []
    for _ in range(repeat):
        start = time.perf_counter()
        action()
        times.append(time.perf_counter() - start)
    return min(times)


def write_random_file(path: Path, size: int) -> None:
    with path.open("wb") as file:
        for _ in range(size // MIB):
            file.write(os.urandom(MIB))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--size-mib", type=int, default=512)
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()
    size = args.size_mib * MIB

    print(f"python {platform.python_version()} on {platform.platform()}")
    print(f"{args.size_mib} MiB, best of {args.repeat}")
    print(f"{'suite':<18} {'chunk':>7} {'seal MiB/s':>11} {'open MiB/s':>11}")
    with tempfile.TemporaryDirectory() as workspace:
        plain = Path(workspace) / "plain"
        sealed = Path(workspace) / "sealed"
        opened = Path(workspace) / "opened"
        write_random_file(plain, size)
        for name, suite in SUITE_NAMES.items():
            for chunk_size in CHUNK_SIZES:
                seal = partial(seal_file, plain, sealed, suite, chunk_size)
                seal_time = best_seconds(seal, args.repeat)
                open_time = best_seconds(
                    partial(open_file, sealed, opened), args.repeat
                )
                print(
                    f"{name:<18} {chunk_size // 1024:>5} K"
                    f" {size / MIB / seal_time:>11.0f} {size / MIB / open_time:>11.0f}"
                )
                sys.stdout.flush()


if __name__ == "__main__":
    main()
