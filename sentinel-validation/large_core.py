"""Exercise high-offset mapping recovery using an ELF64 Linux process core."""
import argparse
import json
from pathlib import Path
import statistics
import struct
import subprocess
import tempfile
import time


def recover(parser, path):
    start = time.perf_counter()
    raw = subprocess.check_output([parser, "--core", path, "--format", "json"])
    return json.loads(raw)["shared_objects"], (time.perf_counter() - start) * 1000


def expand(original, destination, gib):
    # Move the original note to the end. Add a real PT_LOAD header for the sparse region.
    buf = bytearray(original.read_bytes())
    assert buf[:6] == b"\x7fELF\x02\x01" and len(buf) < 512 * 1024**2
    offset = struct.unpack_from("<Q", buf, 32)[0]
    width, count = struct.unpack_from("<HH", buf, 54)
    assert width == 56 and count < 65534
    headers = bytearray(buf[offset:offset + width * count])
    pos, = [i for i in range(0, len(headers), width) if struct.unpack_from("<I", headers, i)[0] == 4]
    src = struct.unpack_from("<Q", headers, pos + 8)[0]
    size = struct.unpack_from("<Q", headers, pos + 32)[0]
    end = gib * 1024**3 - size
    struct.pack_into("<Q", headers, pos + 8, end)
    start = (len(buf) + len(headers) + width + 4095) // 4096 * 4096
    headers.extend(struct.pack("<IIQQQQQQ", 1, 6, start, 0x400000000000, 0, end-start, end-start, 4096))
    struct.pack_into("<Q", buf, 32, len(buf))
    struct.pack_into("<H", buf, 56, count + 1)
    with destination.open("wb") as stream:
        stream.write(buf)
        stream.write(headers)
        stream.seek(end)
        stream.write(buf[src:src+size])
    assert destination.stat().st_size == gib * 1024**3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("parser")
    parser.add_argument("core", type=Path)
    parser.add_argument("--scan", action="store_true", help="also scan both load segments for a late marker")
    args = parser.parse_args()
    expected, _ = recover(args.parser, args.core)
    assert any("libc.so" in lib for lib in expected)
    with tempfile.TemporaryDirectory() as temp:
        runs = {32: [], 64: []}
        for size in runs:
            path = Path(temp) / str(size)
            expand(args.core, path, size)
            assert recover(args.parser, path)[0] == expected
        for _ in range(5):
            for size, samples in runs.items():
                libraries, elapsed = recover(args.parser, Path(temp) / str(size))
                assert libraries == expected
                samples.append(elapsed)
        for size, samples in runs.items():
            print(size, "GiB sparse", len(expected), "libraries, median/min/max ms",
                  [round(x, 2) for x in (statistics.median(samples), min(samples), max(samples))])
        if args.scan:
            for size in runs:
                path = Path(temp) / str(size)
                marker = f"libsentinelprobe{size}.so"
                assert marker not in expected
                with path.open("r+b") as stream:
                    stream.seek(-1024 * 1024, 2)
                    stream.write(f"\0/usr/lib/{marker}\0".encode())
                assert recover(args.parser, path)[0] == expected
                start = time.perf_counter()
                raw = subprocess.check_output([args.parser, "--core", path, "--format", "json", "--scan-memory"])
                observed = set(json.loads(raw)["shared_objects"])
                assert marker in observed and set(expected) <= observed
                print(size, "GiB late marker recovered, full scan seconds", round(time.perf_counter() - start, 2))


if __name__ == "__main__":
    main()
