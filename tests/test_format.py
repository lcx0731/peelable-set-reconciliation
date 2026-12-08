from dataclasses import replace
import os
import subprocess
import sys

import pytest

from peelset import Config, Sketch
from peelset.core import CELL, HEADER, MAGIC, MAX_BYTES


def test_portable_round_trip_and_field_lengths(tmp_path):
    source = Sketch.build([0, 2**64-1, 123456], Config(13))
    payload = source.to_bytes()
    assert HEADER.size == 68 and CELL.size == 32
    assert len(payload) == 68+3*13*32
    assert payload[:8] == MAGIC
    assert Sketch.from_bytes(payload) == source
    path = tmp_path/"source.iblt"
    source.write(path)
    assert Sketch.read(path) == source
    empty = Sketch.build([], Config(1))
    assert Sketch.from_bytes(empty.to_bytes()) == empty


def test_truncation_extension_version_and_header_guards(tmp_path):
    payload = Sketch.build([1, 2, 3], Config(4)).to_bytes()
    for n in (0, 1, 67, 68, len(payload)-1):
        with pytest.raises(ValueError):
            Sketch.from_bytes(payload[:n])
    for data in (payload+b"x", b"UNKNOWN!"+payload[8:], payload[:8]+bytes(4)+payload[12:]):
        with pytest.raises(ValueError):
            Sketch.from_bytes(data)
    path = tmp_path/"oversized.iblt"
    path.write_bytes(b"x"*(MAX_BYTES+1))
    with pytest.raises(ValueError):
        Sketch.read(path)


def test_source_cell_ranges_and_row_totals_are_checked():
    source = Sketch.build([5], Config(4))
    with pytest.raises(ValueError, match="row"):
        replace(source, count=2)
    cells = list(source.cells)
    cells[0] = (-1, 0, 0)
    with pytest.raises(ValueError):
        replace(source, cells=tuple(cells))
    empty = Sketch.build([], Config(1))
    with pytest.raises(ValueError, match="empty source"):
        replace(empty, cells=((0, 1, 0), (0, 0, 0), (0, 0, 0)))


def test_hashing_is_stable_across_python_hash_seeds():
    script = "from peelset import Config, Sketch; import hashlib; print(hashlib.sha256(Sketch.build([0, 7, 2**64-1], Config(9)).to_bytes()).hexdigest())"
    outputs = []
    for seed in ("1", "9876"):
        env = os.environ.copy()
        env["PYTHONHASHSEED"] = seed
        outputs.append(subprocess.check_output([sys.executable, "-c", script], env=env, text=True))
    assert outputs[0] == outputs[1]
