"""Three disjoint hash rows, XOR cells, signed peeling, and a set commitment."""

from collections import deque
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

MAX_KEYS = 100_000
MAX_WIDTH = 16_384
MAGIC = b"IBLTSET1"
HEADER = struct.Struct(">8sI16sQ32s")
CELL = struct.Struct(">qQQQ")
MAX_BYTES = HEADER.size + 3*MAX_WIDTH*CELL.size


def checked_keys(values):
    result = set()
    for value in values:
        if type(value) is not int or not 0 <= value < 2**64:
            raise ValueError("keys must be Python integers in 0..2^64-1")
        if value in result:
            raise ValueError("duplicate key: this format represents sets, not multisets")
        result.add(value)
        if len(result) > MAX_KEYS:
            raise ValueError("set exceeds 100000 keys")
    return result


def commitment(keys):
    """SHA-256 of a domain, uint64 cardinality, then sorted big-endian uint64s."""
    digest = hashlib.sha256(b"peelset-uint64-v1" + len(keys).to_bytes(8, "big"))
    for key in sorted(keys):
        digest.update(key.to_bytes(8, "big"))
    return digest.digest()


@dataclass(frozen=True)
class Config:
    width: int
    seed: bytes = b"peelset-example!"

    def __post_init__(self):
        if type(self.width) is not int or not 1 <= self.width <= MAX_WIDTH:
            raise ValueError("width must be an integer in 1..16384")
        if type(self.seed) is not bytes or len(self.seed) != 16:
            raise ValueError("seed must be exactly 16 bytes")

    def positions(self, key):
        packed = key.to_bytes(8, "big")
        return tuple(row*self.width + int.from_bytes(hashlib.blake2b(bytes([row])+packed, key=self.seed, person=b"peelset-pos-v1", digest_size=8).digest(), "big") % self.width for row in range(3))


def fingerprint(config, key):
    return int.from_bytes(hashlib.blake2b(key.to_bytes(8, "big"), key=config.seed, person=b"peelset-chk-v1", digest_size=16).digest(), "big")


@dataclass(frozen=True)
class Sketch:
    config: Config
    count: int
    digest: bytes
    cells: tuple[tuple[int, int, int], ...]  # count, uint64 XOR, uint128 XOR

    def __post_init__(self):
        if not isinstance(self.config, Config) or type(self.count) is not int or not 0 <= self.count <= MAX_KEYS:
            raise ValueError("invalid sketch metadata")
        if type(self.digest) is not bytes or len(self.digest) != 32:
            raise ValueError("set commitment must have 32 bytes")
        cells = tuple(tuple(cell) for cell in self.cells)
        if len(cells) != 3*self.config.width:
            raise ValueError("wrong number of cells")
        for cell in cells:
            if len(cell) != 3 or any(type(v) is not int for v in cell):
                raise ValueError("invalid cell fields")
            n, key, check = cell
            if not 0 <= n <= self.count or not 0 <= key < 2**64 or not 0 <= check < 2**128:
                raise ValueError("invalid source-cell range")
            if n == 0 and (key or check):
                raise ValueError("empty source cell must have zero XOR fields")
        for row in range(3):
            if sum(c[0] for c in cells[row*self.config.width:(row+1)*self.config.width]) != self.count:
                raise ValueError("each row must count the complete source set")
        object.__setattr__(self, "cells", cells)

    @classmethod
    def build(cls, keys, config):
        if not isinstance(config, Config):
            raise ValueError("config must be a Config")
        keys = checked_keys(keys)
        cells = [[0, 0, 0] for _ in range(3*config.width)]
        for key in keys:
            check = fingerprint(config, key)
            for position in config.positions(key):
                cells[position][0] += 1
                cells[position][1] ^= key
                cells[position][2] ^= check
        return cls(config, len(keys), commitment(keys), tuple(map(tuple, cells)))

    def to_bytes(self):
        result = bytearray(HEADER.pack(MAGIC, self.config.width, self.config.seed, self.count, self.digest))
        for n, key, check in self.cells:
            result.extend(CELL.pack(n, key, check >> 64, check & (2**64-1)))
        return bytes(result)

    @classmethod
    def from_bytes(cls, data):
        if type(data) is not bytes or not HEADER.size <= len(data) <= MAX_BYTES:
            raise ValueError("invalid bounded sketch size")
        magic, width, seed, count, digest = HEADER.unpack_from(data)
        if magic != MAGIC:
            raise ValueError("unsupported sketch version")
        config = Config(width, seed)
        if len(data) != HEADER.size + 3*width*CELL.size:
            raise ValueError("sketch length does not match the header")
        cells = tuple((n, key, high << 64 | low) for n, key, high, low in CELL.iter_unpack(data[HEADER.size:]))
        return cls(config, count, digest, cells)

    def write(self, path):
        Path(path).write_bytes(self.to_bytes())

    @classmethod
    def read(cls, path):
        with Path(path).open("rb") as stream:
            data = stream.read(MAX_BYTES+1)
        return cls.from_bytes(data)


@dataclass(frozen=True)
class PeelResult:
    complete: bool
    added: tuple[int, ...]
    removed: tuple[int, ...]
    residual_cells: int
    reason: str


def peel(remote, local):
    """Low-level candidate decoder, NOT the verified reconciliation result."""
    if remote.config != local.config:
        raise ValueError("sketch width and seed must agree")
    cfg = remote.config
    cells = [[a[0]-b[0], a[1]^b[1], a[2]^b[2]] for a, b in zip(remote.cells, local.cells)]
    def pure(index):
        n, key, check = cells[index]
        return abs(n) == 1 and fingerprint(cfg, key) == check and index in cfg.positions(key)
    pending = deque(i for i in range(len(cells)) if pure(i))
    recovered = {}
    reason = "complete"
    while pending:
        position = pending.popleft()
        if not pure(position):
            continue
        sign, key, check = cells[position]
        if key in recovered or len(recovered) >= remote.count+local.count:
            reason = "inconsistent-peel"
            break
        recovered[key] = sign
        for neighbor in cfg.positions(key):
            cells[neighbor][0] -= sign
            cells[neighbor][1] ^= key
            cells[neighbor][2] ^= check
            if pure(neighbor):
                pending.append(neighbor)
    residual = sum(any(cell) for cell in cells)
    complete = residual == 0 and reason == "complete"
    if residual and reason == "complete":
        reason = "residual-core"
    return PeelResult(complete, tuple(sorted(k for k, v in recovered.items() if v == 1)),
                      tuple(sorted(k for k, v in recovered.items() if v == -1)), residual, reason)


@dataclass(frozen=True)
class Result:
    status: str
    target: tuple[int, ...] | None
    added: tuple[int, ...]
    removed: tuple[int, ...]
    peeled_keys: int
    residual_cells: int

    @property
    def success(self):
        return self.status == "verified"


def reconcile(remote, local_keys):
    """Return a complete verified candidate or no update; never mutate local_keys.

    The sender commitment detects incorrect reconstruction assuming SHA-256
    collision resistance. It does not authenticate who supplied the message.
    """
    if not isinstance(remote, Sketch):
        raise ValueError("remote must be a Sketch")
    local_keys = checked_keys(local_keys)
    local = Sketch.build(local_keys, remote.config)
    candidate = peel(remote, local)
    peeled = len(candidate.added)+len(candidate.removed)
    def failure(status):
        return Result(status, None, (), (), peeled, candidate.residual_cells)
    if not candidate.complete:
        return failure(candidate.reason)
    added, removed = set(candidate.added), set(candidate.removed)
    if added & local_keys or not removed <= local_keys:
        return failure("invalid-difference")
    target = (local_keys-removed) | added
    if len(target) != remote.count or commitment(target) != remote.digest:
        return failure("commitment-mismatch")
    return Result("verified", tuple(sorted(target)), candidate.added, candidate.removed, peeled, 0)
