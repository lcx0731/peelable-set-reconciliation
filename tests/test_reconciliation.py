from dataclasses import replace
from itertools import combinations
import random

import pytest

from peelset import Config, Sketch, reconcile
from peelset.core import fingerprint, peel
from peelset.reference import peelable_oracle


def test_all_pairs_of_small_sets_agree_with_exact_differences():
    universe = range(6)
    subsets = [set(c) for n in range(7) for c in combinations(universe, n)]
    config = Config(16)
    messages = [Sketch.build(s, config) for s in subsets]
    successes = 0
    for a, message in zip(subsets, messages):
        for b in subsets:
            result = reconcile(message, b)
            assert result.success == peelable_oracle(a, b, config)[0]
            if result.success:
                successes += 1
                assert set(result.target) == a
                assert set(result.added) == a-b and set(result.removed) == b-a
            else:
                assert result.target is None and result.added == result.removed == ()
    assert successes == 4096


def test_common_elements_cancel_even_when_full_sets_overload_the_table():
    common = set(range(3000))
    a, b = common | {10_001}, common | {20_001}
    config = Config(16)
    with_common = peel(Sketch.build(a, config), Sketch.build(b, config))
    without = peel(Sketch.build(a-b, config), Sketch.build(b-a, config))
    assert with_common == without
    assert reconcile(Sketch.build(a, config), b).target == tuple(sorted(a))
    assert reconcile(Sketch.build(common, Config(1)), common).success


def test_stopping_core_and_zero_count_cells_are_not_empty_successes():
    blocked = reconcile(Sketch.build([1, 2], Config(1)), [])
    assert blocked.status == "residual-core" and blocked.residual_cells == 3
    assert blocked.target is None and blocked.added == blocked.removed == ()
    opposite = reconcile(Sketch.build([1], Config(1)), [2])
    assert opposite.status == "residual-core" and opposite.residual_cells == 3
    assert reconcile(Sketch.build([1, 2], Config(16)), []).target == (1, 2)


def test_signs_zero_key_and_uint64_max_are_recovered():
    config = Config(64)
    result = reconcile(Sketch.build([0, 2**64-1, 11], config), [11, 12])
    assert result.success and result.added == (0, 2**64-1) and result.removed == (12,)
    reverse = reconcile(Sketch.build([11, 12], config), [0, 2**64-1, 11])
    assert reverse.added == result.removed and reverse.removed == result.added


def test_complete_set_commitment_catches_false_peel_under_broken_fingerprints(monkeypatch):
    # Deliberately make every 128-bit checksum collide. This is a negative control,
    # not a claim that normal BLAKE2 fingerprints collide on these keys.
    import peelset.core as core
    monkeypatch.setattr(core, "fingerprint", lambda config, key: 0)
    message = Sketch.build([1, 2, 3], Config(1))
    local = Sketch.build([4, 5], Config(1))
    candidate = peel(message, local)
    assert candidate.complete and candidate.added == (1,) and not candidate.removed
    result = reconcile(message, [4, 5])
    assert result.status == "commitment-mismatch" and result.target is None
    assert result.added == result.removed == ()


def test_tampered_digest_and_fingerprint_do_not_return_updates():
    message = Sketch.build([10], Config(16))
    bad_digest = replace(message, digest=bytes(32))
    assert reconcile(bad_digest, []).status == "commitment-mismatch"
    cells = [list(c) for c in message.cells]
    for position in message.config.positions(10):
        cells[position][2] ^= 1
    bad_cells = replace(message, cells=tuple(map(tuple, cells)))
    assert not reconcile(bad_cells, []).success
    assert reconcile(bad_cells, []).target is None


def test_input_order_does_not_change_bytes_and_receiver_is_not_mutated():
    keys = [100, 2, 70, 4]
    message = Sketch.build(keys, Config(8))
    assert message.to_bytes() == Sketch.build(reversed(keys), Config(8)).to_bytes()
    local = [100, 5]
    before = local.copy()
    result = reconcile(message, local)
    assert result.success and local == before and keys == [100, 2, 70, 4]


def test_seed_and_capacity_are_part_of_the_compatibility_contract():
    for config in (Config(17), Config(16, b"a"*16)):
        with pytest.raises(ValueError, match="must agree"):
            peel(Sketch.build([1], Config(16)), Sketch.build([1], config))
    assert fingerprint(Config(16), 0) != fingerprint(Config(16, b"a"*16), 0)


def test_seeded_hypergraph_oracle_for_mixed_signed_differences():
    rng = random.Random(2307)
    for _ in range(80):
        a = set(rng.sample(range(200), 30))
        b = set(rng.sample(range(200), 30))
        config = Config(rng.randrange(8, 45), rng.getrandbits(128).to_bytes(16, "big"))
        result = reconcile(Sketch.build(a, config), b)
        assert result.success == peelable_oracle(a, b, config)[0]
        if result.success:
            assert set(result.target) == a


@pytest.mark.parametrize("keys", [[1, 1], [-1], [2**64], [True], [1.0], ["1"]])
def test_invalid_set_inputs_rejected(keys):
    with pytest.raises(ValueError):
        Sketch.build(keys, Config(16))


@pytest.mark.parametrize("width,seed", [(0, b"a"*16), (16385, b"a"*16), (True, b"a"*16), (4, b"short"), (4, "a"*16)])
def test_invalid_config_rejected(width, seed):
    with pytest.raises(ValueError):
        Config(width, seed)
