import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from node_announce import _resolve_v8_pq_tip  # noqa: E402
from yadacoin.core.pqkeychain import pq_kel_key  # noqa: E402


def _keys():
    seed = b"node-announce-helper-seed-000000"
    return [pq_kel_key(seed, "sf", i) for i in range(6)]


def test_resolve_fused_v8_pq_tip_uses_confirming_half():
    keys = _keys()
    confirming = SimpleNamespace(
        public_key_hash=keys[2][2],
        prerotated_key_hash=keys[3][2],
        twice_prerotated_key_hash=keys[4][2],
    )
    latest = SimpleNamespace(
        rotations=[object(), object()],
        counter=3,
        public_key_hash=keys[1][2],
        prerotated_key_hash=keys[2][2],
        twice_prerotated_key_hash=keys[3][2],
        expand_multi_rotation_events=lambda: [object(), confirming],
    )
    tip, start_index, signer = _resolve_v8_pq_tip(
        latest, b"node-announce-helper-seed-000000", "sf"
    )
    assert tip is confirming
    assert start_index == 3
    assert signer[2] == keys[3][2]


def test_resolve_legacy_v8_pq_tip_uses_prerotated_signer():
    keys = _keys()
    latest = SimpleNamespace(
        rotations=[],
        counter=4,
        public_key_hash=keys[2][2],
        prerotated_key_hash=keys[3][2],
        twice_prerotated_key_hash=keys[4][2],
    )
    tip, start_index, signer = _resolve_v8_pq_tip(
        latest, b"node-announce-helper-seed-000000", "sf"
    )
    assert tip is latest
    assert start_index == 3
    assert signer[2] == keys[3][2]


def test_append_announcement_change_returns_leftover_to_tip():
    from types import SimpleNamespace

    from node_announce import _append_announcement_change
    from yadacoin.core.transaction import Output

    txn = SimpleNamespace(
        outputs=[Output(to="yada1recipient", value=12.5)],
        prerotated_key_hash="yada1next",
    )
    _append_announcement_change(txn, 12.5, 25.0)
    assert len(txn.outputs) == 2
    assert txn.outputs[1].to == "yada1next"
    assert txn.outputs[1].value == 12.5

    exact = SimpleNamespace(
        outputs=[Output(to="yada1recipient", value=12.5)],
        prerotated_key_hash="yada1next",
    )
    _append_announcement_change(exact, 12.5, 12.5)
    assert len(exact.outputs) == 1
