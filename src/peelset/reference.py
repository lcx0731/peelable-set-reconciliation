"""A known-set hypergraph oracle; it never reads XOR values or fingerprints."""


def peelable_oracle(sender, receiver, config):
    """Repeatedly scan true cell memberships for degree-one vertices.

    This expensive oracle uses the actual symmetric difference, which a real
    receiver does not know. It validates structural peeling, not digest security.
    """
    remaining = set(sender) ^ set(receiver)
    positions = {key: config.positions(key) for key in remaining}
    cells = [set() for _ in range(3*config.width)]
    for key, places in positions.items():
        for position in places:
            cells[position].add(key)
    while remaining:
        singleton = next((next(iter(cell)) for cell in cells if len(cell) == 1), None)
        if singleton is None:
            break
        remaining.remove(singleton)
        for position in positions[singleton]:
            cells[position].remove(singleton)
    return not remaining, len(remaining)
