"""Shared wire-only Python adapter. Object layout is validated in Rattle."""

LIMIT = 16 * 1024 * 1024
MODES = (b"40000", b"100644", b"100755")


def commit_wire(body, call):
    out = call(b"LC" + body)
    if len(out) < 25:
        raise ValueError("Truncated native commit links")
    cursor = int.from_bytes(out[:4], "big")
    count = out[4]
    if len(out) != 25 + count * 20 or count > 16 or not 2 <= cursor <= len(body):
        raise ValueError("Invalid native commit links")
    tree = out[5:25]
    parents = [out[i:i+20] for i in range(25, len(out), 20)]
    return tree, parents, body[cursor:]


def tree_wire(body, call, *, limit=100000):
    out = call(b"LT" + body)
    if len(out) < 4:
        raise ValueError("Truncated native tree links")
    count = int.from_bytes(out[:4], "big")
    if count > limit or count > (len(out) - 4) // 23:
        raise ValueError("Invalid native tree link count")
    result = []
    pos = 4
    for _ in range(count):
        if len(out) - pos < 23:
            raise ValueError("Truncated native tree link row")
        mode, size = out[pos:pos+2]
        pos += 2
        if mode > 2 or not size or len(out) - pos < size + 20:
            raise ValueError("Invalid native tree link row")
        result.append((MODES[mode], out[pos:pos+size], out[pos+size:pos+size+20]))
        pos += size + 20
    if pos != len(out):
        raise ValueError("Trailing bytes in native tree links")
    return result
