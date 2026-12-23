import zlib


def decode_inventory(stored):
    if not stored.startswith(b"\xffASE\x01"):
        return stored
    size = int.from_bytes(stored[5:9], "big")
    assert 4096 <= size <= 16 * 1024 * 1024
    decoder = zlib.decompressobj()
    raw = decoder.decompress(stored[9:], size + 1)
    assert len(raw) == size and decoder.eof and not decoder.unused_data
    return raw
