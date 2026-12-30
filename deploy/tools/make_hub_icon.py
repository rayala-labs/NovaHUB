"""Builds web/public/hub.ico from the Nova Hub mark (web/public/brand/nova-logo-dot.svg). Standard library only.
Run after the mark changes; the .ico is committed and ships as <InstallDir>\\app\\wwwroot\\hub.ico."""
import struct
import sys
import zlib
from pathlib import Path

NAVY, GOLD = (0x24, 0x33, 0x4D), (0xE0, 0xB8, 0x61)
STAR = [(16, 4.5), (18.6, 13.4), (27.5, 16), (18.6, 18.6), (16, 27.5), (13.4, 18.6), (4.5, 16), (13.4, 13.4)]
SIZES = (16, 20, 24, 32, 40, 48, 64, 256)


def _in_star(x, y):
    inside, j = False, len(STAR) - 1
    for i, (xi, yi) in enumerate(STAR):
        xj, yj = STAR[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def _colour(x, y):
    dx, dy = max(8 - x, x - 24, 0), max(8 - y, y - 24, 0)
    if dx * dx + dy * dy > 64:
        return None
    if (x - 16) ** 2 + (y - 16) ** 2 <= 2.6 ** 2:
        return NAVY
    return GOLD if _in_star(x, y) else NAVY


def render(px):
    """Rows of (r, g, b, a), top to bottom."""
    n = 4 if px >= 128 else 8
    step = 32.0 / px / n
    rows = []
    for py in range(px):
        row = []
        for qx in range(px):
            hits = [c for a in range(n) for b in range(n)
                    if (c := _colour((qx * n + b + 0.5) * step, (py * n + a + 0.5) * step))]
            k = len(hits)
            row.append(tuple(round(sum(c[i] for c in hits) / k) for i in range(3)) + (round(255 * k / (n * n)),) if k else (0, 0, 0, 0))
        rows.append(row)
    return rows


def _png(rows):
    px = len(rows)
    raw = b"".join(b"\0" + b"".join(bytes(p) for p in r) for r in rows)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))  # noqa: E731
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", px, px, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def _dib(rows):
    px = len(rows)
    bgra = b"".join(bytes((b, g, r, a)) for row in reversed(rows) for r, g, b, a in row)
    mask = bytes(((px + 31) // 32 * 4) * px)
    return struct.pack("<3I2H6I", 40, px, px * 2, 1, 32, 0, len(bgra) + len(mask), 0, 0, 0, 0) + bgra + mask


def build():
    images = [(_png if s == 256 else _dib)(render(s)) for s in SIZES]
    head, off = struct.pack("<3H", 0, 1, len(SIZES)), 6 + 16 * len(SIZES)
    for s, d in zip(SIZES, images):
        head += struct.pack("<4B2H2I", s % 256, s % 256, 0, 0, 1, 32, len(d), off)
        off += len(d)
    return head + b"".join(images)


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "web" / "public" / "hub.ico"
    out.write_bytes(build())
    print(out, out.stat().st_size)
