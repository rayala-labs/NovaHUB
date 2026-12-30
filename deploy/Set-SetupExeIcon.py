"""Replace the IExpress stub icon and optionally require elevation before extraction."""
import ctypes
import struct
import sys
from ctypes import wintypes as w

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.BeginUpdateResourceW.restype = ctypes.c_void_p
k.BeginUpdateResourceW.argtypes = [w.LPCWSTR, w.BOOL]
k.UpdateResourceW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, w.WORD, ctypes.c_void_p, w.DWORD]
k.UpdateResourceW.restype = w.BOOL
k.EndUpdateResourceW.argtypes = [ctypes.c_void_p, w.BOOL]
k.EndUpdateResourceW.restype = w.BOOL


def fail(msg):
    raise SystemExit(f"{msg} (win32 {ctypes.get_last_error()})")


def main():
    exe, ico = sys.argv[1], sys.argv[2]
    require_admin = "--require-admin" in sys.argv[3:]
    data = open(ico, "rb").read()
    reserved, typ, count = struct.unpack_from("<HHH", data, 0)
    if typ != 1 or not count:
        fail(f"{ico} is not an icon")
    entries = []
    off = 6
    for _ in range(count):
        ww, hh, colors, _r, planes, bitcount, nbytes, imageoff = struct.unpack_from("<BBBBHHII", data, off)
        entries.append((ww, hh, colors, planes or 1, bitcount or 32, data[imageoff:imageoff + nbytes]))
        off += 16
    group = struct.pack("<HHH", 0, 1, count)
    for i, (ww, hh, colors, planes, bitcount, blob) in enumerate(entries, 1):
        group += struct.pack("<BBBBHHIH", ww, hh, colors, 0, planes, bitcount, len(blob), i)
    handle = k.BeginUpdateResourceW(exe, False)
    if not handle:
        fail(f"could not open {exe}")
    bufs = []

    def put(typ, name, blob):
        buf = ctypes.create_string_buffer(blob)
        bufs.append(buf)
        if not k.UpdateResourceW(handle, ctypes.c_void_p(typ), ctypes.c_void_p(name), 1033, ctypes.cast(buf, ctypes.c_void_p), len(blob)):
            fail(f"could not write icon resource {typ}/{name}")

    for old in range(1, 14):
        k.UpdateResourceW(handle, ctypes.c_void_p(3), ctypes.c_void_p(old), 1033, None, 0)
    for i, entry in enumerate(entries, 1):
        put(3, i, entry[5])
    put(14, 3000, group)
    if require_admin:
        manifest = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security>
  </trustInfo>
</assembly>"""
        put(24, 1, manifest)
    if not k.EndUpdateResourceW(handle, False):
        fail("could not save the icon")
    print(f"icon set: {count} images from {ico}" + ("; elevation required before extraction" if require_admin else ""))


if __name__ == "__main__":
    main()
