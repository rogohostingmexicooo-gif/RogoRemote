"""Validate explicitly supplied payloads and generate resource/hash files."""
import argparse
import hashlib
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAX = 512 * 1024 * 1024

def validate(path, expected, machine, magic):
    assert path.is_file() and not path.is_symlink(), f"Invalid file: {path}"
    assert 512 <= path.stat().st_size <= MAX, f"Invalid size: {path}"
    data = path.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    assert len(expected) == 64 and actual == expected.lower(), "SHA256 mismatch"
    assert data[:2] == b"MZ"
    offset, = struct.unpack_from("<I", data, 60)
    assert 64 <= offset <= len(data) - 26
    assert data[offset:offset+4] == b"PE\0\0"
    assert struct.unpack_from("<H", data, offset+4)[0] == machine
    assert struct.unpack_from("<H", data, offset+24)[0] == magic
    flags, = struct.unpack_from("<H", data, offset+22)
    assert flags & 2 and not flags & 0x2000
    return data, actual

def main():
    p = argparse.ArgumentParser()
    for arch in ("x86", "x64"):
        p.add_argument("--" + arch, type=Path, required=True)
        p.add_argument("--sha-" + arch, required=True)
    args = p.parse_args()
    files = [
        ("x86", args.x86, args.sha_x86, 0x14c, 0x10b),
        ("x64", args.x64, args.sha_x64, 0x8664, 0x20b),
    ]
    # Validate both before generating any resource.
    items = [(arch, *validate(path, sha, machine, magic))
             for arch, path, sha, machine, magic in files]
    targets = [ROOT / f"payload-{arch}.exe" for arch, *_ in items]
    targets += [ROOT / "payload_hashes.h", ROOT / "payloads.rc"]
    assert not any(t.exists() or t.is_symlink() for t in targets), "Generated file already exists"
    lines = ["#ifndef ROGO_PAYLOAD_HASHES_H", "#define ROGO_PAYLOAD_HASHES_H"]
    for arch, data, sha in items:
        with (ROOT / f"payload-{arch}.exe").open("xb") as f:
            f.write(data)
        digest = ", ".join("0x" + sha[i:i+2] for i in range(0, 64, 2))
        lines.append(f"static const unsigned char rogo_{arch}_sha256[32] = {{{digest}}};")
        print(f"VERIFIED_{arch.upper()}: {sha} ({len(data)} bytes)")
    lines.append("#endif")
    with (ROOT / "payload_hashes.h").open("x") as f:
        f.write("\n".join(lines) + "\n")
    with (ROOT / "payloads.rc").open("x") as f:
        f.write('201 RCDATA "payload-x86.exe"\n202 RCDATA "payload-x64.exe"\n')

if __name__ == "__main__":
    main()
