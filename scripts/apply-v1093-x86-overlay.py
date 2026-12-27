import sys
import json
import hashlib
from pathlib import Path, PurePosixPath

root = Path(sys.argv[1]).resolve()
check_only = "--check" in sys.argv[2:]

overlay = (
    Path(__file__).resolve().parents[1]
    / "overlays"
    / "v1093-x86"
)

manifest = json.loads(
    (overlay / "overlay.json").read_text()
)

assert len(manifest) == 32

def digest(data):
    return hashlib.sha256(data).hexdigest()

def safe(root, name):
    relative = PurePosixPath(name)

    assert not relative.is_absolute()
    assert ".." not in relative.parts
    assert "\\" not in name

    result = root

    for part in relative.parts:
        result = result / part

        assert not result.is_symlink(), (
            "Unexpected symlink: " + str(result)
        )

    return result

validated = []

for name, expected in sorted(manifest.items()):
    source = safe(overlay / "files", name)
    target = safe(root, name)

    data = source.read_bytes()

    if digest(data) != expected["candidate"]:
        normalized = data.replace(b"\r\n", b"\n")

        assert digest(normalized) == expected["candidate"], (
            "Candidate checksum mismatch: " + name
        )

        data = normalized

        print("Verified CRLF normalization:", name)

    if expected["original"] is None:
        assert not target.exists(), (
            "Unexpected existing file: " + name
        )
    else:
        assert target.is_file(), (
            "Original file missing: " + name
        )

        actual = target.read_bytes()

        if digest(actual) != expected["original"]:
            normalized = actual.replace(b"\r\n", b"\n")

            assert digest(normalized) == expected["original"], (
                "Unexpected original source: " + name
            )

    validated.append((target, data))

    print("VERIFIED:", name)

if not check_only:
    for target, data in validated:
        target.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        target.write_bytes(data)

        assert target.read_bytes() == data

    print("ROGOREMOTE_V1093_X86_OVERLAY_APPLIED")
else:
    print("ROGOREMOTE_V1093_X86_OVERLAY_CHECK_OK")

print("FILES:", len(validated))
