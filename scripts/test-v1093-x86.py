import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
overlay = root / "overlays/v1093-x86"
manifest = json.loads((overlay / "overlay.json").read_text())
assert len(manifest) == 32
for name, entry in manifest.items():
    path = overlay / "files" / name
    assert path.resolve().is_relative_to(overlay.resolve())
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == entry["candidate"], name
print("CANDIDATE_SHA256_OK: 32")

src = (overlay / "files/libs/hbb_common/src/password_security.rs").read_text()
start = src.index("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum ApproveMode")
end = src.index("\n}", start) + 2
enum = src[start:end]
start = src.index("fn rogoremote_x86_approve_mode")
end = src.index("\npub fn approve_mode()", start)
policy = src[start:end]
assert "return rogoremote_x86_approve_mode(persistent_access_selected());" in src
assert "if !rogoremote_windows_user_scope_supported()? {" in src
(root / "verified-x86-policy.rs").write_text(enum + "\n" + policy + "\n")
print("POLICY_TEST_EXTRACTED")
