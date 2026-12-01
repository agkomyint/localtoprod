"""Sign a release for the agent's built-in updater.

    python scripts/sign_release.py keygen
    python scripts/sign_release.py sign <exe> <version> [notes]

The private key lives OUTSIDE the repo (%APPDATA%/localtoprod-release/update-signing.key,
or $LOCALTOPROD_SIGNING_KEY). Never commit it. Back it up somewhere safe: if it's lost,
existing installs can't auto-update anymore; if it leaks, anyone can push updates to them.

`sign` writes latest.json next to the exe. Upload both to the GitHub release.
The agent verifies the Ed25519 signature over
    "localtoprod-update-v1\n<platform>\n<version>\n<sha256>"
with the public key compiled into it (agent/src/update.rs), then checks the
downloaded file's SHA-256.
"""
import base64, hashlib, json, os, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

REPO = "agkomyint/localtoprod"
PLATFORM = "windows-x64"
ASSET = "localtoprod-windows-x64.exe"


def key_path() -> Path:
    if os.environ.get("LOCALTOPROD_SIGNING_KEY"):
        return Path(os.environ["LOCALTOPROD_SIGNING_KEY"])
    base = os.environ.get("APPDATA") or os.path.expanduser("~/.config")
    return Path(base) / "localtoprod-release" / "update-signing.key"


def pub_b64(sk: Ed25519PrivateKey) -> str:
    raw = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def load() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(key_path().read_text().strip()))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "keygen":
        p = key_path()
        if p.exists():
            sys.exit(f"{p} already exists; refusing to overwrite (that would orphan every install)")
        p.parent.mkdir(parents=True, exist_ok=True)
        sk = Ed25519PrivateKey.generate()
        raw = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        p.write_text(base64.b64encode(raw).decode())
        print(f"private key: {p}  (back it up, never commit it)")
        print(f"public key (put in agent/src/update.rs): {pub_b64(sk)}")
    elif cmd == "pubkey":
        print(pub_b64(load()))
    elif cmd == "sign" and len(sys.argv) >= 4:
        exe, version = Path(sys.argv[2]), sys.argv[3].lstrip("v")
        notes = sys.argv[4] if len(sys.argv) > 4 else ""
        data = exe.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        msg = f"localtoprod-update-v1\n{PLATFORM}\n{version}\n{sha}".encode()
        sig = base64.b64encode(load().sign(msg)).decode()
        manifest = {
            "version": version,
            "platform": PLATFORM,
            "url": f"https://github.com/{REPO}/releases/download/v{version}/{ASSET}",
            "sha256": sha,
            "size": len(data),
            "notes": notes,
            "sig": sig,
        }
        out = exe.parent / "latest.json"
        out.write_text(json.dumps(manifest, indent=2))
        print(f"wrote {out}  (v{version}, sha256 {sha})")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
