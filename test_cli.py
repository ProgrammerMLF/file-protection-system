

import sys
import os
import hashlib
from crypto_core import encrypt_file, decrypt_file

def sha256sum(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return

    cmd = sys.argv[1].lower()

    if cmd == "enc":
        if len(sys.argv) < 5:
            print("Usage: python test_cli.py enc <input-file> <out-file.vg64> <passphrase> [mode]")
            return
        in_file = sys.argv[2]
        out_file = sys.argv[3]
        passphrase = sys.argv[4]
        mode = sys.argv[5] if len(sys.argv) >= 6 else "keystream"
        print(f"Encrypting {in_file} -> {out_file} using mode={mode}")
        encrypt_file(in_file, out_file, passphrase, mode=mode)
        print("Done. Created:", out_file)

    elif cmd == "dec":
        if len(sys.argv) < 5:
            print("Usage: python test_cli.py dec <input-file.vg64> <output-dir> <passphrase>")
            return
        in_file = sys.argv[2]
        out_dir = sys.argv[3]
        passphrase = sys.argv[4]
        print(f"Decrypting {in_file} -> {out_dir}")
        out_path = decrypt_file(in_file, out_dir, passphrase)
        print("Done. Recovered file:", out_path)

    elif cmd == "check":
        if len(sys.argv) < 4:
            print("Usage: python test_cli.py check <original-file> <decrypted-file>")
            return
        orig = sys.argv[2]
        dec = sys.argv[3]
        h1 = sha256sum(orig)
        h2 = sha256sum(dec)
        if h1 == h2:
            print("✅ Files match (SHA256):", h1)
        else:
            print("❌ Files differ:")
            print(" Original:", h1)
            print(" Decrypted:", h2)

    else:
        print(__doc__)

if __name__ == "__main__":
    main()
