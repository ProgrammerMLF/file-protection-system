# crypto_core.py
"""
crypto_core.py

Features:
- PBKDF2 passphrase -> 64 bytes (32 bytes enc key, 32 bytes hmac key)
- Keystream mode (vigenere-like) using HMAC-based keystream generator (non-repeating stream)
- AES-GCM mode for modern AEAD encryption
- Base64 container: HEADER_JSON + b'\n\n' + CIPHERTEXT(+AES_TAG) + HMAC (when used)
- Streaming support for keystream mode (chunked)
- Simple API:
    encrypt_file(in_path, out_path, passphrase, mode='keystream'|'aesgcm', ...)
    decrypt_file(in_path, out_dir, passphrase, ...)
"""

import os
import json
import base64
import hmac
import hashlib
import tempfile
from hashlib import pbkdf2_hmac
from time import time
from typing import Tuple, Generator, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = "VGENX"   # marker
VERSION = 2
HMAC_LEN = 32

# default PBKDF2 iterations (adjust for your environment)
DEFAULT_PBKDF2_ITERS = 200_000

# Keystream block size (bytes produced per HMAC invocation)
_KS_BLOCK = 32  # HMAC-SHA256 output


def derive_keys(passphrase: str, salt: bytes, iterations: int = DEFAULT_PBKDF2_ITERS) -> Tuple[bytes, bytes]:
    """
    PBKDF2-HMAC-SHA256 -> derive 64 bytes: first 32 => enc key, last 32 => mac key
    For AES-GCM mode: enc_key is AES key (32 bytes -> AES-256)
    For keystream mode: enc_key is the HMAC key for keystream generator
    """
    dk = pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64)
    return dk[:32], dk[32:]


def _hmac_keystream_generator(k: bytes, nonce: bytes) -> Generator[bytes, None, None]:
    """
    Simple HMAC-DRBG-like keystream:
    For counter = 1.. produce HMAC_SHA256(k, nonce || counter_be32)
    Concatenate outputs to form a stream.
    """
    counter = 1
    while True:
        ctr = counter.to_bytes(4, "big")
        data = nonce + ctr
        out = hmac.new(k, data, hashlib.sha256).digest()  # 32 bytes
        yield out
        counter += 1


def keystream_bytes(k: bytes, nonce: bytes, length: int) -> bytes:
    """
    Return `length` bytes of keystream generated from key k and nonce.
    """
    g = _hmac_keystream_generator(k, nonce)
    out = bytearray()
    while len(out) < length:
        out.extend(next(g))
    return bytes(out[:length])


def xor_bytes_streamed(fin, fout, k_stream_key: bytes, nonce: bytes, chunk_size: int = 64 * 1024):
    """
    Read from file-like `fin` (binary), XOR with keystream and write to file-like `fout`.
    Keystream generated with HMAC-based generator using k_stream_key and nonce.
    This function streams and does NOT load entire file in memory.
    """
    ks_gen = _hmac_keystream_generator(k_stream_key, nonce)
    ks_buffer = b""
    while True:
        chunk = fin.read(chunk_size)
        if not chunk:
            break
        needed = len(chunk)
        # ensure ks_buffer has enough bytes
        while len(ks_buffer) < needed:
            ks_buffer += next(ks_gen)
        # XOR
        xored = bytes(a ^ b for a, b in zip(chunk, ks_buffer[:needed]))
        fout.write(xored)
        # drop used keystream bytes
        ks_buffer = ks_buffer[needed:]


def encrypt_file(in_path: str, out_path_b64: str, passphrase: str,
                 mode: str = "keystream",
                 pbkdf2_iters: int = DEFAULT_PBKDF2_ITERS,
                 chunk_size: int = 64 * 1024) -> None:
    """
    Encrypt a file and write a Base64-encoded container to out_path_b64.

    mode:
        - 'keystream' : stream XOR using HMAC-based keystream (recommended replacement for Vigenere)
        - 'aesgcm'    : AES-256-GCM authenticated encryption (recommended for real security)

    Container (raw bytes) layout (mode='keystream'):
        HEADER_JSON + b'\n\n' + CIPHERTEXT + HMAC

    Container (raw bytes) layout (mode='aesgcm'):
        HEADER_JSON + b'\n\n' + AES_CIPHERTEXT (includes tag appended by AESGCM) 
        (We still append an HMAC for container integrity if you want; AES-GCM already authenticates ciphertext)

    The whole raw container is Base64-encoded and written to out_path_b64.
    """
    mode = mode.lower()
    if mode not in ("keystream", "aesgcm"):
        raise ValueError("Unsupported mode; choose 'keystream' or 'aesgcm'")

    salt = os.urandom(32)
    k_enc, k_mac = derive_keys(passphrase, salt, pbkdf2_iters)

    header = {
        "magic": MAGIC,
        "ver": VERSION,
        "mode": mode,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iter": pbkdf2_iters,
        "orig_name": os.path.basename(in_path),
        "ts": int(time())
    }
    # For keystream we will also include a nonce; for AES-GCM include nonce
    nonce = os.urandom(12)  # 12 bytes appears safe for AES-GCM and our keystream
    header["nonce"] = base64.b64encode(nonce).decode("ascii")
    header_bytes = (json.dumps(header, separators=(",", ":"), sort_keys=True) + "\n\n").encode("utf-8")

    # create temp raw container
    tmp = tempfile.NamedTemporaryFile(delete=False)
    tmp_path = tmp.name
    try:
        tmp.write(header_bytes)

        if mode == "keystream":
            # streaming XOR using HMAC-based keystream (k_enc is used as keystream HMAC key)
            # We will compute an HMAC over header + ciphertext for integrity using k_mac
            mac = hmac.new(k_mac, digestmod=hashlib.sha256)
            mac.update(header_bytes)
            with open(in_path, "rb") as fin:
                # We'll write ciphertext directly to tmp, while updating mac
                # But we need to generate keystream in-stream -- use xor_bytes_streamed with temporary buffer
                # We'll produce ciphertext into another temp file to capture bytes for mac update as we go,
                # or we can do it directly updating mac after each chunk
                ks_gen = _hmac_keystream_generator(k_enc, nonce)
                ks_buffer = b""
                while True:
                    chunk = fin.read(chunk_size)
                    if not chunk:
                        break
                    # ensure ks_buffer long enough
                    while len(ks_buffer) < len(chunk):
                        ks_buffer += next(ks_gen)
                    ciphertext_chunk = bytes(a ^ b for a, b in zip(chunk, ks_buffer[:len(chunk)]))
                    tmp.write(ciphertext_chunk)
                    mac.update(ciphertext_chunk)
                    ks_buffer = ks_buffer[len(chunk):]
            mac_bytes = mac.digest()
            tmp.write(mac_bytes)

        else:  # aesgcm
            # AES-GCM requires full plaintext for simple API; read whole file (acceptable for typical sizes)
            with open(in_path, "rb") as fin:
                plaintext = fin.read()
            aesgcm = AESGCM(k_enc)  # AES-256-GCM
            ct = aesgcm.encrypt(nonce, plaintext, header_bytes)  # pass header as AAD (authenticated)
            tmp.write(ct)
            # For AES-GCM ct includes tag, so AES provides authenticity. Optionally append an HMAC using k_mac:
            # We'll still append an HMAC for container-level protection of header + ct
            mac = hmac.new(k_mac, digestmod=hashlib.sha256)
            mac.update(header_bytes)
            mac.update(ct)
            tmp.write(mac.digest())

        tmp.close()

        # Base64 encode raw container into final out_path
        with open(tmp_path, "rb") as f_raw, open(out_path_b64, "wb") as f_out:
            raw = f_raw.read()
            f_out.write(base64.b64encode(raw))

    finally:
        try:
            os.remove(tmp_path)
        except Exception:
            pass


def decrypt_file(in_path_b64: str, out_dir: str, passphrase: str,
                 chunk_size: int = 64 * 1024) -> str:
    """
    Decrypt a Base64-encoded container file and write output to out_dir.
    Returns path to recovered file.
    """
    with open(in_path_b64, "rb") as f:
        b64 = f.read()
    try:
        raw = base64.b64decode(b64)
    except Exception as e:
        raise ValueError("Not a valid base64 container or file corrupted") from e

    split_idx = raw.find(b"\n\n")
    if split_idx == -1:
        raise ValueError("Invalid container format (missing header delimiter)")
    header_bytes = raw[: split_idx + 2]
    header_json = header_bytes[:-2].decode("utf-8")
    header = json.loads(header_json)

    if header.get("magic") != MAGIC:
        raise ValueError("Bad magic; not a VGEN container")
    mode = header.get("mode", "keystream")
    salt = base64.b64decode(header["salt"])
    pbkdf2_iters = int(header["iter"])
    nonce = base64.b64decode(header["nonce"])
    orig_name = header.get("orig_name", "decrypted.bin")

    k_enc, k_mac = derive_keys(passphrase, salt, pbkdf2_iters)

    # depending on mode, locate mac and ciphertext
    if mode == "keystream":
        # last 32 bytes are HMAC
        if len(raw) < split_idx + 2 + HMAC_LEN:
            raise ValueError("Container too short")
        mac_stored = raw[-HMAC_LEN:]
        ciphertext = raw[split_idx + 2 : -HMAC_LEN]
        # verify mac
        mac = hmac.new(k_mac, digestmod=hashlib.sha256)
        mac.update(header_bytes)
        mac.update(ciphertext)
        if not hmac.compare_digest(mac.digest(), mac_stored):
            raise ValueError("HMAC mismatch — wrong passphrase or corrupted file")
        # decrypt by streaming keystream
        out_path = os.path.join(out_dir, orig_name)
        with open(out_path, "wb") as fout:
            # generate ks blocks and XOR
            ks_gen = _hmac_keystream_generator(k_enc, nonce)
            ks_buffer = b""
            start = 0
            while start < len(ciphertext):
                chunk = ciphertext[start : start + chunk_size]
                needed = len(chunk)
                while len(ks_buffer) < needed:
                    ks_buffer += next(ks_gen)
                pchunk = bytes(a ^ b for a, b in zip(chunk, ks_buffer[:needed]))
                fout.write(pchunk)
                ks_buffer = ks_buffer[needed:]
                start += chunk_size
        return out_path

    elif mode == "aesgcm":
        # AES-GCM mode: ciphertext then appended HMAC (we appended mac in encrypt step)
        if len(raw) < split_idx + 2 + HMAC_LEN:
            raise ValueError("Container too short")
        mac_stored = raw[-HMAC_LEN:]
        ct = raw[split_idx + 2 : -HMAC_LEN]
        # verify container mac
        mac = hmac.new(k_mac, digestmod=hashlib.sha256)
        mac.update(header_bytes)
        mac.update(ct)
        if not hmac.compare_digest(mac.digest(), mac_stored):
            raise ValueError("HMAC mismatch — wrong passphrase or corrupted file")
        # decrypt with AESGCM; header_bytes used as AAD during encrypt
        aesgcm = AESGCM(k_enc)
        try:
            plaintext = aesgcm.decrypt(nonce, ct, header_bytes)
        except Exception as e:
            raise ValueError("AES-GCM decrypt failed (wrong key / corrupted)") from e
        out_path = os.path.join(out_dir, orig_name)
        with open(out_path, "wb") as fout:
            fout.write(plaintext)
        return out_path

    else:
        raise ValueError("Unsupported mode in container")
