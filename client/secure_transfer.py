import argparse
import base64
import hashlib
import hmac
import os
from pathlib import Path

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    # 64 bytes total: 32 for AES key, 32 for HMAC key
    kdf = Scrypt(salt=salt, length=64, n=2**14, r=8, p=1)
    km = kdf.derive(passphrase.encode("utf-8"))
    return km[:32], km[32:]


def chunk_bytes(data: bytes, chunk_size: int) -> list[bytes]:
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


def chunk_hmacs(hmac_key: bytes, chunks: list[bytes]) -> list[bytes]:
    out = []
    for i, ch in enumerate(chunks):
        idx = i.to_bytes(4, "big")
        out.append(hmac.new(hmac_key, idx + ch, hashlib.sha256).digest())
    return out


def manifest_hmac(hmac_key: bytes, chunk_hmac_list: list[bytes], chunk_size: int, chunk_count: int) -> bytes:
    payload = b"".join(chunk_hmac_list) + chunk_size.to_bytes(4, "big") + chunk_count.to_bytes(4, "big")
    return hmac.new(hmac_key, payload, hashlib.sha256).digest()


def http_session(api_key: str | None):
    s = requests.Session()
    if api_key:
        s.headers.update({"X-API-Key": api_key})
    return s


def cmd_upload(args):
    file_path = Path(args.file).expanduser().resolve()
    if not file_path.exists():
        raise SystemExit(f"File not found: {file_path}")

    chunk_size = args.chunk_size
    passphrase = args.passphrase

    print(f"[+] Plaintext SHA256: {sha256_file(file_path)}")

    plaintext = file_path.read_bytes()

    # Client-side crypto (server never sees keys or plaintext)
    salt = os.urandom(16)
    nonce = os.urandom(12)  # AES-GCM standard nonce size
    aad = f"Syntecxhub|{file_path.name}".encode("utf-8")

    aes_key, hmac_key = derive_keys(passphrase, salt)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)  # ciphertext includes GCM tag

    chunks = chunk_bytes(ciphertext, chunk_size)
    ch_hmacs = chunk_hmacs(hmac_key, chunks)
    m_hmac = manifest_hmac(hmac_key, ch_hmacs, chunk_size, len(chunks))

    sess = http_session(args.api_key)

    # Init upload (send metadata)
    init_payload = {
        "filename": file_path.name,
        "salt_b64": b64e(salt),
        "nonce_b64": b64e(nonce),
        "aad_b64": b64e(aad),
        "chunk_size": chunk_size,
        "chunk_count": len(chunks),
        "chunk_hmacs_b64": [b64e(x) for x in ch_hmacs],
        "manifest_hmac_b64": b64e(m_hmac),
    }

    init_url = f"{args.url.rstrip('/')}/upload/init"
    r = sess.post(init_url, json=init_payload, verify=(False if args.insecure else args.verify))
    r.raise_for_status()
    file_id = r.json()["file_id"]
    print(f"[+] file_id: {file_id}")

    # Upload chunks
    chunk_url = f"{args.url.rstrip('/')}/upload/chunk"
    for i, ch in enumerate(chunks):
        files = {"chunk": (f"chunk_{i}.bin", ch, "application/octet-stream")}
        data = {"file_id": file_id, "index": str(i)}
        rr = sess.post(chunk_url, data=data, files=files, verify=(False if args.insecure else args.verify))
        rr.raise_for_status()
        if (i + 1) % max(1, args.progress_every) == 0 or i == len(chunks) - 1:
            print(f"    uploaded chunk {i+1}/{len(chunks)}")

    # Finish
    fin_url = f"{args.url.rstrip('/')}/upload/finish"
    fr = sess.post(fin_url, params={"file_id": file_id}, verify=(False if args.insecure else args.verify))
    fr.raise_for_status()
    print("[+] Upload complete.")
    print(f"[+] Save this file_id for download: {file_id}")


def cmd_download(args):
    passphrase = args.passphrase
    out_path = Path(args.out).expanduser().resolve() if args.out else None

    sess = http_session(args.api_key)

    meta_url = f"{args.url.rstrip('/')}/files/{args.file_id}/meta"
    r = sess.get(meta_url, verify=(False if args.insecure else args.verify))
    r.raise_for_status()
    meta = r.json()

    if not meta.get("complete"):
        raise SystemExit("Upload not marked complete on server (try again later or re-finish).")

    salt = b64d(meta["salt_b64"])
    nonce = b64d(meta["nonce_b64"])
    aad = b64d(meta["aad_b64"])
    chunk_size = int(meta["chunk_size"])
    chunk_count = int(meta["chunk_count"])
    chunk_hmac_list = [b64d(x) for x in meta["chunk_hmacs_b64"]]
    manifest_hmac_expected = b64d(meta["manifest_hmac_b64"])

    aes_key, hmac_key = derive_keys(passphrase, salt)

    # Verify manifest first (prevents trusting tampered chunk_hmac list)
    manifest_actual = manifest_hmac(hmac_key, chunk_hmac_list, chunk_size, chunk_count)
    if not hmac.compare_digest(manifest_actual, manifest_hmac_expected):
        raise SystemExit("Manifest HMAC mismatch: metadata tampered or wrong passphrase.")

    # Download + verify each chunk
    chunks = []
    for i in range(chunk_count):
        chunk_url = f"{args.url.rstrip('/')}/files/{args.file_id}/chunk/{i}"
        rr = sess.get(chunk_url, verify=(False if args.insecure else args.verify))
        rr.raise_for_status()
        ch = rr.content

        expected = chunk_hmac_list[i]
        actual = hmac.new(hmac_key, i.to_bytes(4, "big") + ch, hashlib.sha256).digest()
        if not hmac.compare_digest(actual, expected):
            raise SystemExit(f"Chunk HMAC mismatch at index {i}: data corrupted/tampered.")

        chunks.append(ch)
        if (i + 1) % max(1, args.progress_every) == 0 or i == chunk_count - 1:
            print(f"    downloaded chunk {i+1}/{chunk_count}")

    ciphertext = b"".join(chunks)

    # Decrypt
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)

    if out_path is None:
        fname = meta.get("filename", "downloaded.bin")
        out_path = Path.cwd() / f"downloaded_{fname}"

    out_path.write_bytes(plaintext)
    print(f"[+] Wrote decrypted file: {out_path}")
    print(f"[+] Decrypted SHA256: {sha256_file(out_path)}")


def build_parser():
    p = argparse.ArgumentParser(description="Syntecxhub Encrypted File Transfer (Client)")
    sub = p.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--url", required=True, help="Server base URL, e.g. https://127.0.0.1:8000")
    common.add_argument("--api-key", default=None, help="Optional API key if server requires it")
    common.add_argument("--verify", default=True, help="TLS verify (True/False or path to CA bundle)")
    common.add_argument("--insecure", action="store_true", help="Disable TLS verification (self-signed dev only)")
    common.add_argument("--progress-every", type=int, default=5, help="Print progress every N chunks")

    up = sub.add_parser("upload", parents=[common], help="Encrypt + upload a file")
    up.add_argument("--file", required=True, help="Path to file to upload")
    up.add_argument("--passphrase", required=True, help="Passphrase (used to derive encryption keys)")
    up.add_argument("--chunk-size", type=int, default=256 * 1024, help="Chunk size in bytes (default 256KB)")
    up.set_defaults(func=cmd_upload)

    dl = sub.add_parser("download", parents=[common], help="Download + verify + decrypt")
    dl.add_argument("--file-id", required=True, help="file_id returned from upload")
    dl.add_argument("--passphrase", required=True, help="Passphrase used during upload")
    dl.add_argument("--out", default=None, help="Output file path (optional)")
    dl.set_defaults(func=cmd_download)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    # requests' "verify" accepts bool or path string; argparse gives str sometimes.
    if isinstance(args.verify, str):
        if args.verify.lower() in ("true", "1", "yes"):
            args.verify = True
        elif args.verify.lower() in ("false", "0", "no"):
            args.verify = False

    args.func(args)


if __name__ == "__main__":
    main()