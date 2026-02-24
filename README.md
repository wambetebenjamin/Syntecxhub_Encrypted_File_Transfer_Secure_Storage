# Encrypted File Transfer & Secure File Storage (Project-2)

## What I built
A client-server system for secure file upload/download:
- Client encrypts files using AES-GCM before upload (server never sees plaintext/keys).
- Ciphertext is uploaded in chunks.
- Integrity is verified with per-chunk HMAC-SHA256 + a manifest HMAC.
- Server stores only encrypted chunks + metadata (encrypted at rest).

## How to run (local)
- Server: `uvicorn server.app:app --host 127.0.0.1 --port 8000`
- Client upload: `python client/secure_transfer.py upload --url http://127.0.0.1:8000 --file test.txt --passphrase "..."`
- Client download: `python client/secure_transfer.py download --url http://127.0.0.1:8000 --file-id <id> --passphrase "..." --out restored_test.txt`

## Evidence
- Upload and download terminal screenshots (matching SHA256).
- Storage directory screenshot showing only encrypted chunks.
- Threat model in `docs/THREAT_MODEL.md`.

## Notes
- HTTPS supported for secure transport (self-signed certs for local dev may require `--insecure`).