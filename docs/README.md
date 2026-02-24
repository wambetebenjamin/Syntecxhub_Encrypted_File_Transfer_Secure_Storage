# Project-2 Report: Encrypted File Transfer & Secure Storage

## Summary
Built a client-server system that encrypts files on the client using AES-GCM, uploads/downloads in chunks, verifies integrity using per-chunk HMAC, and stores only encrypted data on the server.

## How it works
- Client derives keys from passphrase using Scrypt (salted)
- Client encrypts plaintext with AES-GCM (nonce + AAD)
- Ciphertext is chunked and uploaded
- Client computes HMAC-SHA256 per chunk + a manifest HMAC
- Server stores encrypted chunks + metadata (no plaintext, no keys)
- Client downloads, verifies HMACs, then decrypts back to plaintext

## Evidence
- Upload + download terminal screenshots (SHA256 match)
- Server storage folder contains only encrypted chunks

## Security notes
- TLS recommended for secure channel (HTTPS). Local dev used HTTP.
- Server can require API key using API_KEY env var.