# Threat Model (Project-2)

## Assets
- File confidentiality (plaintext must never reach server)
- File integrity (detect corruption/tampering)
- Secure transport (protect metadata and chunks in transit)

## Threats & Mitigations
1. MITM / sniffing in transit
   - Mitigation: Run server over HTTPS (TLS). Client verifies certificate (or uses --insecure only for local dev).

2. Server disk compromise (data at rest)
   - Mitigation: Server stores only encrypted chunks + metadata. Keys are derived client-side from passphrase and never stored on server.

3. Chunk tampering/corruption at rest or in transit
   - Mitigation: Per-chunk HMAC (SHA-256) verified by client on download.
   - Manifest HMAC authenticates the chunk-HMAC list to prevent silent metadata tampering.

4. Unauthorized uploads/downloads
   - Optional mitigation: Server supports API_KEY environment variable requiring X-API-Key header.

## Residual risks
- Weak passphrases reduce security (users should choose strong passphrases).
- If client machine is compromised, encryption keys can be stolen.