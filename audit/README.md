# X25519 source review

Reviewed `6159465e319796d7629765a93d2a5e6bb52b8bb4` on 2026-12-10. Reviewed the three typed native operations, exact 32-byte hexadecimal input and output, OpenSSL object ownership, temporary secret cleansing and all-zero rejection. All targets use the same C source and the pinned Bytes hex helper.

The typed interface keeps the caller’s private key and returned shared secret as ordinary ZX strings. The C provider clears its temporary buffers. X25519 is the classical operation used in hybrid pairing.

Linux and private Chromium matched 24 cases, including the RFC 7748 Alice/Bob public keys and agreement, a noncanonical peer coordinate, the masked high bit, low-order rejection and generated-key agreement. Both Android ARM ABIs were packaged in an unsigned fixture. Strict C99 compilation, make check and npm run format:check passed.

[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1) · [OpenSSL X25519 documentation](https://docs.openssl.org/3.5/man7/EVP_PKEY-X25519/)
