# X25519

`ziran/x25519/keys` exposes `generate()`, `publicKey(privateKey)` and
`sharedSecret(privateKey, peerPublicKey)`. Each key and shared secret is a raw
32-byte value represented by 64 lowercase hexadecimal characters. `generate`
returns both the public and private key. `sharedSecret` checks for an all-zero
result and returns `{ ok: false, error: "crypto" }` when agreement fails.
Malformed requests return `{ ok: false, error: "request" }`.

The same OpenSSL implementation runs on Linux, Windows, Android and browser WebAssembly.
The output of `sharedSecret` is the raw RFC 7748 result. Use the caller's
protocol to derive a session key and authenticate the peer.

[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1)
