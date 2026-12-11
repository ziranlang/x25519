#include "../bytes/ziran_bytes.h"
#include "zx/runtime.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>

enum { KEY_BYTES = 32 };

static ZxValue reply(ZxRuntime *r, int ok, const char *name, ZxValue value) {
  ZxValue names[] = {zx_utf8(r, "ok"), zx_utf8(r, name)};
  ZxValue values[] = {zx_boolean(ok), value};
  return zx_object(r, names, values, 2);
}

static ZxValue failure(ZxRuntime *r, const char *error) {
  return reply(r, 0, "error", zx_utf8(r, error));
}

static int decode_key(ZxValue value, unsigned char key[KEY_BYTES]) {
  if (value.type != ZX_STRING || value.heap->length != KEY_BYTES * 2) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    uint16_t code = value.heap->text[i];
    if (code >= 'A' && code <= 'F') {
      return 0;
    }
  }
  return zx_hex_decode(value.heap->text, key, KEY_BYTES);
}

static ZxValue key_text(ZxRuntime *r, const unsigned char key[KEY_BYTES]) {
  char text[KEY_BYTES * 2];
  zx_hex_encode(key, text, KEY_BYTES);
  ZxValue value = zx_utf8_bytes(r, text, sizeof text);
  OPENSSL_cleanse(text, sizeof text);
  return value;
}

static ZxValue generate(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  (void)args;
  (void)count;
  EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
  unsigned char secret[KEY_BYTES], pub[KEY_BYTES];
  size_t secret_length = sizeof secret, pub_length = sizeof pub;
  int ok = key && EVP_PKEY_get_raw_private_key(key, secret, &secret_length) == 1 &&
           secret_length == sizeof secret &&
           EVP_PKEY_get_raw_public_key(key, pub, &pub_length) == 1 &&
           pub_length == sizeof pub;
  EVP_PKEY_free(key);
  if (!ok) {
    OPENSSL_cleanse(secret, sizeof secret);
    return failure(r, "crypto");
  }
  ZxValue private_text = key_text(r, secret);
  OPENSSL_cleanse(secret, sizeof secret);
  ZxValue names[] = {zx_utf8(r, "publicKey"), zx_utf8(r, "privateKey")};
  ZxValue values[] = {key_text(r, pub), private_text};
  return reply(r, 1, "keys", zx_object(r, names, values, 2));
}

static ZxValue public_key(ZxRuntime *r, ZxValue self, const ZxValue *args,
                          size_t count) {
  (void)self;
  unsigned char secret[KEY_BYTES], pub[KEY_BYTES];
  if (!count || !decode_key(args[0], secret)) {
    OPENSSL_cleanse(secret, sizeof secret);
    return failure(r, "request");
  }
  EVP_PKEY *key =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret, sizeof secret);
  OPENSSL_cleanse(secret, sizeof secret);
  size_t length = sizeof pub;
  int ok = key && EVP_PKEY_get_raw_public_key(key, pub, &length) == 1 &&
           length == sizeof pub;
  EVP_PKEY_free(key);
  return ok ? reply(r, 1, "publicKey", key_text(r, pub)) : failure(r, "crypto");
}

static ZxValue shared_secret(ZxRuntime *r, ZxValue self, const ZxValue *args,
                             size_t count) {
  (void)self;
  unsigned char secret[KEY_BYTES], peer_bytes[KEY_BYTES];
  if (count < 2 || !decode_key(args[1], peer_bytes) || !decode_key(args[0], secret)) {
    OPENSSL_cleanse(secret, sizeof secret);
    return failure(r, "request");
  }
  EVP_PKEY *key =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret, sizeof secret);
  OPENSSL_cleanse(secret, sizeof secret);
  EVP_PKEY *peer =
      EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_bytes, sizeof peer_bytes);
  EVP_PKEY_CTX *ctx = key && peer ? EVP_PKEY_CTX_new(key, NULL) : NULL;
  static const unsigned char zero[KEY_BYTES] = {0};
  unsigned char shared[KEY_BYTES];
  size_t length = sizeof shared;
  int ok = ctx && EVP_PKEY_derive_init(ctx) == 1 &&
           EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
           EVP_PKEY_derive(ctx, shared, &length) == 1 && length == sizeof shared &&
           CRYPTO_memcmp(shared, zero, sizeof shared) != 0;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  EVP_PKEY_free(key);
  ZxValue text = ok ? key_text(r, shared) : zx_void();
  OPENSSL_cleanse(shared, sizeof shared);
  return ok ? reply(r, 1, "sharedSecret", text) : failure(r, "crypto");
}

void zx_x25519_register(ZxRuntime *r, void *platform) {
  (void)platform;
  zx_register_native(r, "x25519.generate", generate);
  zx_register_native(r, "x25519.publicKey", public_key);
  zx_register_native(r, "x25519.sharedSecret", shared_secret);
}
