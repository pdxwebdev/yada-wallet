#include "pq_wallet.h"

#include <mbedtls/md.h>
#include <esp_system.h>
#include <mbedtls/sha256.h>
#include <string.h>

#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NO_RANDOMIZED_API
#include "mldsa-native/mldsa_native.h"

#define PQ_KEYPAIR_INTERNAL PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal
#define PQ_SK_BYTES MLDSA65_SECRETKEYBYTES
#define PQ_PK_BYTES MLDSA65_PUBLICKEYBYTES
#define PQ_CHUNK_BYTES 192
#define PQ_DOMAIN "yadacoin/pq-address/v1"
#define PQ_MASTER_SALT "yadacoin-pq-v1"
#define PQ_MASTER_INFO "yadacoin/mldsa-65/v1"
#define PQ_KEL_SALT "yadacoin-pq-kel-v1"
#define PQ_KEL_INFO "yadacoin/pq-kel/v1"

static uint8_t g_sk[PQ_SK_BYTES];
static String g_address, g_pre, g_twice, g_prev, g_digest, g_session;
static int g_total = 0;
static int g_rotation = 0;
static bool g_ready = false;

static const char* BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static const uint32_t BECH32_GEN[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa,
                                        0x3d4233dd, 0x2a1462b3};
static const uint32_t BECH32M_CONST = 0x2bc830a3;

static bool hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data,
                        size_t data_len, uint8_t out[32]) {
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md) return false;
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  bool ok = false;
  if (mbedtls_md_setup(&ctx, md, 1) == 0 &&
      mbedtls_md_hmac_starts(&ctx, key, key_len) == 0 &&
      mbedtls_md_hmac_update(&ctx, data, data_len) == 0 &&
      mbedtls_md_hmac_finish(&ctx, out) == 0) {
    ok = true;
  }
  mbedtls_md_free(&ctx);
  return ok;
}

static bool hkdf32(const uint8_t* salt, size_t salt_len, const uint8_t* ikm,
                   size_t ikm_len, const uint8_t* info, size_t info_len,
                   uint8_t out[32]) {
  uint8_t prk[32];
  if (!hmac_sha256(salt, salt_len, ikm, ikm_len, prk)) return false;
  uint8_t block[64];
  size_t total = info_len + 1;
  if (total > sizeof(block)) return false;
  memcpy(block, info, info_len);
  block[info_len] = 1;
  bool ok = hmac_sha256(prk, sizeof(prk), block, total, out);
  memset(prk, 0, sizeof(prk));
  memset(block, 0, sizeof(block));
  return ok;
}

static bool sha256_bytes(const uint8_t* data, size_t len, uint8_t out[32]) {
  return mbedtls_sha256(data, len, out, 0) == 0;
}

static String base64url(const uint8_t* data, size_t len) {
  static const char* tab =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  String out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = ((uint32_t)data[i]) << 16;
    if (i + 1 < len) v |= ((uint32_t)data[i + 1]) << 8;
    if (i + 2 < len) v |= (uint32_t)data[i + 2];
    out += tab[(v >> 18) & 63];
    out += tab[(v >> 12) & 63];
    if (i + 1 < len) out += tab[(v >> 6) & 63];
    if (i + 2 < len) out += tab[v & 63];
  }
  return out;
}

static uint32_t crc32_bytes(const uint8_t* data, size_t len) {
  uint32_t crc = 0xffffffffu;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int j = 0; j < 8; j++) crc = (crc >> 1) ^ (0xedb88320u & -(crc & 1));
  }
  return crc ^ 0xffffffffu;
}

static uint32_t bech32_polymod(const uint8_t* values, size_t len) {
  uint32_t chk = 1;
  for (size_t i = 0; i < len; i++) {
    uint8_t top = chk >> 25;
    chk = ((chk & 0x1ffffffu) << 5) ^ values[i];
    for (int j = 0; j < 5; j++)
      if ((top >> j) & 1) chk ^= BECH32_GEN[j];
  }
  return chk;
}

static size_t hrp_expand(const char* hrp, uint8_t* out) {
  size_t n = strlen(hrp);
  for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hrp[i] >> 5);
  out[n] = 0;
  for (size_t i = 0; i < n; i++) out[n + 1 + i] = (uint8_t)(hrp[i] & 31);
  return n * 2 + 1;
}

static bool convert_bits(const uint8_t* in, size_t in_len, uint8_t* out,
                         size_t* out_len, int from, int to, int pad) {
  uint32_t acc = 0;
  int bits = 0;
  size_t written = 0;
  uint32_t maxv = (1u << to) - 1;
  uint32_t maxa = (1u << (from + to - 1)) - 1;
  for (size_t i = 0; i < in_len; i++) {
    acc = ((acc << from) | in[i]) & maxa;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out[written++] = (uint8_t)((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits) out[written++] = (uint8_t)((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
    return false;
  }
  *out_len = written;
  return true;
}

static String pq_address_from_pub(const uint8_t* pk) {
  uint8_t buf[sizeof(PQ_DOMAIN) + PQ_PK_BYTES];
  size_t dlen = strlen(PQ_DOMAIN);
  memcpy(buf, PQ_DOMAIN, dlen);
  buf[dlen] = 0;
  memcpy(buf + dlen + 1, pk, PQ_PK_BYTES);
  uint8_t hash[32];
  if (!sha256_bytes(buf, dlen + 1 + PQ_PK_BYTES, hash)) return "";
  uint8_t payload[33];
  payload[0] = 1;
  memcpy(payload + 1, hash, 32);
  uint8_t data[64];
  size_t data_len = 0;
  if (!convert_bits(payload, 33, data, &data_len, 8, 5, 1)) return "";
  uint8_t values[160];
  size_t vlen = hrp_expand("yada", values);
  memcpy(values + vlen, data, data_len);
  vlen += data_len;
  uint8_t chk_in[166];
  memcpy(chk_in, values, vlen);
  memset(chk_in + vlen, 0, 6);
  uint32_t pm = bech32_polymod(chk_in, vlen + 6) ^ BECH32M_CONST;
  String out = "yada1";
  for (size_t i = 0; i < data_len; i++) out += BECH32_CHARSET[data[i]];
  for (int i = 0; i < 6; i++) out += BECH32_CHARSET[(pm >> (5 * (5 - i))) & 31];
  return out;
}

static bool derive_master_seed(const char* mnemonic, const char* sf,
                               uint8_t out[32]) {
  String ikm = String(mnemonic) + ":" + String(sf);
  return hkdf32((const uint8_t*)PQ_MASTER_SALT, strlen(PQ_MASTER_SALT),
                (const uint8_t*)ikm.c_str(), ikm.length(),
                (const uint8_t*)PQ_MASTER_INFO, strlen(PQ_MASTER_INFO), out);
}

static bool derive_kel_key(const uint8_t master[32], const char* sf, int index,
                           uint8_t pk[PQ_PK_BYTES], uint8_t sk[PQ_SK_BYTES]) {
  String ikm;
  ikm.reserve(32 + 1 + strlen(sf));
  for (int i = 0; i < 32; i++) ikm += (char)master[i];
  ikm += ":";
  ikm += sf;
  String info = String(PQ_KEL_INFO) + ":" + String(index);
  uint8_t seed[32];
  if (!hkdf32((const uint8_t*)PQ_KEL_SALT, strlen(PQ_KEL_SALT),
              (const uint8_t*)ikm.c_str(), ikm.length(),
              (const uint8_t*)info.c_str(), info.length(), seed)) {
    return false;
  }
  bool ok = PQ_KEYPAIR_INTERNAL(pk, sk, seed) == 0;
  memset(seed, 0, sizeof(seed));
  return ok;
}

static String g_jobMnemonic;
static String g_jobSecondFactor;
static int g_jobRotation = 0;
static volatile bool g_jobDone = false;
static bool g_jobOk = false;

static bool pqDeriveNow(const char* mnemonic, const char* secondFactor,
                        int rotationIndex) {
  pqClearWallet();
  if (!mnemonic || !secondFactor) return false;
  uint8_t master[32];
  if (!derive_master_seed(mnemonic, secondFactor, master)) return false;
  uint8_t pk[PQ_PK_BYTES];
  uint8_t pre_pk[PQ_PK_BYTES], twice_pk[PQ_PK_BYTES], prev_pk[PQ_PK_BYTES];
  uint8_t dummy[PQ_SK_BYTES];
  bool ok = derive_kel_key(master, secondFactor, rotationIndex, pk, g_sk);
  if (ok)
    ok = derive_kel_key(master, secondFactor, rotationIndex + 1, pre_pk, dummy);
  if (ok)
    ok = derive_kel_key(master, secondFactor, rotationIndex + 2, twice_pk,
                        dummy);
  if (ok && rotationIndex > 0) {
    ok = derive_kel_key(master, secondFactor, rotationIndex - 1, prev_pk, dummy);
  }
  memset(dummy, 0, sizeof(dummy));
  if (!ok) {
    pqClearWallet();
    memset(master, 0, sizeof(master));
    return false;
  }
  g_address = pq_address_from_pub(pk);
  g_pre = pq_address_from_pub(pre_pk);
  g_twice = pq_address_from_pub(twice_pk);
  g_prev = rotationIndex > 0 ? pq_address_from_pub(prev_pk) : String("");
  uint8_t dig[32];
  sha256_bytes(g_sk, PQ_SK_BYTES, dig);
  g_digest = base64url(dig, 32);
  uint32_t rnd = esp_random();
  char sid[9];
  snprintf(sid, sizeof(sid), "%08x", rnd);
  g_session = sid;
  g_total = (PQ_SK_BYTES + PQ_CHUNK_BYTES - 1) / PQ_CHUNK_BYTES;
  g_rotation = rotationIndex;
  memset(master, 0, sizeof(master));
  g_ready = g_address.length() > 0 && g_pre.length() > 0 && g_twice.length() > 0;
  return g_ready;
}

static void pqDeriveTask(void* arg) {
  (void)arg;
  g_jobOk = pqDeriveNow(g_jobMnemonic.c_str(), g_jobSecondFactor.c_str(),
                        g_jobRotation);
  g_jobDone = true;
  vTaskDelete(NULL);
}

bool pqPrepareWallet(const char* mnemonic, const char* secondFactor,
                     int rotationIndex) {
  if (!mnemonic || !secondFactor) return false;
  g_jobMnemonic = mnemonic;
  g_jobSecondFactor = secondFactor;
  g_jobRotation = rotationIndex;
  g_jobOk = false;
  g_jobDone = false;
  BaseType_t created = xTaskCreatePinnedToCore(
      pqDeriveTask, "pq_keygen", 98304, NULL, 1, NULL, 1);
  if (created != pdPASS) return false;
  while (!g_jobDone) {
    delay(10);
  }
  return g_jobOk;
}

int pqFrameCount() { return g_ready ? 2 + g_total : 0; }
String pqWalletAddress() { return g_address; }
String pqPreAddress() { return g_pre; }
String pqTwiceAddress() { return g_twice; }
String pqPrevAddress() { return g_prev; }

String pqFrameAt(int frameIndex) {
  if (!g_ready || frameIndex < 0 || frameIndex >= 2 + g_total) return String();
  if (frameIndex == 0) {
    String s = "YADA-PQ1|H|" + g_session + "|" + String(g_total) +
               "|mldsa65|" + String(g_rotation) + "|" + String(PQ_SK_BYTES) +
               "|" + g_digest;
    return s;
  }
  if (frameIndex == 1) {
    return "YADA-PQ1|M|" + g_session + "|" + g_address + "|" + g_pre + "|" +
           g_twice + "|" + g_prev;
  }
  int chunkIndex = frameIndex - 2;
  size_t offset = (size_t)chunkIndex * PQ_CHUNK_BYTES;
  size_t len = PQ_SK_BYTES - offset;
  if (len > PQ_CHUNK_BYTES) len = PQ_CHUNK_BYTES;
  String payload = base64url(g_sk + offset, len);
  char crc[9];
  snprintf(crc, sizeof(crc), "%08x", crc32_bytes(g_sk + offset, len));
  return "YADA-PQ1|D|" + g_session + "|" + String(chunkIndex) + "/" +
         String(g_total) + "|" + payload + "|" + String(crc);
}

void pqClearWallet() {
  memset(g_sk, 0, sizeof(g_sk));
  g_address = "";
  g_pre = "";
  g_twice = "";
  g_prev = "";
  g_digest = "";
  g_session = "";
  g_total = 0;
  g_ready = false;
}
