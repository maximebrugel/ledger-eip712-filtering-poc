// Dynamic verification harness (PoC): the EIP-712 signing oracle.
// Verifies that the digest signed for both the legacy (v0) and the full
// (struct-def / struct-impl / filtering) flows commits exactly to
// keccak256(0x19 0x01 ‖ domainSeparator ‖ hashStruct(message)), that displayed
// pairs correspond to the signed bytes, and that the state machine and the
// tmpCtx union survive hostile mid-review APDUs.
//
// Against LedgerHQ/app-ethereum @ 5a489407c3f6a143bed40aa517edd185a4c1850c.
//
// Links the REAL app units under audit:
//   src/features/sign_message_eip712/      commands_712.c, context_712.c,
//     typed_data.c, path.c, field_hash.c, encode_field.c, type_hash.c,
//     format_hash_field_type.c, sol_typenames.c, schema_hash.c, filtering.c,
//     ui_logic.c
//   src/features/sign_message_eip712_common/common_712.c  (approve-time digest + sign site)
//   src/features/sign_message_eip712_v0/cmd_sign_message_eip712.c (legacy v0 handler)
//   src/nbgl/ui_sign_712.c, src/nbgl/ui_message_signing.c, src/nbgl/ui_utils.c
//   src/manage_asset_info.c
//   src/features/provide_erc20_token_information/cmd_provide_token_info.c
//   src/features/provide_nft_information/cmd_provide_nft_info.c
//   src/features/get_public_key/cmd_get_public_key.c     (mid-review probes)
//   src/features/get_challenge/cmd_get_challenge.c       (probe)
//   src/features/get_app_configuration/cmd_get_app_configuration.c (probe)
//   src/hash_bytes.c, src/mem_utils.c, src/utils.c, src/time_format.c,
//   src/uint256.c, src/uint128.c
//   src/features/generic_tx_parser/calldata.c            (real calldata object)
//   $PLUGIN_SDK/common_utils.c
//   $BOLOS_SDK/lib_standard_app/{crypto_helpers,bip32,read,write,format}.c
//   $BOLOS_SDK/lib_alloc/{app_mem_utils,mem_alloc}.c, lib_lists/lists.c
//
// Everything below the app/SDK boundary (crypto syscalls, PKI, NBGL, io,
// network registry, GTP tx context) is stubbed with deterministic,
// fault-injectable doubles. The cx hash layer dispatches per context kind:
// keccak-256 (captured, harness-written) for the EIP-712 engine and SHA-256/
// SHA-224 (harness-written, not captured) for schema-hash and filter
// signature preimages.
//
// parseBip32 is copied VERBATIM from src/main.c:168-193.
// set_result_get_publicKey verbatim from get_public_key.c:46-58 (that file is
//   not linked; get_public_key_string/get_public_key are controlled stubs).
// get_tx_chain_id verbatim from src/network.c:211-229.
// reset_app_context mirrors src/main.c:88-136 incl. message_cleanup (96-98),
//   eip712_context_deinit (99) and ui_all_cleanup (127).

#include <assert.h>
#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared_context.h"
#include "apdu_constants.h"
#include "ui_callbacks.h"
#include "common_ui.h"
#include "ui_utils.h"
#include "ui_nbgl.h"
#include "common_712.h"
#include "sign_message.h"
#include "commands_712.h"
#include "context_712.h"
#include "hash_bytes.h"
#include "mem_utils.h"
#include "app_mem_utils.h"
#include "common_utils.h"
#include "get_public_key.h"
#include "manage_asset_info.h"
#include "trusted_name.h"
#include "challenge.h"
#include "utils.h"
#include "tx_ctx.h"
#include "network.h"
#include "filtering.h"

// v0 handler + provide-token/nft handlers (extern decls are in apdu_constants.h)
uint16_t handle_eip712_sign(const uint8_t *cdata, uint8_t length, uint32_t *flags);
uint16_t ui_sign_712_v0(void);
uint16_t ui_sign_712(e_eip712_filtering_mode filtering_mode);
void ui_typed_message_review_choice(bool confirm);
void ui_typed_message_review_choice_v0(bool confirm);

// ---------------------------------------------------------------------------
// Globals the app units expect (defined in src/main.c / ui_home.c on device)
// ---------------------------------------------------------------------------
tmpCtx_t tmpCtx;
txContext_t txContext;
tmpContent_t tmpContent;
dataContext_t dataContext;
strings_t strings;
cx_sha3_t global_sha3;
uint8_t appState;
uint16_t apdu_response_code;
pluginType_t pluginType;
const chain_config_t *chainConfig;
static chain_config_t g_chain_config = {.coinName = "ETH", .chainId = ETHEREUM_MAINNET_CHAINID};
caller_app_t *caller_app = NULL;

volatile bool G_called_from_swap;
volatile bool G_swap_response_ready;
bool G_swap_checked;
bool G_swap_tx_had_calldata;
bool G_swap_calldata_validated;
swap_mode_t G_swap_mode;
uint8_t *G_swap_crosschain_hash;
uint64_t G_swap_expected_chain_id;
uint8_t G_swap_expected_token_address[ADDRESS_LENGTH];
bool G_swap_has_expected_token_address;
swap_value_check_t G_swap_expected_value_check;
uint8_t G_swap_expected_value[INT256_LENGTH];

unsigned char G_io_tx_buffer[OS_IO_BUFFER_SIZE + 1];

nbgl_warning_t warning;                    // ui_home.c:10 on device
const nbgl_icon_details_t t6_shim_icon;    // shim/nbgl_icons.h (t6/t7 shared shim)
const char g_unknown_ticker[] = "???";     // src/network.c:9 on device

// shim/nvm_shim.c defines the writable N_storage_real; pin the layout here.
_Static_assert(sizeof(internalStorage_t) == 7, "NVM mirror layout drift");

// ---------------------------------------------------------------------------
// Test plumbing
// ---------------------------------------------------------------------------
static int g_failures;

#define CHECK(cond)                                                \
    do {                                                           \
        if (!(cond)) {                                             \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failures++;                                          \
        }                                                          \
    } while (0)

#define TEST_BEGIN                                                            \
    do {                                                                      \
        int fails_before_ = g_failures;                                       \
        (void) fails_before_
#define TEST_PASS(name)                                                       \
    if (g_failures == fails_before_) printf("  PASS: %s\n", name);            \
    }                                                                         \
    while (0)

// ---------------------------------------------------------------------------
// Keccak-256 (harness-own; Ethereum variant: pad 0x01, rate 136; byte-packed
// state because the app heap only guarantees 4-byte payload alignment)
// ---------------------------------------------------------------------------
#define KECCAK_RATE 136

typedef struct {
    uint8_t st[200];  // 25 lanes, little-endian packed
    uint8_t buf[KECCAK_RATE];
    uint8_t buflen;
} keccak256_ctx;

static uint64_t rol64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static void st_unpack(uint64_t out[25], const uint8_t st[200]) {
    for (int i = 0; i < 25; i++) {
        uint64_t t = 0;
        for (int b = 0; b < 8; b++) t |= (uint64_t) st[8 * i + b] << (8 * b);
        out[i] = t;
    }
}

static void st_pack(uint8_t st[200], const uint64_t in[25]) {
    for (int i = 0; i < 25; i++) {
        for (int b = 0; b < 8; b++) st[8 * i + b] = (uint8_t) (in[i] >> (8 * b));
    }
}

static void keccakf(uint64_t st[25]) {
    static const uint64_t rndc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
    static const int rotc[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                 27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
    static const int piln[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                 15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};
    uint64_t bc[5];
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rol64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = piln[i];
            uint64_t tmp = st[j];
            st[j] = rol64(t, rotc[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= rndc[r];
    }
}

static void keccak_absorb_block(keccak256_ctx *c, const uint8_t block[KECCAK_RATE]) {
    uint64_t st[25];
    st_unpack(st, c->st);
    for (int i = 0; i < KECCAK_RATE / 8; i++) {
        uint64_t t = 0;
        for (int b = 0; b < 8; b++) t |= (uint64_t) block[8 * i + b] << (8 * b);
        st[i] ^= t;
    }
    keccakf(st);
    st_pack(c->st, st);
}

static void keccak256_init(keccak256_ctx *c) {
    memset(c, 0, sizeof(*c));
}

static void keccak256_update(keccak256_ctx *c, const uint8_t *in, size_t len) {
    while (len > 0) {
        size_t take = KECCAK_RATE - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, in, take);
        c->buflen += take;
        in += take;
        len -= take;
        if (c->buflen == KECCAK_RATE) {
            keccak_absorb_block(c, c->buf);
            c->buflen = 0;
        }
    }
}

static void keccak256_final(keccak256_ctx *c, uint8_t out[32]) {
    c->buf[c->buflen] = 0x01;
    memset(c->buf + c->buflen + 1, 0, KECCAK_RATE - c->buflen - 1);
    c->buf[KECCAK_RATE - 1] |= 0x80;
    keccak_absorb_block(c, c->buf);
    memcpy(out, c->st, 32);
    memset(c, 0, sizeof(*c));  // ctx is done after CX_LAST, as on device
}

static void keccak256_oneshot(const uint8_t *in, size_t len, uint8_t out[32]) {
    keccak256_ctx c;
    keccak256_init(&c);
    keccak256_update(&c, in, len);
    keccak256_final(&c, out);
}

// ---------------------------------------------------------------------------
// SHA-256 / SHA-224 (harness-own; byte-packed state, for cx_sha256_t storage)
// ---------------------------------------------------------------------------
typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total;
    uint8_t buflen;
    uint8_t is224;
} sha256_ctx;

static uint32_t ror32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_compress(sha256_ctx *c, const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t) block[4 * i] << 24) | ((uint32_t) block[4 * i + 1] << 16) |
               ((uint32_t) block[4 * i + 2] << 8) | block[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], d = c->h[3], e = c->h[4], f = c->h[5], g = c->h[6],
             hh = c->h[7], cc = c->h[2];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += hh;
}

static void sha256_init(sha256_ctx *c, bool is224) {
    static const uint32_t IV256[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    static const uint32_t IV224[8] = {0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
                                      0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4};
    memcpy(c->h, is224 ? IV224 : IV256, sizeof(c->h));
    memset(c->buf, 0, sizeof(c->buf));
    c->total = 0;
    c->buflen = 0;
    c->is224 = is224 ? 1 : 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *in, size_t len) {
    c->total += len;
    while (len > 0) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, in, take);
        c->buflen += take;
        in += take;
        len -= take;
        if (c->buflen == 64) {
            sha256_compress(c, c->buf);
            c->buflen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t *out, size_t out_len) {
    uint64_t bits = c->total * 8;
    uint8_t pad = 0x80;
    sha256_update(c, &pad, 1);
    uint8_t z = 0;
    while (c->buflen != 56) sha256_update(c, &z, 1);
    uint8_t lenbe[8];
    for (int i = 0; i < 8; i++) lenbe[i] = (uint8_t) (bits >> (56 - 8 * i));
    sha256_update(c, lenbe, 8);
    size_t n = c->is224 ? 28 : 32;
    if (out_len < n) n = out_len;
    uint8_t full[32];
    for (int i = 0; i < 8; i++) {
        full[4 * i] = (uint8_t) (c->h[i] >> 24);
        full[4 * i + 1] = (uint8_t) (c->h[i] >> 16);
        full[4 * i + 2] = (uint8_t) (c->h[i] >> 8);
        full[4 * i + 3] = (uint8_t) c->h[i];
    }
    memcpy(out, full, n);
    memset(c, 0, sizeof(*c));
}

// ---------------------------------------------------------------------------
// cx hash shim: dispatch per context kind. Keccak contexts are captured (the
// EIP-712 engine); SHA-256/224 contexts (schema hash, filter signature
// preimages) are computed but NOT captured.
// ---------------------------------------------------------------------------
#define CAPTURE_CAP (1 << 16)
static uint8_t g_capture[CAPTURE_CAP];
static size_t g_capture_len;

#define HK_KECCAK 0x71271201u
#define HK_SHA256 0x71225601u
#define HK_SHA224 0x71222401u

// overlaid on the app's cx_sha3_t / cx_sha256_t storage (kind tag first)
typedef struct {
    uint32_t kind;
    keccak256_ctx k;
} hk_ctx;
typedef struct {
    uint32_t kind;
    sha256_ctx s;
} hs_ctx;

_Static_assert(sizeof(hk_ctx) <= sizeof(cx_sha3_t), "shim ctx too big for cx_sha3_t");
_Static_assert(sizeof(hs_ctx) <= sizeof(cx_sha256_t), "shim ctx too big for cx_sha256_t");

static void capture_append(const uint8_t *in, size_t len) {
    if (g_capture_len + len > CAPTURE_CAP) {
        printf("FATAL: capture buffer overflow\n");
        exit(2);
    }
    memcpy(g_capture + g_capture_len, in, len);
    g_capture_len += len;
}

cx_err_t cx_keccak_init_no_throw(cx_sha3_t *hash, size_t size) {
    if ((hash == NULL) || (size != 256)) {
        return CX_INVALID_PARAMETER;
    }
    hk_ctx *h = (hk_ctx *) hash;
    h->kind = HK_KECCAK;
    keccak256_init(&h->k);
    return CX_OK;
}

cx_err_t cx_sha256_init_no_throw(cx_sha256_t *hash) {
    if (hash == NULL) return CX_INVALID_PARAMETER;
    hs_ctx *h = (hs_ctx *) hash;
    h->kind = HK_SHA256;
    sha256_init(&h->s, false);
    return CX_OK;
}

cx_err_t cx_sha224_init_no_throw(cx_sha256_t *hash) {
    if (hash == NULL) return CX_INVALID_PARAMETER;
    hs_ctx *h = (hs_ctx *) hash;
    h->kind = HK_SHA224;
    sha256_init(&h->s, true);
    return CX_OK;
}

cx_err_t cx_hash_no_throw(cx_hash_t *hash,
                          uint32_t mode,
                          const uint8_t *in,
                          size_t len,
                          uint8_t *out,
                          size_t out_len) {
    uint32_t kind = ((const hk_ctx *) hash)->kind;
    if ((in != NULL) && (len != 0)) {
        if (kind == HK_KECCAK) {
            keccak256_update(&((hk_ctx *) hash)->k, in, len);
            capture_append(in, len);
        } else {
            sha256_update(&((hs_ctx *) hash)->s, in, len);
        }
    }
    if ((mode & CX_LAST) != 0) {
        if (kind == HK_KECCAK) {
            uint8_t digest[32];
            keccak256_final(&((hk_ctx *) hash)->k, digest);
            if (out != NULL) {
                size_t n = out_len < sizeof(digest) ? out_len : sizeof(digest);
                memcpy(out, digest, n);
            }
        } else if (kind == HK_SHA256) {
            if (out != NULL) sha256_final(&((hs_ctx *) hash)->s, out, out_len < 32 ? out_len : 32);
        } else {
            if (out != NULL) sha256_final(&((hs_ctx *) hash)->s, out, out_len < 28 ? out_len : 28);
        }
    }
    return CX_OK;
}

// One-shot SHA-256 (used by the REAL cmd_provide_token_info.c / nft handler)
size_t cx_hash_sha256(const uint8_t *in, size_t len, uint8_t *out, size_t out_len) {
    sha256_ctx c;
    sha256_init(&c, false);
    sha256_update(&c, in, len);
    sha256_final(&c, out, out_len < 32 ? out_len : 32);
    return out_len < 32 ? out_len : 32;
}

// One-shot keccak used by the REAL common_utils.c (address EIP-55). NOT captured.
cx_err_t cx_keccak_256_hash_iovec(const cx_iovec_t *iovec,
                                  size_t iovec_len,
                                  uint8_t digest[static CX_KECCAK_256_SIZE]) {
    keccak256_ctx c;
    keccak256_init(&c);
    for (size_t i = 0; i < iovec_len; i++) {
        keccak256_update(&c, iovec[i].iov_base, iovec[i].iov_len);
    }
    keccak256_final(&c, digest);
    return CX_OK;
}

// CRC32 (zlib polynomial) behind filtering path CRCs. Self-consistent: filters
// and field occurrences are CRC'd with the same implementation.
uint32_t cx_crc32_update(uint32_t crc_state, const void *buf, size_t len) {
    static uint32_t table[256];
    static bool table_init = false;
    if (!table_init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        table_init = true;
    }
    const uint8_t *p = (const uint8_t *) buf;
    crc_state = ~crc_state;
    for (size_t i = 0; i < len; i++) crc_state = table[(crc_state ^ p[i]) & 0xFF] ^ (crc_state >> 8);
    return ~crc_state;
}

// is_zeroes_buffer — 1:1 of BOLOS os.c semantics (decl in os_utils.h)
bool is_zeroes_buffer(const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *) buf;
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0) return false;
    return true;
}

// LEDGER_ASSERT (behind CX_ASSERT) lands here on host. Must never fire.
void assert_exit(bool confirm) {
    (void) confirm;
    printf("FATAL: LEDGER_ASSERT / CX_ASSERT fired\n");
    exit(3);
}

// mem_alloc.c fires this on heap-chunk corruption; it must never happen here.
void os_longjmp(unsigned int exception) {
    printf("FATAL: os_longjmp(%u) — heap chunk validation failed\n", exception);
    exit(2);
}

void io_seproxyhal_io_heartbeat(void) {}

// ---------------------------------------------------------------------------
// bytes_to_lowercase_hex — 1:1 mirror of BOLOS_SDK os.c (as mirrored by the
// app's own tests/unit/mocks/mock.c); the syscall is unavailable on host.
// ---------------------------------------------------------------------------
int bytes_to_lowercase_hex(char *out, size_t outl, const void *value, size_t len) {
    const uint8_t *bytes = (const uint8_t *) value;
    const char *hex = "0123456789abcdef";

    if (outl < 2 * len + 1) {
        *out = '\0';
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        *out++ = hex[(bytes[i] >> 4) & 0xf];
        *out++ = hex[bytes[i] & 0xf];
    }
    *out = '\0';
    return 0;
}

// ---------------------------------------------------------------------------
// cx_math_mult_no_throw — big-endian schoolbook multiply, matching the device
// contract used by the REAL uint256.c (mul256): r must hold 2*len bytes.
// ---------------------------------------------------------------------------
cx_err_t cx_math_mult_no_throw(uint8_t *r, const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t t[2 * 64];
    if ((r == NULL) || (a == NULL) || (b == NULL) || (len == 0) || (len > 64)) {
        return CX_INVALID_PARAMETER;
    }
    memset(t, 0, 2 * len);
    for (size_t i = 0; i < len; i++) {
        uint32_t carry = 0;
        for (size_t j = 0; j < len; j++) {
            size_t pos = 2 * len - 1 - i - j;
            uint32_t acc = (uint32_t) t[pos] + (uint32_t) a[len - 1 - i] * b[len - 1 - j] + carry;
            t[pos] = (uint8_t) acc;
            carry = acc >> 8;
        }
        for (size_t pos = 2 * len - 1 - i - len; carry != 0 && pos < 2 * len; pos--) {
            uint32_t acc = (uint32_t) t[pos] + carry;
            t[pos] = (uint8_t) acc;
            carry = acc >> 8;
        }
    }
    memcpy(r, t, 2 * len);
    return CX_OK;
}

// ---------------------------------------------------------------------------
// Instrumented explicit_bzero — attributes wipes of key-material buffers
// ---------------------------------------------------------------------------
static const uint8_t *g_buf_raw_priv;
static const uint8_t *g_buf_priv_obj;
static bool g_raw_priv_wiped_dirty;
static bool g_priv_obj_wiped;

static bool range_nonzero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0) return true;
    return false;
}

void explicit_bzero(void *b, size_t len) {
    if ((const uint8_t *) b == g_buf_raw_priv && len == 64) {
        if (range_nonzero(b, len)) g_raw_priv_wiped_dirty = true;
    }
    if ((const uint8_t *) b == g_buf_priv_obj && len == sizeof(cx_ecfp_256_private_key_t)) {
        g_priv_obj_wiped = true;
    }
    volatile uint8_t *p = (volatile uint8_t *) b;
    while (len--) *p++ = 0;
}

// ---------------------------------------------------------------------------
// parseBip32 — verbatim copy of src/main.c:168-193
// ---------------------------------------------------------------------------
const uint8_t *parseBip32(const uint8_t *dataBuffer, uint8_t *dataLength, bip32_path_t *bip32) {
    if (*dataLength < 1) {
        PRINTF("Invalid data\n");
        return NULL;
    }

    bip32->length = *dataBuffer;

    dataBuffer++;
    (*dataLength)--;

    if (*dataLength < sizeof(uint32_t) * (bip32->length)) {
        PRINTF("Invalid data\n");
        return NULL;
    }

    if (bip32_path_read(dataBuffer, (size_t) dataLength, bip32->path, (size_t) bip32->length) ==
        false) {
        PRINTF("Invalid Path data\n");
        return NULL;
    }
    dataBuffer += bip32->length * sizeof(uint32_t);
    *dataLength -= bip32->length * sizeof(uint32_t);

    return dataBuffer;
}

// ---------------------------------------------------------------------------
// Crypto stubs (deterministic, fault-injectable) — the signing oracle records
// ---------------------------------------------------------------------------
#define KEY_MARK 0xB0

static cx_err_t g_derive_ret = CX_OK;
static int g_derive_calls;
static uint32_t g_last_path[MAX_BIP32_PATH];
static size_t g_last_path_len;

cx_err_t os_derive_bip32_with_seed_no_throw(unsigned int derivation_mode,
                                            cx_curve_t curve,
                                            const unsigned int *path,
                                            unsigned int path_len,
                                            unsigned char raw_privkey[static 64],
                                            unsigned char *chain_code,
                                            unsigned char *seed,
                                            unsigned int seed_len) {
    (void) derivation_mode; (void) seed; (void) seed_len;
    g_derive_calls++;
    if (curve != CX_CURVE_256K1) return CX_EC_INVALID_CURVE;
    if (path_len > MAX_BIP32_PATH) return CX_INVALID_PARAMETER;
    g_buf_raw_priv = raw_privkey;
    if (g_derive_ret != CX_OK) {
        explicit_bzero(raw_privkey, 64);
        return g_derive_ret;
    }
    g_last_path_len = path_len;
    for (size_t i = 0; i < path_len; i++) g_last_path[i] = path[i];
    memset(raw_privkey, 0, 64);
    for (int i = 0; i < 32; i++) raw_privkey[i] = (uint8_t) (KEY_MARK + i);
    if (chain_code != NULL) memset(chain_code, 0xCC, 32);
    return CX_OK;
}

cx_err_t cx_ecdomain_parameters_length(cx_curve_t curve, size_t *length) {
    if (curve != CX_CURVE_256K1) return CX_EC_INVALID_CURVE;
    *length = 32;
    return CX_OK;
}

static cx_curve_t g_last_init_curve;

cx_err_t cx_ecfp_init_private_key_no_throw(cx_curve_t curve,
                                           const uint8_t *rawkey,
                                           size_t key_len,
                                           cx_ecfp_private_key_t *key) {
    (void) curve; (void) key_len;
    g_buf_priv_obj = (const uint8_t *) key;
    g_last_init_curve = curve;
    memcpy(((cx_ecfp_256_private_key_t *) key)->d, rawkey, 32);
    ((cx_ecfp_256_private_key_t *) key)->d_len = 32;
    return CX_OK;
}

cx_err_t cx_ecfp_generate_pair2_no_throw(cx_curve_t curve,
                                         cx_ecfp_public_key_t *pubkey,
                                         cx_ecfp_private_key_t *privkey,
                                         bool keepprivate,
                                         cx_md_t hashID) {
    (void) curve; (void) keepprivate; (void) hashID;
    uint8_t *W = ((cx_ecfp_256_public_key_t *) pubkey)->W;
    const uint8_t *d = ((cx_ecfp_256_private_key_t *) privkey)->d;
    W[0] = 0x04;
    for (int i = 1; i <= 64; i++) W[i] = (uint8_t) (d[(i - 1) % 32] ^ 0xA5);
    ((cx_ecfp_256_public_key_t *) pubkey)->W_len = 65;
    return CX_OK;
}

// The signing oracle: every device signature goes through here.
static int g_sign_calls;
static cx_curve_t g_sign_curve;
static uint32_t g_sign_path[MAX_BIP32_PATH];
static size_t g_sign_path_len;
static uint8_t g_sign_hash[32];
static size_t g_sign_hash_len;
static cx_md_t g_sign_hash_id;
static uint32_t g_sign_mode;
static uint32_t g_sign_info;
static uint32_t g_sign_info_seq;  // cycles parities/xGTn across the whole run
static bool g_seen_parity[2];
static uint32_t g_seen_info_bits;

cx_err_t cx_ecdsa_sign_rs_no_throw(const cx_ecfp_private_key_t *key,
                                   uint32_t mode,
                                   cx_md_t hashID,
                                   const uint8_t *hash,
                                   size_t hash_len,
                                   size_t rs_len,
                                   uint8_t *sig_r,
                                   uint8_t *sig_s,
                                   uint32_t *info) {
    (void) key;
    g_sign_calls++;
    g_sign_curve = g_last_init_curve;
    g_sign_path_len = g_last_path_len;
    for (size_t i = 0; i < g_last_path_len; i++) g_sign_path[i] = g_last_path[i];
    g_sign_mode = mode;
    g_sign_hash_id = hashID;
    g_sign_hash_len = hash_len;
    size_t n = hash_len < sizeof(g_sign_hash) ? hash_len : sizeof(g_sign_hash);
    memcpy(g_sign_hash, hash, n);
    if (rs_len != 32) return CX_INVALID_PARAMETER;
    for (int i = 0; i < 32; i++) {
        sig_r[i] = (uint8_t) (hash[i % hash_len] ^ 0x5A);
        sig_s[i] = (uint8_t) (hash[i % hash_len] ^ 0xA5);
    }
    uint32_t inf = 0;
    if (g_sign_info_seq & 1) inf |= CX_ECCINFO_PARITY_ODD;
    if (g_sign_info_seq & 2) inf |= CX_ECCINFO_xGTn;
    g_sign_info_seq++;
    g_sign_info = inf;
    g_seen_parity[(inf & CX_ECCINFO_PARITY_ODD) ? 1 : 0] = true;
    g_seen_info_bits |= inf;
    *info = inf;
    return CX_OK;
}

cx_err_t cx_ecdsa_sign_no_throw(const cx_ecfp_private_key_t *key,
                                uint32_t mode,
                                cx_md_t hashID,
                                const uint8_t *hash,
                                size_t hash_len,
                                uint8_t *sig,
                                size_t *sig_len,
                                uint32_t *info) {
    (void) key; (void) mode; (void) hashID; (void) hash; (void) hash_len; (void) sig; (void) info;
    *sig_len = 0;
    return CX_OK;
}

cx_err_t cx_eddsa_sign_no_throw(const cx_ecfp_private_key_t *key,
                                cx_md_t hashID,
                                const uint8_t *hash,
                                size_t hash_len,
                                uint8_t *sig,
                                size_t sig_len) {
    (void) key; (void) hashID; (void) hash; (void) hash_len; (void) sig; (void) sig_len;
    return CX_OK;
}

// RNG behind roll_challenge()
void cx_rng_no_throw(uint8_t *buffer, size_t len) {
    for (size_t i = 0; i < len; i++) buffer[i] = (uint8_t) (0xA0 + i);
}

// ---------------------------------------------------------------------------
// get_public_key_string — controlled stub for the GET_PUBLIC_KEY probes
// (get_public_key.c is NOT linked). get_public_key() itself is the 0x11 stub
// used by filtering.c:861 (calldata spender resolution).
// ---------------------------------------------------------------------------
static int g_pk_string_calls;

#define PROBE_W_MARK 0x40

uint16_t get_public_key_string(bip32_path_t *bip32,
                               uint8_t *pubKey,
                               char *address,
                               uint8_t *chainCode,
                               uint64_t chainId) {
    (void) chainId;
    g_pk_string_calls++;
    (void) bip32;
    pubKey[0] = 0x04;
    for (int i = 1; i < 65; i++) pubKey[i] = (uint8_t) (PROBE_W_MARK + i);
    for (int i = 0; i < 40; i++) address[i] = "0123456789abcdef"[i % 16];
    address[40] = '\0';
    if (chainCode != NULL) memset(chainCode, 0xCC, 32);
    return CX_OK;
}

uint16_t get_public_key(uint8_t *out, uint8_t outLength) {
    if (outLength < ADDRESS_LENGTH) return SWO_WRONG_DATA_LENGTH;
    memset(out, 0x11, ADDRESS_LENGTH);
    return SWO_SUCCESS;
}

// ---------------------------------------------------------------------------
// set_result_get_publicKey — verbatim copy of
// src/features/get_public_key/get_public_key.c:46-58
// ---------------------------------------------------------------------------
uint32_t set_result_get_publicKey() {
    uint32_t tx = 0;
    G_io_tx_buffer[tx++] = CX_SECP256_PUB_KEY_SIZE;
    memmove(G_io_tx_buffer + tx, tmpCtx.publicKeyContext.publicKey.W, CX_SECP256_PUB_KEY_SIZE);
    tx += CX_SECP256_PUB_KEY_SIZE;
    G_io_tx_buffer[tx++] = 40;
    memmove(G_io_tx_buffer + tx, tmpCtx.publicKeyContext.address, 40);
    tx += 40;
    if (tmpCtx.publicKeyContext.getChaincode) {
        memmove(G_io_tx_buffer + tx, tmpCtx.publicKeyContext.chainCode, INT256_LENGTH);
        tx += INT256_LENGTH;
    }
    return tx;
}

// ---------------------------------------------------------------------------
// PKI stub (os_pki): policy ACCEPT_ALL (default) or REJECT_ALL. Filter
// payloads and token descriptors are Ledger-signed on device; the app's
// accounting logic is what is under test, not the PKI.
// ---------------------------------------------------------------------------
static bool g_sig_policy_accept = true;
static int g_sig_calls;

bool check_signature_with_pubkey(uint8_t *buffer,
                                 const uint8_t bufLen,
                                 const uint8_t *PubKey,
                                 const uint8_t keyLen,
                                 const uint8_t keyUsageExp,
                                 const uint8_t *signature,
                                 const uint8_t sigLen) {
    (void) buffer; (void) bufLen; (void) PubKey; (void) keyLen;
    (void) keyUsageExp; (void) signature; (void) sigLen;
    g_sig_calls++;
    return g_sig_policy_accept;
}

// ---------------------------------------------------------------------------
// Network / registry boundary
// ---------------------------------------------------------------------------
// get_tx_chain_id — verbatim copy of src/network.c:211-229 (referenced by the
// REAL manage_asset_info.c)
uint64_t get_tx_chain_id(void) {
    uint64_t chain_id = 0;

    switch (txContext.txType) {
        case LEGACY:
            chain_id = u64_from_BE(txContext.content->v, txContext.content->vLength);
            break;
        case EIP2930:
        case EIP1559:
        case EIP7702:
            chain_id = u64_from_BE(tmpContent.txContent.chainID.value,
                                   tmpContent.txContent.chainID.length);
            break;
        default:
            PRINTF("Txtype `%d` not supported while generating chainID\n", txContext.txType);
            break;
    }
    return chain_id;
}

// DEVIATION: real ones map chain ids through NETWORK_MAPPING; chain 1 -> "ETH"
const char *get_displayable_ticker(const uint64_t *chain_id,
                                   const chain_config_t *chain_cfg,
                                   bool dynamic) {
    (void) chain_id; (void) chain_cfg; (void) dynamic;
    return "ETH";
}

const char *get_network_name_from_chain_id(const uint64_t *chain_id) {
    (void) chain_id;
    return NULL;  // callers fall back to the decimal chain id
}

bool chain_is_ethereum_compatible(const uint64_t *chain_id) {
    (void) chain_id;
    return true;
}

// chain_id_is_signable: with a mainnet chainConfig the real one accepts every
// registered network; the harness only ever uses chain 1 (and a probe chain).
bool chain_id_is_signable(uint64_t chain_id) {
    (void) chain_id;
    return true;
}

const uint8_t *get_implem_contract(const uint64_t *chain_id,
                                   const uint8_t *addr,
                                   const uint8_t *selector) {
    (void) chain_id; (void) addr; (void) selector;
    return NULL;
}

// trusted-name registry: nothing registered in these tests
const s_trusted_name *get_trusted_name(uint8_t type_count,
                                       const e_name_type *types,
                                       uint8_t source_count,
                                       const e_name_source *sources,
                                       const uint64_t *chain_id,
                                       const uint8_t *addr) {
    (void) type_count; (void) types; (void) source_count; (void) sources;
    (void) chain_id; (void) addr;
    return NULL;
}

static int g_tn_cleanup_calls;
void trusted_name_cleanup(void) {
    g_tn_cleanup_calls++;
}

void enum_value_cleanup(void) {}

void proxy_cleanup(void) {}

void clear_safe_account(void) {}

// ---------------------------------------------------------------------------
// GTP / tx-ctx boundary (generic_tx_parser not linked, calldata.c is real)
// ---------------------------------------------------------------------------
s_calldata *g_parked_calldata = NULL;

static size_t g_tx_ctx_count = 0;
static int g_tx_ctx_init_calls;
static struct {
    const s_calldata *calldata;
    uint8_t from[ADDRESS_LENGTH];
    uint8_t to[ADDRESS_LENGTH];
    uint8_t amount[INT256_LENGTH];
    uint64_t chain_id;
} g_tx_ctx_last;

bool validate_instruction_hash(void) {
    return false;  // no GTP context is ever provided in these tests
}

size_t get_tx_ctx_count(void) {
    return g_tx_ctx_count;
}

bool tx_ctx_init(s_calldata *calldata,
                 const uint8_t *from,
                 const uint8_t *to,
                 const uint8_t *amount,
                 const uint64_t *chain_id) {
    g_tx_ctx_init_calls++;
    g_tx_ctx_last.calldata = calldata;
    memcpy(g_tx_ctx_last.from, from, ADDRESS_LENGTH);
    memcpy(g_tx_ctx_last.to, to, ADDRESS_LENGTH);
    memcpy(g_tx_ctx_last.amount, amount, INT256_LENGTH);
    g_tx_ctx_last.chain_id = *chain_id;
    g_tx_ctx_count++;
    return true;
}

void gcs_cleanup(void) {
    g_tx_ctx_count = 0;
}

bool process_empty_txs_after(void) {
    return true;
}

s_calldata *get_root_calldata(void) {
    return NULL;
}

const uint8_t *calldata_get_selector(const s_calldata *calldata);
const uint8_t *get_current_tx_to(void) {
    return NULL;
}
const uint8_t *get_current_tx_from(void) {
    return NULL;
}

// ---------------------------------------------------------------------------
// UI framework boundary + review recorder
// ---------------------------------------------------------------------------
static int g_ui_idle_calls;

void ui_idle(void) {
    g_ui_idle_calls++;
}

static int g_ui_blind_err_calls;

void ui_error_blind_signing(void) {
    g_ui_blind_err_calls++;
}

static int g_ui_display_pubkey_calls;

void ui_display_public_key(const uint64_t *chain_id) {
    (void) chain_id;
    g_ui_display_pubkey_calls++;
}

const char *ui_tx_simulation_finish_str(void) {
    return "Sign";
}

// Every nbgl_useCaseAdvancedReview call is recorded with a full copy of the
// rendered pairs (the 712 engine rebuilds g_pairsList on each redraw; the last
// call carries the complete accumulated review).
#define REVIEW_MAX_CALLS 96
#define REVIEW_MAX_PAIRS 128
#define REVIEW_STR_CAP   400

typedef struct {
    uint32_t opType;
    uint8_t nbPairs;
    bool wrapping;
    char reviewTitle[64];
    char finishTitle[64];
    char item[REVIEW_MAX_PAIRS][48];
    char value[REVIEW_MAX_PAIRS][REVIEW_STR_CAP];
} review_rec_t;

static struct {
    int calls;
    review_rec_t r[REVIEW_MAX_CALLS];
} g_rev;

static struct {
    int calls;
    nbgl_reviewStatusType_t status;
} g_review_status;

static void rec_str(char *dst, size_t cap, const char *src) {
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void nbgl_useCaseAdvancedReview(nbgl_operationType_t operationType,
                                const nbgl_contentTagValueList_t *tagValueList,
                                const nbgl_icon_details_t *icon,
                                const char *reviewTitle,
                                const char *reviewSubTitle,
                                const char *finishTitle,
                                const nbgl_tipBox_t *tipBox,
                                const nbgl_warning_t *warn,
                                nbgl_choiceCallback_t choiceCallback) {
    (void) icon; (void) reviewSubTitle; (void) tipBox; (void) warn; (void) choiceCallback;
    if (g_rev.calls >= REVIEW_MAX_CALLS) {
        printf("FATAL: review call recorder full\n");
        exit(2);
    }
    review_rec_t *r = &g_rev.r[g_rev.calls++];
    memset(r, 0, sizeof(*r));
    r->opType = operationType;
    r->nbPairs = tagValueList->nbPairs;
    r->wrapping = tagValueList->wrapping;
    rec_str(r->reviewTitle, sizeof(r->reviewTitle), reviewTitle);
    rec_str(r->finishTitle, sizeof(r->finishTitle), finishTitle);
    if (tagValueList->nbPairs > REVIEW_MAX_PAIRS) {
        printf("FATAL: more pairs (%u) than the recorder holds\n", tagValueList->nbPairs);
        exit(2);
    }
    for (uint8_t i = 0; i < tagValueList->nbPairs; i++) {
        rec_str(r->item[i], sizeof(r->item[i]), tagValueList->pairs[i].item);
        rec_str(r->value[i], sizeof(r->value[i]), tagValueList->pairs[i].value);
    }
}

void nbgl_useCaseReviewStatus(nbgl_reviewStatusType_t reviewStatusType,
                              nbgl_callback_t quitCallback) {
    (void) quitCallback;
    g_review_status.calls++;
    g_review_status.status = reviewStatusType;
}

// last recorded review (the complete accumulated one), or NULL
static review_rec_t *rev_last(void) {
    return g_rev.calls > 0 ? &g_rev.r[g_rev.calls - 1] : NULL;
}

// find a pair by item in a recorded review; returns index or -1
static int rev_find(const review_rec_t *r, const char *item, int start) {
    for (int i = start; i < r->nbPairs; i++) {
        if (strcmp(r->item[i], item) == 0) return i;
    }
    return -1;
}

// ---------------------------------------------------------------------------
// io boundary
// ---------------------------------------------------------------------------
static struct {
    int calls;
    uint16_t sw;
    uint32_t tx;
    bool reset;
    bool idle;
    uint8_t bytes[256];
} g_sent;

// Mirrors src/main.c:148-166 semantics minus io_exchange (no wire on host).
uint16_t io_seproxyhal_send_status(uint16_t sw, uint32_t tx, bool reset, bool idle) {
    if (reset) {
        reset_app_context();
    }
    if (tx > (sizeof(G_io_tx_buffer) - sizeof(sw))) {
        tx = 0;
        sw = SWO_INSUFFICIENT_MEMORY;
    }
    U2BE_ENCODE(G_io_tx_buffer, tx, sw);
    g_sent.calls++;
    g_sent.sw = sw;
    g_sent.tx = tx;
    g_sent.reset = reset;
    g_sent.idle = idle;
    size_t n = tx;
    if (n > sizeof(g_sent.bytes)) n = sizeof(g_sent.bytes);
    memcpy(g_sent.bytes, G_io_tx_buffer, n);
    if (idle) {
        ui_idle();
    }
    return 0;
}

// ---------------------------------------------------------------------------
// reset_app_context — mirrors src/main.c:88-136 (reset_app_context_ex(true))
// incl. message_cleanup (96-98), eip712_context_deinit (99), the cleanup stubs
// (115-116,128) and ui_all_cleanup (127, REAL ui_utils.c).
// ---------------------------------------------------------------------------
void reset_app_context(void) {
    if (appState == APP_STATE_SIGNING_MESSAGE) {
        message_cleanup();  // REAL cmd_sign_message.c
    }
    eip712_context_deinit();  // REAL context_712.c (main.c:99)
    G_called_from_swap = false;
    G_swap_response_ready = false;
    G_swap_checked = false;
    G_swap_tx_had_calldata = false;
    G_swap_calldata_validated = false;
    pluginType = PLUGIN_TYPE_NONE;
    memset((uint8_t *) &tmpCtx, 0, sizeof(tmpCtx));
    memset((uint8_t *) &dataContext, 0, sizeof(dataContext));
    memset((uint8_t *) &txContext, 0, sizeof(txContext));
    memset((uint8_t *) &tmpContent, 0, sizeof(tmpContent));
    trusted_name_cleanup();  // main.c:115
    enum_value_cleanup();    // main.c:116
    ui_all_cleanup();        // REAL ui_utils.c (main.c:127)
    proxy_cleanup();         // main.c:128
    explicit_bzero((uint8_t *) &strings, sizeof(strings));
    appState = APP_STATE_IDLE;
}

// ---------------------------------------------------------------------------
// Harness state reset. NOT reset: PRNG state, parity coverage trackers.
// ---------------------------------------------------------------------------
static void reset_all(void) {
    reset_app_context();
    app_mem_init();  // fresh heap

    N_storage.dataAllowed = true;
    N_storage.contractDetails = false;
    N_storage.displayHash = false;
    N_storage.verbose_eip712 = false;

    g_derive_ret = CX_OK;
    g_derive_calls = 0;
    g_last_path_len = 0;
    g_buf_raw_priv = NULL;
    g_buf_priv_obj = NULL;
    g_raw_priv_wiped_dirty = false;
    g_priv_obj_wiped = false;
    g_sign_calls = 0;
    g_sign_path_len = 0;
    g_sign_hash_len = 0;
    g_sign_info = 0;
    // g_sign_info_seq deliberately NOT reset (parity/xGTn coverage)

    g_pk_string_calls = 0;
    g_sig_policy_accept = true;
    g_sig_calls = 0;
    g_tn_cleanup_calls = 0;
    g_tx_ctx_count = 0;
    g_tx_ctx_init_calls = 0;

    g_ui_idle_calls = 0;
    g_ui_blind_err_calls = 0;
    g_ui_display_pubkey_calls = 0;
    memset(&g_rev, 0, sizeof(g_rev));
    memset(&g_review_status, 0, sizeof(g_review_status));
    memset(&g_sent, 0, sizeof(g_sent));
    memset(G_io_tx_buffer, 0, sizeof(G_io_tx_buffer));
    g_capture_len = 0;

    G_called_from_swap = false;
    chainConfig = &g_chain_config;
}

// main-loop error replica (main.c:389-400)
static void main_loop_error_replica(void) {
    if (appState != APP_STATE_IDLE) {
        ui_idle();
    }
    reset_app_context();
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
static const uint32_t PATH_WORDS[5] = {0x8000002C, 0x8000003C, 0x80000000, 0x00000000, 0x00000000};

static size_t build_path_apdu(uint8_t *out) {
    size_t off = 0;
    out[off++] = 5;
    for (int w = 0; w < 5; w++) {
        out[off++] = (uint8_t) (PATH_WORDS[w] >> 24);
        out[off++] = (uint8_t) (PATH_WORDS[w] >> 16);
        out[off++] = (uint8_t) (PATH_WORDS[w] >> 8);
        out[off++] = (uint8_t) PATH_WORDS[w];
    }
    return off;
}

static void hex2bin(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t) v;
    }
}

static void lowerhex(const uint8_t *in, size_t len, char *out) {
    for (size_t i = 0; i < len; i++) snprintf(out + 2 * i, 3, "%02x", in[i]);
    out[2 * len] = '\0';
}

static void upperhex(const uint8_t *in, size_t len, char *out) {
    for (size_t i = 0; i < len; i++) snprintf(out + 2 * i, 3, "%02X", in[i]);
    out[2 * len] = '\0';
}

static uint64_t g_rng_state;

static uint32_t rnd32(void) {
    uint64_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng_state = x;
    return (uint32_t) (x >> 16);
}

static uint32_t rnd_below(uint32_t n) {
    return rnd32() % n;
}

// ===========================================================================
// Reference EIP-712 implementation — written from the spec (EIP-712) for this
// harness, NOT derived from app code. App-code semantics that the spec leaves
// implicit and that the harness asserts as hash/display consistency:
//  - int: sign-extend with 0xFF only when the value occupies the full type
//    width (length == type_size) and its MSB is set; shorter ("packed")
//    values zero-pad (encode_field.c:77 and utils.c:41 agree on this).
//  - empty array: contributes keccak256("").
// ===========================================================================
enum { R_INT = 1, R_UINT, R_ADDRESS, R_BOOL, R_STRING, R_BYTESN, R_BYTES, R_CUSTOM };

typedef struct {
    uint8_t type;
    uint8_t size;        // R_INT/R_UINT: width in bytes; R_BYTESN: width
    const char *custom;  // R_CUSTOM: struct name
    uint8_t narr;        // array levels (0..2)
    struct {
        uint8_t dyn;   // 1 = "[]", 0 = "[size]"
        uint8_t size;  // fixed size when !dyn
    } arr[2];
    const char *key;
} rfld;

typedef struct {
    const char *name;
    const rfld *fields;
    int nfields;
} rstruct;

typedef struct {
    const rstruct *structs;
    int nstructs;
} rschema;

static const rstruct *ref_get_struct(const rschema *sc, const char *name) {
    for (int i = 0; i < sc->nstructs; i++) {
        if (strcmp(sc->structs[i].name, name) == 0) return &sc->structs[i];
    }
    printf("FATAL: unknown struct %s in reference schema\n", name);
    exit(2);
}

// "Name(type1 key1,type2 key2,...)" per EIP-712 encodeType
static void ref_encode_type_into(const rschema *sc, const rstruct *st, char *out, size_t cap) {
    size_t off = strlen(out);
    snprintf(out + off, cap - off, "%s(", st->name);
    for (int i = 0; i < st->nfields; i++) {
        const rfld *f = &st->fields[i];
        off = strlen(out);
        if (i > 0) snprintf(out + off, cap - off, ",");
        off = strlen(out);
        switch (f->type) {
            case R_INT: snprintf(out + off, cap - off, "int%u", f->size * 8); break;
            case R_UINT: snprintf(out + off, cap - off, "uint%u", f->size * 8); break;
            case R_ADDRESS: snprintf(out + off, cap - off, "address"); break;
            case R_BOOL: snprintf(out + off, cap - off, "bool"); break;
            case R_STRING: snprintf(out + off, cap - off, "string"); break;
            case R_BYTESN: snprintf(out + off, cap - off, "bytes%u", f->size); break;
            case R_BYTES: snprintf(out + off, cap - off, "bytes"); break;
            case R_CUSTOM: snprintf(out + off, cap - off, "%s", f->custom); break;
            default: printf("FATAL: bad ref field type\n"); exit(2);
        }
        // append innermost-first (solidity bracket order)
        for (int a = f->narr - 1; a >= 0; a--) {
            off = strlen(out);
            if (f->arr[a].dyn) {
                snprintf(out + off, cap - off, "[]");
            } else {
                snprintf(out + off, cap - off, "[%u]", f->arr[a].size);
            }
        }
        off = strlen(out);
        snprintf(out + off, cap - off, " %s", f->key);
    }
    off = strlen(out);
    snprintf(out + off, cap - off, ")");
    (void) sc;
}

// collect transitive custom-type dependencies, sorted lexicographically
// (the app's comparator: strncmp over the common length, then shorter first —
// which is plain lexicographic order)
static int ref_dep_collect(const rschema *sc, const rstruct *st, const rstruct **deps, int ndeps) {
    for (int i = 0; i < st->nfields; i++) {
        if (st->fields[i].type != R_CUSTOM) continue;
        const rstruct *d = ref_get_struct(sc, st->fields[i].custom);
        bool have = false;
        for (int j = 0; j < ndeps; j++)
            if (deps[j] == d) have = true;
        if (!have) {
            if (ndeps >= 12) {
                printf("FATAL: too many deps\n");
                exit(2);
            }
            deps[ndeps++] = d;
            ndeps = ref_dep_collect(sc, d, deps, ndeps);
        }
    }
    return ndeps;
}

static int cmp_struct_names(const void *a, const void *b) {
    const rstruct *sa = *(const rstruct *const *) a;
    const rstruct *sb = *(const rstruct *const *) b;
    return strcmp(sa->name, sb->name);
}

static void ref_typehash(const rschema *sc, const char *root, uint8_t out[32]) {
    const rstruct *deps[12];
    const rstruct *st = ref_get_struct(sc, root);
    int ndeps = ref_dep_collect(sc, st, deps, 0);
    qsort(deps, ndeps, sizeof(deps[0]), cmp_struct_names);
    char enc[2048];
    enc[0] = '\0';
    ref_encode_type_into(sc, st, enc, sizeof(enc));
    for (int i = 0; i < ndeps; i++) {
        ref_encode_type_into(sc, deps[i], enc, sizeof(enc));
    }
    keccak256_oneshot((const uint8_t *) enc, strlen(enc), out);
}

// value tree ---------------------------------------------------------------
enum { V_LEAF, V_STRUCT, V_ARRAY };

typedef struct vnode {
    int kind;
    const rfld *f;      // V_LEAF: its schema field
    const rstruct *st;  // V_STRUCT: its struct
    const struct vnode *kids[32];
    int nkids;
    const uint8_t *raw;
    int raw_len;
} vnode;

static vnode vpool[512];
static int vpool_n;

static vnode *vnew(int kind) {
    if (vpool_n >= 512) {
        printf("FATAL: vnode pool exhausted\n");
        exit(2);
    }
    vnode *v = &vpool[vpool_n++];
    memset(v, 0, sizeof(*v));
    v->kind = kind;
    return v;
}

static vnode *vleaf(const rfld *f, const uint8_t *raw, int raw_len) {
    vnode *v = vnew(V_LEAF);
    v->f = f;
    v->raw = raw;
    v->raw_len = raw_len;
    return v;
}

static vnode *vstruct(const rstruct *st, int nkids) {
    vnode *v = vnew(V_STRUCT);
    v->st = st;
    v->nkids = nkids;
    return v;
}

static vnode *varray(int nkids) {
    vnode *v = vnew(V_ARRAY);
    v->nkids = nkids;
    return v;
}

// enc(leaf) per spec (+ the app-consistent int rule documented above)
static void ref_hash_leaf(const rfld *f, const uint8_t *raw, int raw_len, uint8_t out[32]) {
    uint8_t pad;
    switch (f->type) {
        case R_UINT:
        case R_ADDRESS:
        case R_BOOL:
            memset(out, 0, 32);
            memcpy(out + 32 - raw_len, raw, raw_len);
            return;
        case R_INT:
            pad = ((raw_len == f->size) && ((raw[0] & 0x80) != 0)) ? 0xFF : 0x00;
            memset(out, pad, 32 - raw_len);
            memcpy(out + 32 - raw_len, raw, raw_len);
            return;
        case R_BYTESN:
            memset(out, 0, 32);
            memcpy(out, raw, raw_len);
            return;
        case R_STRING:
        case R_BYTES:
            keccak256_oneshot(raw, (size_t) raw_len, out);
            return;
        default:
            printf("FATAL: bad leaf type\n");
            exit(2);
    }
}

static void ref_hash_node(const rschema *sc, const rfld *f, const vnode *v, uint8_t out[32]);

// keccak(concat(enc(elements))) — the array rule; empty -> keccak("")
static void ref_hash_array(const rschema *sc, const rfld *f, const vnode *v, uint8_t out[32]) {
    keccak256_ctx c;
    keccak256_init(&c);
    for (int i = 0; i < v->nkids; i++) {
        uint8_t word[32];
        ref_hash_node(sc, f, v->kids[i], word);
        keccak256_update(&c, word, 32);
    }
    keccak256_final(&c, out);
}

static void ref_hash_struct_v(const rschema *sc, const rstruct *st, const vnode *v, uint8_t out[32]) {
    uint8_t th[32];
    ref_typehash(sc, st->name, th);
    keccak256_ctx c;
    keccak256_init(&c);
    keccak256_update(&c, th, 32);
    for (int i = 0; i < st->nfields; i++) {
        uint8_t word[32];
        ref_hash_node(sc, &st->fields[i], v->kids[i], word);
        keccak256_update(&c, word, 32);
    }
    keccak256_final(&c, out);
}

static void ref_hash_node(const rschema *sc, const rfld *f, const vnode *v, uint8_t out[32]) {
    switch (v->kind) {
        case V_LEAF:
            ref_hash_leaf(f, v->raw, v->raw_len, out);
            return;
        case V_STRUCT:
            ref_hash_struct_v(sc, v->st, v, out);
            return;
        case V_ARRAY:
            ref_hash_array(sc, f, v, out);
            return;
    }
    printf("FATAL: bad vnode kind\n");
    exit(2);
}

static void ref_hash_struct(const rschema *sc, const char *root, const vnode *v, uint8_t out[32]) {
    (void) root;
    ref_hash_struct_v(sc, v->st, v, out);
}

static void ref_digest(const uint8_t domain_sep[32], const uint8_t msg_hash[32], uint8_t out[32]) {
    keccak256_ctx c;
    keccak256_init(&c);
    static const uint8_t magic[2] = {0x19, 0x01};
    keccak256_update(&c, magic, sizeof(magic));
    keccak256_update(&c, domain_sep, 32);
    keccak256_update(&c, msg_hash, 32);
    keccak256_final(&c, out);
}

// ===========================================================================
// Wire builders + app stream driver
// ===========================================================================
static uint32_t g_flags_dummy;

static uint16_t def_name(const char *name) {
    return handle_eip712_struct_def(0x00 /*P2_DEF_NAME*/, (const uint8_t *) name,
                                    (uint8_t) strlen(name));
}

// app type ids (typed_data.h)
#define APP_TYPE_CUSTOM 0
#define APP_TYPE_INT    1
#define APP_TYPE_UINT   2
#define APP_TYPE_ADDR   3
#define APP_TYPE_BOOL   4
#define APP_TYPE_STRING 5
#define APP_TYPE_BYTESN 6
#define APP_TYPE_BYTES  7

static uint8_t ref_to_app_type(uint8_t t) {
    switch (t) {
        case R_INT: return APP_TYPE_INT;
        case R_UINT: return APP_TYPE_UINT;
        case R_ADDRESS: return APP_TYPE_ADDR;
        case R_BOOL: return APP_TYPE_BOOL;
        case R_STRING: return APP_TYPE_STRING;
        case R_BYTESN: return APP_TYPE_BYTESN;
        case R_BYTES: return APP_TYPE_BYTES;
        case R_CUSTOM: return APP_TYPE_CUSTOM;
    }
    printf("FATAL: bad ref type %u\n", t);
    exit(2);
}

static uint16_t def_field(const rfld *f) {
    uint8_t pl[64];
    size_t off = 0;
    bool has_size = (f->type == R_INT) || (f->type == R_UINT) || (f->type == R_BYTESN);
    uint8_t typedesc = (uint8_t) ((f->narr > 0 ? 0x80 : 0) | (has_size ? 0x40 : 0) |
                                  (ref_to_app_type(f->type) & 0xF));
    pl[off++] = typedesc;
    if (has_size) {
        pl[off++] = f->size;
    } else if (f->type == R_CUSTOM) {
        size_t nl = strlen(f->custom);
        pl[off++] = (uint8_t) nl;
        memcpy(pl + off, f->custom, nl);
        off += nl;
    }
    if (f->narr > 0) {
        pl[off++] = f->narr;
        // the app expects array levels innermost-first (solidity bracket order:
        // "T[inner][outer]"), while rfld.arr[0] is the outermost in our model
        for (int a = f->narr - 1; a >= 0; a--) {
            pl[off++] = f->arr[a].dyn ? 0 /*ARRAY_DYNAMIC*/ : 1 /*ARRAY_FIXED_SIZE*/;
            if (!f->arr[a].dyn) pl[off++] = f->arr[a].size;
        }
    }
    size_t kl = strlen(f->key);
    pl[off++] = (uint8_t) kl;
    memcpy(pl + off, f->key, kl);
    off += kl;
    return handle_eip712_struct_def(0xFF /*P2_DEF_FIELD*/, pl, (uint8_t) off);
}

static uint16_t impl_name(const char *name) {
    g_flags_dummy = 0;
    return handle_eip712_struct_impl(0x00, 0x00 /*P2_IMPL_NAME*/, (const uint8_t *) name,
                                     (uint8_t) strlen(name), &g_flags_dummy);
}

static uint16_t impl_array(uint8_t size) {
    g_flags_dummy = 0;
    return handle_eip712_struct_impl(0x00, 0x0F /*P2_IMPL_ARRAY*/, &size, 1, &g_flags_dummy);
}

// chunk policy for dynamic leaf values
static int g_chunk_mode;  // 0 = single APDU, 1 = seeded-random P1_PARTIAL splits

static uint16_t normalize_sw(uint16_t sw);

static uint16_t impl_leaf(const uint8_t *raw, int raw_len) {
    uint8_t a[260];
    if (raw_len <= 253) {
        a[0] = (uint8_t) (raw_len >> 8);
        a[1] = (uint8_t) raw_len;
        memcpy(a + 2, raw, raw_len);
        g_flags_dummy = 0;
        // a successful P2_IMPL_FIELD always returns APDU_NO_RESPONSE (the
        // reply is deferred); normalize it to SWO_SUCCESS
        return normalize_sw(handle_eip712_struct_impl(0x00 /*P1_COMPLETE*/, 0xFF, a,
                                                      (uint8_t) (2 + raw_len), &g_flags_dummy));
    }
    // > 253 bytes: partial chunks (dyn types only) — deterministic max-size in
    // mode 0 (first 253 then 255s), seeded-random splits in mode 1
    size_t pos = 0;
    size_t first = (g_chunk_mode == 0) ? 253 : 1 + rnd_below(253);
    a[0] = (uint8_t) (raw_len >> 8);
    a[1] = (uint8_t) raw_len;
    memcpy(a + 2, raw, first);
    g_flags_dummy = 0;
    uint16_t sw = handle_eip712_struct_impl(0xFF /*P1_PARTIAL*/, 0xFF, a,
                                            (uint8_t) (2 + first), &g_flags_dummy);
    pos = first;
    while ((sw == APDU_NO_RESPONSE) && (pos < (size_t) raw_len)) {
        size_t step = (g_chunk_mode == 0) ? 255 : 1 + rnd_below(255);
        if (step > (size_t) raw_len - pos) step = (size_t) raw_len - pos;
        memcpy(a, raw + pos, step);
        bool last = (pos + step == (size_t) raw_len);
        g_flags_dummy = 0;
        sw = handle_eip712_struct_impl(last ? 0x00 : 0xFF, 0xFF, a, (uint8_t) step,
                                       &g_flags_dummy);
        pos += step;
    }
    return normalize_sw(sw);
}

// dual walker: feed the app handlers in the exact DFS order the path machine
// consumes (custom struct fields are descended automatically; arrays get one
// P2_IMPL_ARRAY per level before their elements)
static uint16_t last_sw;

static void stream_struct_fields(const rschema *sc, const rstruct *st, const vnode *v);

static void stream_field(const rschema *sc, const rfld *f, const vnode *v) {
    if (f->narr == 0) {
        if (f->type == R_CUSTOM) {
            stream_struct_fields(sc, ref_get_struct(sc, f->custom), v);
        } else {
            last_sw = impl_leaf(v->raw, v->raw_len);
        }
        return;
    }
    // array: v is V_ARRAY (possibly nested)
    impl_array((uint8_t) v->nkids);
    for (int i = 0; i < v->nkids; i++) {
        const vnode *elem = v->kids[i];
        if (f->narr > 1) {
            // nested array level: element is itself an array; the app needs one
            // P2_IMPL_ARRAY per level — recurse through a 1-level view
            rfld inner = *f;
            inner.narr = f->narr - 1;
            // emit the array command for this element, then its content
            stream_field(sc, &inner, elem);
        } else if (f->type == R_CUSTOM) {
            stream_struct_fields(sc, ref_get_struct(sc, f->custom), elem);
        } else {
            last_sw = impl_leaf(elem->raw, elem->raw_len);
        }
    }
}

static void stream_struct_fields(const rschema *sc, const rstruct *st, const vnode *v) {
    for (int i = 0; i < st->nfields && last_sw == SWO_SUCCESS; i++) {
        stream_field(sc, &st->fields[i], v->kids[i]);
    }
}

// drive the whole definition phase
static void drive_defs(const rschema *sc) {
    for (int i = 0; i < sc->nstructs && last_sw == SWO_SUCCESS; i++) {
        last_sw = def_name(sc->structs[i].name);
        for (int j = 0; j < sc->structs[i].nfields && last_sw == SWO_SUCCESS; j++) {
            last_sw = def_field(&sc->structs[i].fields[j]);
        }
    }
}

// ===========================================================================
// Expected-value builders (independent of the app's formatting code)
// ===========================================================================
static void u128_to_dec(unsigned __int128 v, char *out) {
    char tmp[48];
    int n = 0;
    if (v == 0) {
        out[0] = '0';
        out[1] = '\0';
        return;
    }
    while (v > 0) {
        tmp[n++] = (char) ('0' + (v % 10));
        v /= 10;
    }
    for (int i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    out[n] = '\0';
}

static void exp_uint_string(const uint8_t *raw, int len, char *out) {
    unsigned __int128 v = 0;
    for (int i = 0; i < len; i++) v = (v << 8) | raw[i];
    u128_to_dec(v, out);
}

// int display per the app's rule (utils.c:41): positive when packed-short or
// MSB clear, else sign-extended negative (values ≤ 8 bytes in these tests)
static void exp_int_string(const rfld *f, const uint8_t *raw, int len, char *out) {
    if ((len != f->size) || ((raw[0] & 0x80) == 0)) {
        exp_uint_string(raw, len, out);
        return;
    }
    int64_t v = 0;
    for (int i = 0; i < len; i++) v = (v << 8) | raw[i];
    if (len < 8) v -= (int64_t) 1 << (8 * len);
    snprintf(out, 24, "%lld", (long long) v);
}

static void exp_bytes_string(const uint8_t *raw, int len, char *out, size_t cap) {
    static const char HEXU[] = "0123456789ABCDEF";
    size_t off = 0;
    out[off++] = '0';
    out[off++] = 'x';
    // the app truncates to 379 chars: "0x" + up to 374 hex chars + "..."
    int show = len;
    bool trunc = (2 + 2 * len) > 379;
    if (trunc) show = 187;
    for (int i = 0; i < show; i++) {
        out[off++] = HEXU[raw[i] >> 4];
        out[off++] = HEXU[raw[i] & 0xF];
    }
    if (trunc) {
        out[off++] = '.';
        out[off++] = '.';
        out[off++] = '.';
    }
    out[off] = '\0';
    (void) cap;
}

// ===========================================================================
// Shared flow drivers and assertions
// ===========================================================================
static uint16_t normalize_sw(uint16_t sw) {
    return (sw == APDU_NO_RESPONSE) ? SWO_SUCCESS : sw;
}

// drive defs + domain impl + message impl (+ optional sign); fills domHash /
// msgHash with the REFERENCE hashes when non-NULL. Returns final sw.
static uint16_t drive_full_flow(const rschema *sc,
                                const char *domain_root,
                                const vnode *domv,
                                const char *msg_root,
                                const vnode *msgv,
                                uint8_t *domHash,
                                uint8_t *msgHash,
                                bool do_sign) {
    last_sw = SWO_SUCCESS;
    drive_defs(sc);
    if (last_sw == SWO_SUCCESS) last_sw = normalize_sw(impl_name(domain_root));
    if (last_sw == SWO_SUCCESS) stream_struct_fields(sc, ref_get_struct(sc, domain_root), domv);
    if (last_sw == SWO_SUCCESS) last_sw = normalize_sw(impl_name(msg_root));
    if (last_sw == SWO_SUCCESS) stream_struct_fields(sc, ref_get_struct(sc, msg_root), msgv);
    if (last_sw != SWO_SUCCESS) return last_sw;
    if (do_sign) {
        uint8_t path[32];
        size_t pl = build_path_apdu(path);
        g_flags_dummy = 0;
        last_sw = handle_eip712_sign(path, (uint8_t) pl, &g_flags_dummy);
    }
    if (domHash != NULL) ref_hash_struct(sc, domain_root, domv, domHash);
    if (msgHash != NULL) ref_hash_struct(sc, msg_root, msgv, msgHash);
    return last_sw;
}

// approve the pending review (full flow) and assert the oracle envelope:
// capture == 0x19 0x01‖d‖m, signed hash == reference digest, v/r/s, reset
static void assert_approve_712(const uint8_t domHash[32], const uint8_t msgHash[32], bool v0) {
    g_capture_len = 0;  // only the approve-time digest must be captured
    if (v0) {
        ui_typed_message_review_choice_v0(true);  // REAL ui_message_signing.c
    } else {
        ui_typed_message_review_choice(true);  // REAL ui_message_signing.c
    }
    uint8_t want_stream[66];
    want_stream[0] = 0x19;
    want_stream[1] = 0x01;
    memcpy(want_stream + 2, domHash, 32);
    memcpy(want_stream + 34, msgHash, 32);
    CHECK(g_capture_len == sizeof(want_stream));
    CHECK(memcmp(g_capture, want_stream, sizeof(want_stream)) == 0);
    uint8_t want[32];
    ref_digest(domHash, msgHash, want);
    CHECK(g_sign_calls == 1);
    CHECK(g_sign_curve == CX_CURVE_256K1);
    CHECK(g_sign_path_len == 5);
    CHECK(memcmp(g_sign_path, PATH_WORDS, sizeof(PATH_WORDS)) == 0);
    CHECK(g_sign_hash_len == 32);
    CHECK(memcmp(g_sign_hash, want, 32) == 0);
    CHECK(g_sign_hash_id == CX_SHA256);
    CHECK((g_sign_mode & CX_RND_RFC6979) != 0);
    CHECK(g_sent.sw == SWO_SUCCESS);
    CHECK(g_sent.tx == ECDSA_SIGNATURE_LENGTH);
    uint8_t want_v = (uint8_t) (ETHEREUM_SIGNATURE_V_BASE +
                                ((g_sign_info & CX_ECCINFO_PARITY_ODD) ? 1 : 0) +
                                ((g_sign_info & CX_ECCINFO_xGTn) ? 2 : 0));
    CHECK(g_sent.bytes[0] == want_v);
    for (int i = 0; i < 32; i++) {
        CHECK(g_sent.bytes[1 + i] == (uint8_t) (want[i] ^ 0x5A));
        CHECK(g_sent.bytes[33 + i] == (uint8_t) (want[i] ^ 0xA5));
    }
    CHECK(g_raw_priv_wiped_dirty);
    CHECK(g_priv_obj_wiped);
    CHECK(appState == APP_STATE_IDLE);
    CHECK(eip712_context == NULL);
    CHECK(g_review_status.calls == 1);
    CHECK(g_review_status.status == STATUS_TYPE_MESSAGE_SIGNED);
}

// ===========================================================================
// Standard domain used across tests
// ===========================================================================
static const rfld DOM_FIELDS[] = {
    {.type = R_STRING, .key = "name"},
    {.type = R_STRING, .key = "version"},
    {.type = R_UINT, .size = 32, .key = "chainId"},
    {.type = R_ADDRESS, .key = "verifyingContract"},
};
#define DOM_NFIELDS 4

static const uint8_t DOM_CONTRACT[20] = {0xCc, 0xCC, 0xcc, 0xcc, 0xCC, 0xcC, 0xCC,
                                         0xCC, 0xCc, 0xCC, 0xCC, 0xCc, 0xCc, 0xCc,
                                         0xCC, 0xCc, 0xCC, 0xcc, 0xcc, 0xcC};
static const uint8_t DOM_CHAINID[1] = {0x01};
static const uint8_t DOM_NAME_STR[] = "Ether Mail";
static const uint8_t DOM_VERSION_STR[] = "1";

static vnode *make_std_domain(const rschema *sc) {
    vnode *d = vstruct(ref_get_struct(sc, DOMAIN_STRUCT_NAME), DOM_NFIELDS);
    d->kids[0] = vleaf(&DOM_FIELDS[0], DOM_NAME_STR, sizeof(DOM_NAME_STR) - 1);
    d->kids[1] = vleaf(&DOM_FIELDS[1], DOM_VERSION_STR, sizeof(DOM_VERSION_STR) - 1);
    d->kids[2] = vleaf(&DOM_FIELDS[2], DOM_CHAINID, sizeof(DOM_CHAINID));
    d->kids[3] = vleaf(&DOM_FIELDS[3], DOM_CONTRACT, sizeof(DOM_CONTRACT));
    return d;
}

// ===========================================================================
// 0. Self-tests: keccak, sha256, reference encoder (Mail vector cross-checked
// against an independent Python/pycryptodome computation during development)
// ===========================================================================
static void test_0_self(void) {
    TEST_BEGIN;
    uint8_t got[32], want[32];
    keccak256_oneshot((const uint8_t *) "", 0, got);
    hex2bin("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", want, 32);
    CHECK(memcmp(got, want, 32) == 0);
    keccak256_oneshot((const uint8_t *) "abc", 3, got);
    hex2bin("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45", want, 32);
    CHECK(memcmp(got, want, 32) == 0);
    // sha256("abc") / sha224("abc")
    sha256_ctx sc256;
    sha256_init(&sc256, false);
    sha256_update(&sc256, (const uint8_t *) "abc", 3);
    uint8_t d256[32];
    sha256_final(&sc256, d256, 32);
    hex2bin("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", want, 32);
    CHECK(memcmp(d256, want, 32) == 0);
    sha256_init(&sc256, true);
    sha256_update(&sc256, (const uint8_t *) "abc", 3);
    sha256_final(&sc256, d256, 28);
    hex2bin("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7", want, 28);
    CHECK(memcmp(d256, want, 28) == 0);
    TEST_PASS("0 keccak-256 + sha-256/224 vectors");
}

static void test_0_reference(void) {
    TEST_BEGIN;
    // the canonical EIP-712 "Mail" example
    static const rfld PERSON_F[] = {
        {.type = R_STRING, .key = "name"},
        {.type = R_ADDRESS, .key = "wallet"},
    };
    static const rfld MAIL_F[] = {
        {.type = R_CUSTOM, .custom = "Person", .key = "from"},
        {.type = R_CUSTOM, .custom = "Person", .key = "to"},
        {.type = R_STRING, .key = "contents"},
    };
    static const rstruct STRUCTS[] = {
        {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
        {.name = "Person", .fields = PERSON_F, .nfields = 2},
        {.name = "Mail", .fields = MAIL_F, .nfields = 3},
    };
    const rschema sc = {.structs = STRUCTS, .nstructs = 3};
    // expected values for this vector (from an independent implementation,
    // pycryptodome — see README):
    uint8_t want_th[32], want_ds[32], want_ms[32], want_dg[32];
    hex2bin("a0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2", want_th, 32);
    hex2bin("f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f", want_ds, 32);
    hex2bin("4d851a44274df33c426b243fc12b4413218a50a42daa235d435455b8f22597b1", want_ms, 32);
    hex2bin("81180d303b2b91634defb7f446032a71f133d48ebe06bdbf476aee1f13b85f34", want_dg, 32);

    uint8_t th[32], ds[32], ms[32], dg[32];
    ref_typehash(&sc, "Mail", th);
    CHECK(memcmp(th, want_th, 32) == 0);

    vpool_n = 0;
    static const uint8_t COW_WALLET[20] = {0xCD, 0x2a, 0x3d, 0x9F, 0x93, 0x8E, 0x13,
                                           0xCD, 0x94, 0x7E, 0xc0, 0x5A, 0xbC, 0x7F,
                                           0xE7, 0x34, 0xDf, 0x8D, 0xD8, 0x26};
    static const uint8_t BOB_WALLET[20] = {0xbB, 0xBb, 0xBB, 0xbB, 0xBB, 0xbb, 0xBb,
                                           0xbB, 0xbB, 0xBb, 0xbB, 0xBB, 0xBb, 0xBB,
                                           0xBb, 0xBB, 0xbb, 0xBB, 0xbB, 0xbB};
    static const uint8_t COW[] = "Cow";
    static const uint8_t BOB[] = "Bob";
    static const uint8_t CONTENTS[] = "Hello, Bob";
    vnode *from = vstruct(ref_get_struct(&sc, "Person"), 2);
    from->kids[0] = vleaf(&PERSON_F[0], COW, 3);
    from->kids[1] = vleaf(&PERSON_F[1], COW_WALLET, 20);
    vnode *to = vstruct(ref_get_struct(&sc, "Person"), 2);
    to->kids[0] = vleaf(&PERSON_F[0], BOB, 3);
    to->kids[1] = vleaf(&PERSON_F[1], BOB_WALLET, 20);
    vnode *mail = vstruct(ref_get_struct(&sc, "Mail"), 3);
    mail->kids[0] = from;
    mail->kids[1] = to;
    mail->kids[2] = vleaf(&MAIL_F[2], CONTENTS, 10);
    vnode *dom = make_std_domain(&sc);
    ref_hash_struct(&sc, DOMAIN_STRUCT_NAME, dom, ds);
    ref_hash_struct(&sc, "Mail", mail, ms);
    CHECK(memcmp(ds, want_ds, 32) == 0);
    CHECK(memcmp(ms, want_ms, 32) == 0);
    ref_digest(ds, ms, dg);
    CHECK(memcmp(dg, want_dg, 32) == 0);
    printf("  0 reference Mail vector: typeHash/domainSep/hashStruct/digest all match\n");
    TEST_PASS("0 reference encoder (Mail vector)");
}

// ===========================================================================
// A. v0 happy path
// ===========================================================================
static void build_v0_apdu(uint8_t *out, size_t *len, const uint8_t d[32], const uint8_t m[32]) {
    size_t off = build_path_apdu(out);
    memcpy(out + off, d, 32);
    off += 32;
    memcpy(out + off, m, 32);
    off += 32;
    *len = off;
}

static const uint8_t V0_D[32] = {0x61, 0x72, 0x6d, 0xad, 0x9e, 0xb2, 0x66, 0x29,
                                 0xd9, 0xa2, 0xd1, 0xd5, 0x8c, 0x65, 0x7a, 0x72,
                                 0x05, 0x7e, 0x03, 0x4b, 0x2e, 0xf6, 0x0d, 0x2d,
                                 0xd8, 0x66, 0x1d, 0x33, 0x94, 0x10, 0xcd, 0x18};
static const uint8_t V0_M[32] = {0xc5, 0x2c, 0x0e, 0xe5, 0xd8, 0x42, 0x64, 0x47,
                                 0x18, 0x06, 0x29, 0x0a, 0x3f, 0x2c, 0x4c, 0xec,
                                 0xfc, 0x54, 0x90, 0x62, 0x6b, 0xf9, 0x12, 0xd0,
                                 0x1f, 0x24, 0x0d, 0x02, 0xd4, 0x40, 0xfe, 0x37};

static void test_a_v0_happy(void) {
    TEST_BEGIN;
    reset_all();
    N_storage.dataAllowed = true;
    uint8_t apdu[96];
    size_t len;
    build_v0_apdu(apdu, &len, V0_D, V0_M);
    unsigned int flags = 0;
    uint16_t sw = handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) len, &flags);
    CHECK(sw == APDU_NO_RESPONSE);
    CHECK((flags & IO_ASYNCH_REPLY) != 0);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    // review: exactly the two hash pairs, 0x-hex of the provided hashes
    CHECK(g_rev.calls == 1);
    const review_rec_t *r = rev_last();
    CHECK(r != NULL);
    CHECK(r->nbPairs == 2);
    CHECK(strcmp(r->item[0], "Domain hash") == 0);
    CHECK(strcmp(r->item[1], "Message hash") == 0);
    char hex[65], expect[70];
    upperhex(V0_D, 32, hex);
    snprintf(expect, sizeof(expect), "0x%s", hex);
    CHECK(strcmp(r->value[0], expect) == 0);
    upperhex(V0_M, 32, hex);
    snprintf(expect, sizeof(expect), "0x%s", hex);
    CHECK(strcmp(r->value[1], expect) == 0);
    // tmpCtx carries the provided hashes at the 712 offsets
    CHECK(memcmp(tmpCtx.messageSigningContext712.domainHash, V0_D, 32) == 0);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, V0_M, 32) == 0);
    CHECK(tmpCtx.messageSigningContext712.bip32.length == 5);
    CHECK(memcmp(tmpCtx.messageSigningContext712.bip32.path, PATH_WORDS, sizeof(PATH_WORDS)) == 0);
    // approve: signed digest == reference keccak(0x1901‖d‖m)
    assert_approve_712(V0_D, V0_M, true);
    TEST_PASS("A v0 happy path (display == signed)");
}

// ===========================================================================
// B. v0 gates
// ===========================================================================
static void test_b_v0_gates(void) {
    TEST_BEGIN;
    uint8_t apdu[96];
    size_t len;
    build_v0_apdu(apdu, &len, V0_D, V0_M);
    unsigned int flags;

    // p1 != 0
    reset_all();
    flags = 0;
    CHECK(handle_sign_eip712_message_v0(0x01, apdu, (uint8_t) len, &flags) == SWO_WRONG_P1_P2);
    CHECK(g_rev.calls == 0);
    CHECK(g_sign_calls == 0);

    // appState != IDLE
    reset_all();
    flags = 0;
    appState = APP_STATE_SIGNING_TX;
    CHECK(handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) len, &flags) ==
          SWO_COMMAND_NOT_ALLOWED);
    CHECK(g_rev.calls == 0);
    CHECK(g_sign_calls == 0);

    // dataAllowed=false -> blind-sign error
    reset_all();
    N_storage.dataAllowed = false;
    flags = 0;
    CHECK(handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) len, &flags) ==
          SWO_INCORRECT_DATA);
    CHECK(g_ui_blind_err_calls == 1);
    CHECK(g_rev.calls == 0);
    CHECK(g_sign_calls == 0);

    // post-path dataLength < 64
    reset_all();
    N_storage.dataAllowed = true;
    flags = 0;
    CHECK(handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) (len - 1), &flags) ==
          SWO_INCORRECT_DATA);
    CHECK(g_rev.calls == 0);
    CHECK(g_sign_calls == 0);
    TEST_PASS("B v0 gates");
}

// ===========================================================================
// C/H probe machinery: mid-review hostile APDUs with a tmpCtx diff map
// ===========================================================================
typedef uint16_t (*probe_fn)(void);

typedef struct {
    const char *name;
    uint16_t sw;
    uint8_t state_after_handler;
    int diff_first;  // tmpCtx[0..128) diff range; -1 = unchanged
    int diff_last;
    uint8_t state_final;  // after the main-loop error replica (when applied)
} probe_result;

static uint16_t probe_get_public_key_fn(void) {
    uint8_t apdu[32];
    size_t alen = build_path_apdu(apdu);
    unsigned int flags = 0, tx = 0;
    return handle_get_public_key(P1_NON_CONFIRM, P2_NO_CHAINCODE, apdu, (uint8_t) alen, &flags,
                                 &tx);
}

static uint16_t probe_sign_personal_fn(void) {
    uint8_t apdu[64];
    size_t off = build_path_apdu(apdu);
    memset(apdu + off, 0, 4);  // declared length 0
    off += 4;
    unsigned int flags = 0;
    return handle_sign_personal_message(P1_FIRST, apdu, (uint8_t) off, &flags);
}

static uint16_t probe_v0_again_fn(void) {
    uint8_t apdu[96];
    size_t len;
    build_v0_apdu(apdu, &len, V0_D, V0_M);
    unsigned int flags = 0;
    return handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) len, &flags);
}

static uint16_t probe_struct_def_fn(void) {
    return handle_eip712_struct_def(0x00, (const uint8_t *) "X", 1);
}

static uint16_t probe_struct_impl_field_fn(void) {
    static const uint8_t chunk[8] = {0x00, 0x06, 'f', 'o', 'o', 'b', 'a', 'r'};
    g_flags_dummy = 0;
    return handle_eip712_struct_impl(0x00, 0xFF, chunk, sizeof(chunk), &g_flags_dummy);
}

static uint16_t probe_filtering_raw_fn(void) {
    static const uint8_t pl[] = {3, 'f', 'o', 'o', 1, 0x30};
    g_flags_dummy = 0;
    return handle_eip712_filtering(0x00, 0xFF /*P2_FILT_RAW_FIELD*/, pl, sizeof(pl),
                                   &g_flags_dummy);
}

// USDT descriptor per cmd_provide_token_info.c parsing:
// tickerLen ‖ ticker ‖ addr20 ‖ decimals(U4BE) ‖ chain(U4BE) ‖ sig
static size_t build_erc20_descriptor(uint8_t *out) {
    static const uint8_t ADDR[20] = {0xdA, 0xC1, 0x7F, 0x95, 0x8D, 0x2e, 0xe5,
                                     0x23, 0xa2, 0x20, 0x62, 0x06, 0x99, 0x45,
                                     0x97, 0xC1, 0x3D, 0x83, 0x1e, 0xc7};
    size_t off = 0;
    out[off++] = 4;
    memcpy(out + off, "USDT", 4);
    off += 4;
    memcpy(out + off, ADDR, 20);
    off += 20;
    out[off++] = 0;
    out[off++] = 0;
    out[off++] = 0;
    out[off++] = 6;  // decimals
    out[off++] = 0;
    out[off++] = 0;
    out[off++] = 0;
    out[off++] = 1;  // chain id
    memset(out + off, 0x30, 71);  // arbitrary "signature" (PKI stubbed)
    off += 71;
    return off;
}

static uint16_t probe_provide_erc20_fn(void) {
    uint8_t desc[128];
    size_t len = build_erc20_descriptor(desc);
    unsigned int tx = 0;
    return handle_provide_erc20_token_information(desc, (uint8_t) len, &tx);
}

// NFT descriptor per cmd_provide_nft_info.c parsing:
// type(1) ‖ version(1) ‖ nameLen ‖ name ‖ addr20 ‖ chain8 ‖ keyId ‖ algoId ‖
// sigLen ‖ sig
static size_t build_nft_descriptor(uint8_t *out) {
    static const uint8_t ADDR[20] = {0xBC, 0x4C, 0xA0, 0xEd, 0xA7, 0x64, 0x7A,
                                     0x8a, 0xB7, 0xC2, 0x06, 0x1c, 0x2E, 0x11,
                                     0x8A, 0x18, 0xa9, 0x36, 0xf1, 0x3D};
    size_t off = 0;
    out[off++] = 1;  // TYPE_1
    out[off++] = 1;  // VERSION_1
    out[off++] = 9;
    memcpy(out + off, "BoredApes", 9);
    off += 9;
    memcpy(out + off, ADDR, 20);
    off += 20;
    for (int i = 0; i < 7; i++) out[off++] = 0;
    out[off++] = 1;  // chain id (8 BE)
    out[off++] = 1;  // key id (PROD)
    out[off++] = 1;  // algorithm id
    out[off++] = 67;
    memset(out + off, 0x30, 67);
    off += 67;
    return off;
}

static uint16_t probe_provide_nft_fn(void) {
    uint8_t desc[160];
    size_t len = build_nft_descriptor(desc);
    unsigned int tx = 0;
    return handle_provide_nft_information(desc, (uint8_t) len, &tx);
}

static uint16_t probe_get_challenge_fn(void) {
    roll_challenge();  // REAL cmd_get_challenge.c (boot-time behavior)
    unsigned int tx = 0;
    return handle_get_challenge(&tx);
}

static uint16_t probe_get_app_config_fn(void) {
    unsigned int tx = 0;
    return handle_get_app_configuration(&tx);
}

static probe_result run_v0_probe(const char *name, probe_fn fn) {
    probe_result res = {.name = name, .diff_first = -1, .diff_last = -1};
    reset_all();
    N_storage.dataAllowed = true;
    uint8_t apdu[96];
    size_t len;
    build_v0_apdu(apdu, &len, V0_D, V0_M);
    unsigned int flags = 0;
    uint16_t sw0 = handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) len, &flags);
    CHECK(sw0 == APDU_NO_RESPONSE);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    uint8_t snap[128];
    memcpy(snap, &tmpCtx, sizeof(snap));
    res.sw = fn();
    res.state_after_handler = appState;
    for (int i = 0; i < 128; i++) {
        if (((const uint8_t *) &tmpCtx)[i] != snap[i]) {
            if (res.diff_first < 0) res.diff_first = i;
            res.diff_last = i;
        }
    }
    if ((res.sw != SWO_SUCCESS) && (res.sw != APDU_NO_RESPONSE) &&
        (res.sw != SWO_COMMAND_CODE_NOT_SUPPORTED)) {
        main_loop_error_replica();
    }
    res.state_final = appState;
    return res;
}

static void print_probe(const probe_result *r) {
    printf("    probe %-26s sw=0x%04x state=%u->%u tmpCtx diff=%s\n",
           r->name, r->sw, r->state_after_handler, r->state_final,
           r->diff_first < 0 ? "none" : "");
    if (r->diff_first >= 0) {
        printf("      bytes [%d..%d] modified\n", r->diff_first, r->diff_last);
    }
}

static void test_c_v0_gate_matrix(void) {
    TEST_BEGIN;
    printf("  C v0 mid-review gate matrix (extraInfo @%zu):\n",
           offsetof(transactionContext_t, extraInfo));
    struct {
        const char *name;
        probe_fn fn;
        uint16_t want_sw;
        uint8_t want_state_handler;  // APP_STATE_*
        uint8_t want_state_final;
    } matrix[] = {
        {"GET_PUBLIC_KEY", probe_get_public_key_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_SIGNING_EIP712, APP_STATE_IDLE},
        {"SIGN_PERSONAL", probe_sign_personal_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_SIGNING_EIP712, APP_STATE_IDLE},
        {"SIGN_EIP712 v0", probe_v0_again_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_SIGNING_EIP712, APP_STATE_IDLE},
        {"STRUCT_DEF (no ctx)", probe_struct_def_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_SIGNING_EIP712, APP_STATE_IDLE},
        {"STRUCT_IMPL (no ctx)", probe_struct_impl_field_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_IDLE, APP_STATE_IDLE},  // self-reset inside apdu_reply
        {"FILTERING (no ctx)", probe_filtering_raw_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_IDLE, APP_STATE_IDLE},  // self-reset inside apdu_reply
        {"PROVIDE_ERC20", probe_provide_erc20_fn, SWO_SUCCESS,
         APP_STATE_SIGNING_EIP712, APP_STATE_SIGNING_EIP712},
        {"PROVIDE_NFT", probe_provide_nft_fn, SWO_SUCCESS,
         APP_STATE_SIGNING_EIP712, APP_STATE_SIGNING_EIP712},
        {"GET_CHALLENGE", probe_get_challenge_fn, SWO_SUCCESS,
         APP_STATE_SIGNING_EIP712, APP_STATE_SIGNING_EIP712},
        {"GET_APP_CONFIG", probe_get_app_config_fn, SWO_SUCCESS,
         APP_STATE_SIGNING_EIP712, APP_STATE_SIGNING_EIP712},
    };
    for (size_t i = 0; i < sizeof(matrix) / sizeof(matrix[0]); i++) {
        probe_result r = run_v0_probe(matrix[i].name, matrix[i].fn);
        print_probe(&r);
        CHECK(r.sw == matrix[i].want_sw);
        CHECK(r.state_after_handler == matrix[i].want_state_handler);
        CHECK(r.state_final == matrix[i].want_state_final);
        bool state_kept = (r.state_final == APP_STATE_SIGNING_EIP712);
        bool ctx_touched = (r.diff_first >= 0) && (r.diff_first < 108) && (r.diff_last >= 44);
        bool is_asset_probe = (matrix[i].fn == probe_provide_erc20_fn) ||
                              (matrix[i].fn == probe_provide_nft_fn);
        // matrix invariant from the task: only the asset probes may leave a
        // live SIGNING_EIP712 review with bytes 44..107 modified
        CHECK(!(state_kept && ctx_touched) || is_asset_probe);
        if (is_asset_probe) {
            CHECK(r.diff_first >= 76);  // bip32 (0..44) + domainHash (44..76) intact
        } else if (r.state_after_handler == APP_STATE_SIGNING_EIP712) {
            CHECK(r.diff_first < 0);  // rejected probes never touch tmpCtx
        }
    }
    TEST_PASS("C v0 mid-review gate matrix");
}

// ===========================================================================
// D. v0 approve-after-clobber (the desync demonstration)
// ===========================================================================
static void test_d_approve_after_clobber(void) {
    TEST_BEGIN;
    const size_t offExtra = offsetof(transactionContext_t, extraInfo);
    reset_all();
    N_storage.dataAllowed = true;
    uint8_t apdu[96];
    size_t len;
    build_v0_apdu(apdu, &len, V0_D, V0_M);
    unsigned int flags = 0;
    CHECK(handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) len, &flags) == APDU_NO_RESPONSE);
    CHECK(g_rev.calls == 1);
    const review_rec_t *review = &g_rev.r[0];  // recorded BEFORE the probe
    uint8_t m_orig[32];
    memcpy(m_orig, tmpCtx.messageSigningContext712.messageHash, 32);
    CHECK(memcmp(m_orig, V0_M, 32) == 0);

    uint16_t sw = probe_provide_erc20_fn();
    CHECK(sw == SWO_SUCCESS);
    CHECK(appState == APP_STATE_SIGNING_EIP712);  // review still pending
    const uint8_t *m_prime = tmpCtx.messageSigningContext712.messageHash;
    CHECK(memcmp(m_prime, m_orig, 32) != 0);
    // expected clobber: messageHash[0] survives; [1..32) sits inside the
    // extraInfo[0] slot image: address @slot+0, "USDT\0…" @slot+20
    uint8_t want_prime[32];
    memset(want_prime, 0, sizeof(want_prime));
    want_prime[0] = m_orig[0];
    static const uint8_t USDT_ADDR[20] = {0xdA, 0xC1, 0x7F, 0x95, 0x8D, 0x2e, 0xe5,
                                          0x23, 0xa2, 0x20, 0x62, 0x06, 0x99, 0x45,
                                          0x97, 0xC1, 0x3D, 0x83, 0x1e, 0xc7};
    for (int i = 1; i < 32; i++) {
        size_t slot_off = (76 + i) - offExtra;  // byte offset inside extraInfo[0]
        if (slot_off < 20) {
            want_prime[i] = USDT_ADDR[slot_off];
        } else if (slot_off < 20 + 4) {
            want_prime[i] = (uint8_t) "USDT"[slot_off - 20];
        } else {
            want_prime[i] = 0;
        }
    }
    CHECK(offExtra + 32 - 76 < 20 + 51);  // all within the slot
    CHECK(memcmp(m_prime, want_prime, 32) == 0);
    printf("  D messageHash clobber: m'[0]=%02x kept, m'[1..20]=token.addr, "
           "m'[21..24]=\"USDT\", rest 0 (extraInfo @%zu)\n",
           m_prime[0], offExtra);
    // approve: the signed digest commits to m', NOT to the displayed m
    // (copy m' first: the approve flow resets tmpCtx)
    uint8_t m_prime_c[32];
    memcpy(m_prime_c, m_prime, 32);
    assert_approve_712(V0_D, m_prime_c, true);
    uint8_t want_orig[32];
    ref_digest(V0_D, m_orig, want_orig);
    CHECK(memcmp(g_sign_hash, want_orig, 32) != 0);  // signed != original
    // and the recorded review still displays the ORIGINAL message hash
    char hex[65], expect[70];
    upperhex(m_orig, 32, hex);
    snprintf(expect, sizeof(expect), "0x%s", hex);
    CHECK(strcmp(review->value[1], expect) == 0);
    printf("  D desync shown: signed keccak(0x1901‖d‖m') while review shows m\n");
    TEST_PASS("D1 approve-after-clobber signs different bytes than shown");
}

static void test_d_reject_policy(void) {
    TEST_BEGIN;
    reset_all();
    N_storage.dataAllowed = true;
    g_sig_policy_accept = false;  // REJECT_ALL
    uint8_t apdu[96];
    size_t len;
    build_v0_apdu(apdu, &len, V0_D, V0_M);
    unsigned int flags = 0;
    CHECK(handle_sign_eip712_message_v0(0x00, apdu, (uint8_t) len, &flags) == APDU_NO_RESPONSE);
    uint16_t sw = probe_provide_erc20_fn();
    CHECK(sw == SWO_INCORRECT_DATA);  // signature rejected
    // handler returns the error without resetting; the main loop tears down
    main_loop_error_replica();
    CHECK(appState == APP_STATE_IDLE);
    ui_typed_message_review_choice_v0(true);
    CHECK(g_sign_calls == 0);
    CHECK(g_sent.sw == SWO_CONDITIONS_NOT_SATISFIED);
    TEST_PASS("D2 rejected descriptor kills the pending review");
}

// ===========================================================================
// FINDING TEST 2 (real app bug): a custom struct field immediately following
// an EMPTY array is hashed WITHOUT its typeHash. The skip loop for size-0
// arrays in path_new_array_depth advances the path with path_advance(false)
// (do_typehash = false, path.c:637), so the descent into the next custom
// field creates the struct hash context but never feeds the struct's
// typeHash. For the message
//   S1 { int32 v; }   S0 { bool f0[][]; S1 f1; }   with f0 = [[]], v = 0x35
// the spec commits to
//   keccak(th_S0 ‖ keccak(keccak("")) ‖ keccak(th_S1‖word(0x35)))
// while the app computes
//   keccak(th_S0 ‖ keccak(keccak("")) ‖ keccak(word(0x35)))
// — th_S1 is never absorbed (verified: the capture contains no "S1(int32 v)"
// typestring). Signatures for messages whose custom-typed field follows an
// empty array will not verify against spec-compliant implementations.
// ===========================================================================
static void test_empty_array_then_custom_deviation(void) {
    TEST_BEGIN;
    const rfld s0f[2] = {
        {.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}}, .key = "f0"},
        {.type = R_CUSTOM, .custom = "S1", .key = "f1"},
    };
    const rfld s1f[1] = {{.type = R_INT, .size = 4, .key = "v"}};
    const rstruct structs[3] = {
        {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
        {.name = "S0", .fields = s0f, .nfields = 2},
        {.name = "S1", .fields = s1f, .nfields = 1},
    };
    const rschema sc = {.structs = structs, .nstructs = 3};
    static const uint8_t IV[1] = {0x35};
    for (int variant = 0; variant < 2; variant++) {
        reset_all();
        N_storage.verbose_eip712 = true;
        N_storage.dataAllowed = true;
        vpool_n = 0;
        vnode *dom = make_std_domain(&sc);
        vnode *msg = vstruct(ref_get_struct(&sc, "S0"), 2);
        vnode *o = varray(variant == 0 ? 1 : 0);  // [[]] vs []
        if (variant == 0) o->kids[0] = varray(0);
        msg->kids[0] = o;
        vnode *s1v = vstruct(ref_get_struct(&sc, "S1"), 1);
        s1v->kids[0] = vleaf(&s1f[0], IV, 1);
        msg->kids[1] = s1v;
        uint8_t d_spec[32], m_spec[32];
        uint16_t sw = drive_full_flow(&sc, DOMAIN_STRUCT_NAME, dom, "S0", msg, d_spec, m_spec,
                                      true);
        CHECK(sw == APDU_NO_RESPONSE);
        // the app does NOT commit to the spec digest
        CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m_spec, 32) != 0);
        // decoded app construction: keccak(th_S0 ‖ arrHash ‖ keccak(word))
        // with arrHash = keccak(keccak("")) for [[]], keccak("") for []
        uint8_t th_s0[32], e[32], arrh[32], w[32], app_m[32];
        ref_typehash(&sc, "S0", th_s0);
        keccak256_oneshot((const uint8_t *) "", 0, e);
        memset(w, 0, 32);
        w[31] = 0x35;
        keccak256_ctx c;
        if (variant == 0) {
            keccak256_init(&c);
            keccak256_update(&c, e, 32);
            keccak256_final(&c, arrh);  // keccak(keccak(""))
        } else {
            memcpy(arrh, e, 32);
        }
        keccak256_init(&c);
        keccak256_update(&c, w, 32);
        keccak256_final(&c, app_m);  // keccak(word) — no typeHash
        keccak256_init(&c);
        keccak256_update(&c, th_s0, 32);
        keccak256_update(&c, arrh, 32);
        keccak256_update(&c, app_m, 32);
        keccak256_final(&c, app_m);
        CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, app_m, 32) == 0);
        printf("  FINDING2 variant %s: app commits to bare keccak(word) for the post-empty "
               "custom field\n",
               variant == 0 ? "[[]]" : "[]");
    }
    TEST_PASS("FINDING2 custom field after empty array loses its typeHash");
}

// ===========================================================================
// Shared schemas (Mail example + small variants for the filtering tests)
// ===========================================================================
static const rfld PERSON_F[] = {
    {.type = R_STRING, .key = "name"},
    {.type = R_ADDRESS, .key = "wallet"},
};
static const rfld MAIL_F[] = {
    {.type = R_CUSTOM, .custom = "Person", .key = "from"},
    {.type = R_CUSTOM, .custom = "Person", .key = "to"},
    {.type = R_STRING, .key = "contents"},
};
static const rstruct MAIL_STRUCTS[] = {
    {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
    {.name = "Person", .fields = PERSON_F, .nfields = 2},
    {.name = "Mail", .fields = MAIL_F, .nfields = 3},
};
static const rschema MAIL_SCHEMA = {.structs = MAIL_STRUCTS, .nstructs = 3};

static const uint8_t COW_WALLET[20] = {0xCD, 0x2a, 0x3d, 0x9F, 0x93, 0x8E, 0x13,
                                       0xCD, 0x94, 0x7E, 0xc0, 0x5A, 0xbC, 0x7F,
                                       0xE7, 0x34, 0xDf, 0x8D, 0xD8, 0x26};
static const uint8_t BOB_WALLET[20] = {0xbB, 0xBb, 0xBB, 0xbB, 0xBB, 0xbb, 0xBb,
                                       0xbB, 0xbB, 0xBb, 0xbB, 0xBB, 0xBb, 0xBB,
                                       0xBb, 0xBB, 0xbb, 0xBB, 0xbB, 0xbB};

static vnode *make_person(const rschema *sc, const uint8_t *name, int name_len,
                          const uint8_t wallet[20]) {
    vnode *p = vstruct(ref_get_struct(sc, "Person"), 2);
    p->kids[0] = vleaf(&PERSON_F[0], name, name_len);
    p->kids[1] = vleaf(&PERSON_F[1], wallet, 20);
    return p;
}

static vnode *make_mail_message(const rschema *sc, const uint8_t *contents, int clen) {
    vnode *m = vstruct(ref_get_struct(sc, "Mail"), 3);
    m->kids[0] = make_person(sc, (const uint8_t *) "Cow", 3, COW_WALLET);
    m->kids[1] = make_person(sc, (const uint8_t *) "Bob", 3, BOB_WALLET);
    m->kids[2] = vleaf(&MAIL_F[2], contents, clen);
    return m;
}

static const uint8_t CONTENTS[] = "Hello, Bob";

// simple schema for the filtering tests
static const rfld MSG_F[] = {
    {.type = R_STRING, .key = "title"},
    {.type = R_UINT, .size = 32, .key = "amount"},
};
static const rfld MSG2_F[] = {
    {.type = R_STRING, .key = "title"},
    {.type = R_UINT, .size = 32, .narr = 1, .arr = {{.dyn = 1}}, .key = "votes"},
};
static const rfld MSG2B_F[] = {
    {.type = R_UINT, .size = 32, .narr = 1, .arr = {{.dyn = 1}}, .key = "votes"},
    {.type = R_STRING, .key = "title"},
};
static const rfld MSG3_F[] = {
    {.type = R_UINT, .size = 32, .narr = 1, .arr = {{.dyn = 1}}, .key = "emptylist"},
    {.type = R_STRING, .key = "note"},
};
static const rstruct FILT_STRUCTS[] = {
    {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
    {.name = "Msg", .fields = MSG_F, .nfields = 2},
    {.name = "Msg2", .fields = MSG2_F, .nfields = 2},
    {.name = "Msg2b", .fields = MSG2B_F, .nfields = 2},
    {.name = "Msg3", .fields = MSG3_F, .nfields = 2},
};
static const rschema FILT_SCHEMA = {.structs = FILT_STRUCTS, .nstructs = 5};

// ===========================================================================
// E. Full flow, BASIC verbose (wallet)
// ===========================================================================
static void test_e_full_verbose(void) {
    TEST_BEGIN;
    reset_all();
    N_storage.verbose_eip712 = true;
    N_storage.dataAllowed = true;
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    vnode *mail = make_mail_message(&MAIL_SCHEMA, CONTENTS, sizeof(CONTENTS) - 1);
    uint8_t d[32], m[32];
    uint16_t sw = drive_full_flow(&MAIL_SCHEMA, DOMAIN_STRUCT_NAME, dom, "Mail", mail, d, m, true);
    CHECK(sw == APDU_NO_RESPONSE);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    // tmpCtx hashes == reference
    CHECK(memcmp(tmpCtx.messageSigningContext712.domainHash, d, 32) == 0);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
    // the reference hashes are the externally validated Mail vector
    uint8_t want_ds[32], want_ms[32];
    hex2bin("f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f", want_ds, 32);
    hex2bin("4d851a44274df33c426b243fc12b4413218a50a42daa235d435455b8f22597b1", want_ms, 32);
    CHECK(memcmp(d, want_ds, 32) == 0);
    CHECK(memcmp(m, want_ms, 32) == 0);
    // the app committed the externally validated hashes
    CHECK(memcmp(tmpCtx.messageSigningContext712.domainHash, want_ds, 32) == 0);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, want_ms, 32) == 0);
    // final review pairs (complete accumulated list)
    const review_rec_t *r = rev_last();
    CHECK(r != NULL);
    typedef struct {
        const char *item;
        const char *value;
    } wp_t;
    wp_t want_pairs[11];
    char contract_str[43], cow_str[43], bob_str[43];
    getEthDisplayableAddress(DOM_CONTRACT, contract_str, sizeof(contract_str), 1);
    getEthDisplayableAddress(COW_WALLET, cow_str, sizeof(cow_str), 1);
    getEthDisplayableAddress(BOB_WALLET, bob_str, sizeof(bob_str), 1);
    want_pairs[0] = (wp_t){"Review struct", "EIP712Domain"};
    want_pairs[1] = (wp_t){"name", "Ether Mail"};
    want_pairs[2] = (wp_t){"version", "1"};
    want_pairs[3] = (wp_t){"chainId", "1"};
    want_pairs[4] = (wp_t){"verifyingContract", contract_str};
    want_pairs[5] = (wp_t){"Review struct", "Mail"};
    want_pairs[6] = (wp_t){"name", "Cow"};
    want_pairs[7] = (wp_t){"wallet", cow_str};
    want_pairs[8] = (wp_t){"name", "Bob"};
    want_pairs[9] = (wp_t){"wallet", bob_str};
    want_pairs[10] = (wp_t){"contents", "Hello, Bob"};
    CHECK(r->nbPairs == 11);
    for (int i = 0; i < 11 && i < r->nbPairs; i++) {
        CHECK(strcmp(r->item[i], want_pairs[i].item) == 0);
        CHECK(strcmp(r->value[i], want_pairs[i].value) == 0);
    }
    assert_approve_712(d, m, false);
    TEST_PASS("E full flow BASIC verbose (display == signed)");
}

// ===========================================================================
// F. BASIC non-verbose (wallet) + blind-sign gate
// ===========================================================================
static void test_f_basic_nonverbose(void) {
    TEST_BEGIN;
    reset_all();
    N_storage.verbose_eip712 = false;
    N_storage.dataAllowed = true;
    N_storage.displayHash = true;
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    vnode *mail = make_mail_message(&MAIL_SCHEMA, CONTENTS, sizeof(CONTENTS) - 1);
    uint8_t d[32], m[32];
    uint16_t sw = drive_full_flow(&MAIL_SCHEMA, DOMAIN_STRUCT_NAME, dom, "Mail", mail, d, m, true);
    CHECK(sw == APDU_NO_RESPONSE);
    // WALLET behavior (documented): BASIC shows every field regardless of
    // verbose_eip712 (ui_logic.c:136-138); the Nano-only hash review is
    // replaced on wallet by the displayHash pairs.
    const review_rec_t *r = rev_last();
    CHECK(r != NULL);
    CHECK(r->nbPairs == 13);  // 11 message pairs + 2 hash pairs
    CHECK(strcmp(r->item[11], "Domain hash") == 0);
    CHECK(strcmp(r->item[12], "Message hash") == 0);
    char hex[65], expect[70];
    upperhex(d, 32, hex);
    snprintf(expect, sizeof(expect), "0x%s", hex);
    CHECK(strcmp(r->value[11], expect) == 0);
    upperhex(m, 32, hex);
    snprintf(expect, sizeof(expect), "0x%s", hex);
    CHECK(strcmp(r->value[12], expect) == 0);
    assert_approve_712(d, m, false);
    TEST_PASS("F1 BASIC non-verbose wallet (fields + displayHash pairs)");
}

static void test_f_blind_gate(void) {
    TEST_BEGIN;
    reset_all();
    N_storage.verbose_eip712 = false;
    N_storage.dataAllowed = false;
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    vnode *mail = make_mail_message(&MAIL_SCHEMA, CONTENTS, sizeof(CONTENTS) - 1);
    last_sw = SWO_SUCCESS;
    drive_defs(&MAIL_SCHEMA);
    CHECK(last_sw == SWO_SUCCESS);  // definitions are not gated
    last_sw = normalize_sw(impl_name(DOMAIN_STRUCT_NAME));
    // first redraw hits the blind-sign gate (ui_logic.c:300-306):
    // error + go_home_on_failure=false (no ui_idle), flow torn down
    CHECK(last_sw == SWO_INCORRECT_DATA);
    CHECK(g_ui_blind_err_calls == 1);
    CHECK(g_rev.calls == 0);
    CHECK(appState == APP_STATE_IDLE);
    CHECK(eip712_context == NULL);
    CHECK(g_ui_idle_calls == 0);  // go_home_on_failure was cleared
    CHECK(g_sign_calls == 0);
    (void) mail;
    (void) dom;
    TEST_PASS("F2 blind-sign gate (verbose=false, dataAllowed=false)");
}

// ===========================================================================
// G. FULL filtering mode
// ===========================================================================
// drive defs + domain impl (hidden fields) + ACTIVATE; returns sw
static uint16_t drive_to_full_mode(const rschema *sc, const vnode *dom) {
    last_sw = SWO_SUCCESS;
    drive_defs(sc);
    if (last_sw == SWO_SUCCESS) last_sw = normalize_sw(impl_name(DOMAIN_STRUCT_NAME));
    if (last_sw == SWO_SUCCESS) {
        stream_struct_fields(sc, ref_get_struct(sc, DOMAIN_STRUCT_NAME), dom);
    }
    if (last_sw != SWO_SUCCESS) return last_sw;
    g_flags_dummy = 0;
    last_sw = handle_eip712_filtering(0x00, 0x00 /*P2_FILT_ACTIVATE*/, NULL, 0, &g_flags_dummy);
    return last_sw;
}

static uint16_t filt_message_info(const char *name, uint8_t filters_count) {
    uint8_t pl[64];
    size_t nl = strlen(name);
    size_t off = 0;
    pl[off++] = (uint8_t) nl;
    memcpy(pl + off, name, nl);
    off += nl;
    pl[off++] = filters_count;
    pl[off++] = 2;  // sig_len (any bytes; PKI stubbed)
    pl[off++] = 0x30;
    pl[off++] = 0x31;
    g_flags_dummy = 0;
    return handle_eip712_filtering(0x00, 0x0F /*P2_FILT_MESSAGE_INFO*/, pl, (uint8_t) off,
                                   &g_flags_dummy);
}

static uint16_t filt_raw_field(const char *label, bool discarded) {
    uint8_t pl[64];
    size_t nl = strlen(label);
    size_t off = 0;
    pl[off++] = (uint8_t) nl;
    memcpy(pl + off, label, nl);
    off += nl;
    pl[off++] = 2;
    pl[off++] = 0x30;
    pl[off++] = 0x31;
    g_flags_dummy = 0;
    return handle_eip712_filtering(discarded ? 0x01 /*P1_DISCARDED*/ : 0x00,
                                   0xFF /*P2_FILT_RAW_FIELD*/, pl, (uint8_t) off, &g_flags_dummy);
}

static uint16_t filt_discarded_path(const char *path) {
    uint8_t pl[64];
    size_t nl = strlen(path);
    size_t off = 0;
    pl[off++] = (uint8_t) nl;
    memcpy(pl + off, path, nl);
    off += nl;
    g_flags_dummy = 0;
    return handle_eip712_filtering(0x00, 0x01 /*P2_FILT_DISCARDED_PATH*/, pl, (uint8_t) off,
                                   &g_flags_dummy);
}

static uint16_t do_sign(void) {
    uint8_t path[32];
    size_t pl = build_path_apdu(path);
    g_flags_dummy = 0;
    return handle_eip712_sign(path, (uint8_t) pl, &g_flags_dummy);
}

static void test_g_full_happy(void) {
    TEST_BEGIN;
    reset_all();
    N_storage.verbose_eip712 = false;
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    vnode *mail = make_mail_message(&MAIL_SCHEMA, CONTENTS, sizeof(CONTENTS) - 1);
    uint16_t sw = drive_to_full_mode(&MAIL_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    CHECK(ui_712_get_filtering_mode() == EIP712_FILTERING_FULL);
    CHECK(struct_state == DEFINED);
    // message info BEFORE the message root starts (the only order the code
    // allows: filtering.c:202 + :209)
    sw = filt_message_info("Dapp", 5);
    CHECK(sw == APDU_NO_RESPONSE);  // "Contract" pair shown, async
    last_sw = normalize_sw(impl_name("Mail"));
    CHECK(last_sw == SWO_SUCCESS);
    // per leaf: raw filter (label) then the value
    static const struct {
        const char *label;
        const char *path_key;  // for reference only
    } seq[5] = {
        {"Sender", "from.name"},      {"Sender wallet", "from.wallet"},
        {"Recipient", "to.name"},     {"Recipient wallet", "to.wallet"},
        {"Text", "contents"},
    };
    const vnode *leaves[5] = {mail->kids[0]->kids[0], mail->kids[0]->kids[1],
                              mail->kids[1]->kids[0], mail->kids[1]->kids[1],
                              mail->kids[2]};
    (void) seq;
    static const char *labels[5] = {"Sender", "Sender wallet", "Recipient",
                                    "Recipient wallet", "Text"};
    last_sw = SWO_SUCCESS;
    for (int i = 0; i < 5 && last_sw == SWO_SUCCESS; i++) {
        last_sw = filt_raw_field(labels[i], false);
        if (last_sw == SWO_SUCCESS) last_sw = impl_leaf(leaves[i]->raw, leaves[i]->raw_len);
    }
    CHECK(last_sw == SWO_SUCCESS);
    sw = do_sign();
    CHECK(sw == APDU_NO_RESPONSE);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    // digest == reference
    uint8_t d[32], m[32];
    ref_hash_struct(&MAIL_SCHEMA, DOMAIN_STRUCT_NAME, dom, d);
    ref_hash_struct(&MAIL_SCHEMA, "Mail", mail, m);
    CHECK(memcmp(tmpCtx.messageSigningContext712.domainHash, d, 32) == 0);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
    // displayed labels == filter labels. NOTE: the domain traversal ran in
    // BASIC mode (ACTIVATE only comes after it), so the domain struct review +
    // domain fields are in the accumulated pairs too (ui_logic.c:136-138),
    // followed by "Contract" and the five filtered labels.
    const review_rec_t *r = rev_last();
    CHECK(r != NULL);
    char contract_str[43], cow_str[43], bob_str[43];
    getEthDisplayableAddress(DOM_CONTRACT, contract_str, sizeof(contract_str), 1);
    getEthDisplayableAddress(COW_WALLET, cow_str, sizeof(cow_str), 1);
    getEthDisplayableAddress(BOB_WALLET, bob_str, sizeof(bob_str), 1);
    CHECK(r->nbPairs == 11);
    CHECK(strcmp(r->item[0], "Review struct") == 0);
    CHECK(strcmp(r->value[0], "EIP712Domain") == 0);
    CHECK(strcmp(r->item[1], "name") == 0);
    CHECK(strcmp(r->value[1], "Ether Mail") == 0);
    CHECK(strcmp(r->item[2], "version") == 0);
    CHECK(strcmp(r->value[2], "1") == 0);
    CHECK(strcmp(r->item[3], "chainId") == 0);
    CHECK(strcmp(r->value[3], "1") == 0);
    CHECK(strcmp(r->item[4], "verifyingContract") == 0);
    CHECK(strcmp(r->value[4], contract_str) == 0);
    CHECK(strcmp(r->item[5], "Contract") == 0);
    CHECK(strcmp(r->value[5], "Dapp") == 0);
    for (int i = 0; i < 5; i++) {
        CHECK(strcmp(r->item[6 + i], labels[i]) == 0);
    }
    CHECK(strcmp(r->value[6], "Cow") == 0);
    CHECK(strcmp(r->value[7], cow_str) == 0);
    CHECK(strcmp(r->value[8], "Bob") == 0);
    CHECK(strcmp(r->value[9], bob_str) == 0);
    CHECK(strcmp(r->value[10], "Hello, Bob") == 0);
    assert_approve_712(d, m, false);
    TEST_PASS("G FULL filtering happy path (labels shown, digest == reference)");
}

static void test_g_struct_lock(void) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    uint16_t sw = drive_to_full_mode(&MAIL_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    CHECK(struct_state == DEFINED);
    // a further STRUCT_DEF is rejected and tears the flow down
    sw = handle_eip712_struct_def(0x00, (const uint8_t *) "Y", 1);
    CHECK(sw == SWO_PARAMETER_ERROR_NO_INFO);
    CHECK(appState == APP_STATE_IDLE);
    CHECK(eip712_context == NULL);
    TEST_PASS("G0b struct system locked after ACTIVATE");
}

static void test_g1_unregistered_hidden(void) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    static const uint8_t TITLE[] = "my title";
    static const uint8_t AMOUNT[4] = {0x00, 0x00, 0x10, 0x00};
    vnode *dom = make_std_domain(&FILT_SCHEMA);
    const rstruct *msg_st = ref_get_struct(&FILT_SCHEMA, "Msg");
    vnode *msg = vstruct(msg_st, 2);
    msg->kids[0] = vleaf(&MSG_F[0], TITLE, sizeof(TITLE) - 1);
    msg->kids[1] = vleaf(&MSG_F[1], AMOUNT, sizeof(AMOUNT));
    uint16_t sw = drive_to_full_mode(&FILT_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 1);  // only ONE filter planned
    CHECK(sw == APDU_NO_RESPONSE);
    last_sw = normalize_sw(impl_name("Msg"));
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Title", false);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(TITLE, sizeof(TITLE) - 1);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(AMOUNT, sizeof(AMOUNT));  // unregistered: hashed, hidden
    CHECK(last_sw == SWO_SUCCESS);
    sw = do_sign();
    CHECK(sw == APDU_NO_RESPONSE);  // sign SUCCEEDS with the field hidden
    uint8_t d[32], m[32];
    ref_hash_struct(&FILT_SCHEMA, DOMAIN_STRUCT_NAME, dom, d);
    ref_hash_struct(&FILT_SCHEMA, "Msg", msg, m);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
    const review_rec_t *r = rev_last();
    CHECK(r != NULL);
    CHECK(rev_find(r, "Title", 0) >= 0);
    CHECK(rev_find(r, "amount", 0) < 0);  // hidden by design (FULL mode)
    assert_approve_712(d, m, false);
    printf("  G1: unregistered field hashed but hidden in FULL mode (by design)\n");
    TEST_PASS("G1 unregistered field hidden, digest still commits");
}

static void test_g2_array_occurrence_without_filter(void) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    static const uint8_t TITLE[] = "t";
    static const uint8_t V1[1] = {0x01}, V2[1] = {0x02};
    vnode *dom = make_std_domain(&FILT_SCHEMA);
    const rstruct *msg_st = ref_get_struct(&FILT_SCHEMA, "Msg2");
    vnode *msg = vstruct(msg_st, 2);
    msg->kids[0] = vleaf(&MSG2_F[0], TITLE, 1);
    vnode *votes = varray(2);
    votes->kids[0] = vleaf(&MSG2_F[1], V1, 1);
    votes->kids[1] = vleaf(&MSG2_F[1], V2, 1);
    msg->kids[1] = votes;
    uint16_t sw = drive_to_full_mode(&FILT_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 2);
    CHECK(sw == APDU_NO_RESPONSE);
    last_sw = normalize_sw(impl_name("Msg2"));
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Title", false);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(TITLE, 1);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_array(2);  // votes[0..1]
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Vote", false);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(V1, 1);  // first occurrence: shown + hashed
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(V2, 1);  // second occurrence WITHOUT a fresh filter
    CHECK(last_sw == SWO_SUCCESS);  // accepted by the parser...
    bool broken_after_stream = ui_712_filtering_broken();
    sw = do_sign();
    // REAL BEHAVIOR (finding, see README/report): the guard at
    // ui_logic.c:171-195 computes the current path CRC from an UNINITIALIZED
    // path_crc (the filter path is seeded to 0 at commands_712.c:199, the
    // check path is not), so it can never match: the second, unfiltered array
    // element is hashed but hidden, filtering_broken is never set, and
    // handle_eip712_sign SUCCEEDS. The review shows only votes[0] ('1') while
    // the signed digest also commits to the hidden votes[1] ('2').
    // NOTE: against a PATCHED tree (fix.patch) the sign is instead refused and
    // the flow is torn down, so the assertions below flip to FAIL — they are
    // written crash-safe so one source documents both behaviors.
    CHECK(!broken_after_stream);         // never set (guard vacuous)
    CHECK(sw == APDU_NO_RESPONSE);       // sign SUCCEEDS
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    uint8_t d2[32], m2[32];
    ref_hash_struct(&FILT_SCHEMA, DOMAIN_STRUCT_NAME, dom, d2);
    ref_hash_struct(&FILT_SCHEMA, "Msg2", msg, m2);
    // digest commits to BOTH elements, including the hidden one
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m2, 32) == 0);
    const review_rec_t *rr = rev_last();
    int vote_idx = (rr != NULL) ? rev_find(rr, "Vote", 0) : -1;
    CHECK(rr != NULL);
    CHECK(vote_idx >= 0);
    CHECK(vote_idx >= 0 && strcmp(rr->value[vote_idx], "1") == 0);  // only votes[0]
    // mechanism demonstration, at the exact path position of votes[1]:
    // filtering_compute_current_path_crc (filtering.c:1306) is provably
    // seed-dependent — with a 0 seed (what the filter registration uses,
    // commands_712.c:199) it yields the REGISTERED crc; with a garbage seed
    // (what ui_712_check_field_filtering passes via its uninitialized local,
    // ui_logic.c:172) it yields a different value, so the registered crc can
    // never match and the guard can never fire.
    reset_all();
    g_rng_state = 0x712F5EED1234ULL;
    vpool_n = 0;
    dom = make_std_domain(&FILT_SCHEMA);
    msg_st = ref_get_struct(&FILT_SCHEMA, "Msg2");
    msg = vstruct(msg_st, 2);
    msg->kids[0] = vleaf(&MSG2_F[0], TITLE, 1);
    votes = varray(2);
    votes->kids[0] = vleaf(&MSG2_F[1], V1, 1);
    votes->kids[1] = vleaf(&MSG2_F[1], V2, 1);
    msg->kids[1] = votes;
    sw = drive_to_full_mode(&FILT_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 2);
    CHECK(sw == APDU_NO_RESPONSE);
    last_sw = normalize_sw(impl_name("Msg2"));
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Title", false);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(TITLE, 1);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_array(2);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Vote", false);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(V1, 1);
    CHECK(last_sw == SWO_SUCCESS);
    // path is now at the votes[1] element — exactly where the guard's check runs
    uint32_t crc_zero = 0;
    CHECK(filtering_compute_current_path_crc(&crc_zero));
    uint32_t crc_garbage = 0xDEADBEEF;
    CHECK(filtering_compute_current_path_crc(&crc_garbage));
    CHECK(crc_zero != crc_garbage);  // seed-dependence proven
    printf("  G2 FINDING: guard vacuous — check-time crc is seed-dependent "
           "(0-seed=%08x, garbage-seed=%08x); uninitialized local at "
           "ui_logic.c:172 makes it never match -> hidden element signed\n",
           crc_zero, crc_garbage);
    CHECK(appState == APP_STATE_SIGNING_EIP712 || appState == APP_STATE_PREPARING_EIP712);
    TEST_PASS("G2 array occurrence without fresh filter (vacuous guard)");
}

static void test_g3_filter_mid_field(void) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    vnode *dom = make_std_domain(&FILT_SCHEMA);
    uint16_t sw = drive_to_full_mode(&FILT_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 1);
    CHECK(sw == APDU_NO_RESPONSE);
    last_sw = normalize_sw(impl_name("Msg"));
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Title", false);
    CHECK(last_sw == SWO_SUCCESS);
    // start the title value with a PARTIAL chunk pending
    static const uint8_t first_chunk[5] = {0x00, 0x06, 'f', 'o', 'o'};
    g_flags_dummy = 0;
    last_sw = handle_eip712_struct_impl(0xFF /*P1_PARTIAL*/, 0xFF, first_chunk,
                                        sizeof(first_chunk), &g_flags_dummy);
    CHECK(last_sw == APDU_NO_RESPONSE);  // 3 of 6 bytes received
    // a filter APDU mid-field must be rejected
    sw = filt_raw_field("Other", false);
    CHECK(sw == SWO_COMMAND_NOT_ALLOWED);
    CHECK(appState == APP_STATE_IDLE);  // apdu_reply tore the flow down
    CHECK(g_sign_calls == 0);
    TEST_PASS("G3 filter APDU mid-field rejected + reset");
}

static void test_g4_array_filter_uninstantiated(void) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    vnode *dom = make_std_domain(&FILT_SCHEMA);
    uint16_t sw = drive_to_full_mode(&FILT_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 2);
    CHECK(sw == APDU_NO_RESPONSE);
    last_sw = normalize_sw(impl_name("Msg2b"));  // votes (array) is the FIRST field
    CHECK(last_sw == SWO_SUCCESS);
    // filter for the array field before any P2_IMPL_ARRAY instantiation
    sw = filt_raw_field("Vote", false);
    CHECK(sw == SWO_INCORRECT_DATA);
    CHECK(appState == APP_STATE_IDLE);
    CHECK(g_sign_calls == 0);
    TEST_PASS("G4 array filter before instantiation rejected");
}

static void test_g5_empty_array_discarded(void) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    static const uint8_t NOTE[] = "hi";
    vnode *dom = make_std_domain(&FILT_SCHEMA);
    const rstruct *msg_st = ref_get_struct(&FILT_SCHEMA, "Msg3");
    vnode *msg = vstruct(msg_st, 2);
    msg->kids[0] = varray(0);  // empty uint256[]
    msg->kids[1] = vleaf(&MSG3_F[1], NOTE, 2);
    uint16_t sw = drive_to_full_mode(&FILT_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 2);
    CHECK(sw == APDU_NO_RESPONSE);
    last_sw = normalize_sw(impl_name("Msg3"));
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_array(0);  // empty array
    CHECK(last_sw == SWO_SUCCESS);
    // declare the discarded path, then the discarded filter for it
    sw = filt_discarded_path("emptylist.[]");
    CHECK(sw == SWO_SUCCESS);
    sw = filt_raw_field("Empties", true);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_raw_field("Note", false);
    CHECK(sw == SWO_SUCCESS);
    last_sw = impl_leaf(NOTE, 2);
    CHECK(last_sw == SWO_SUCCESS);
    sw = do_sign();
    CHECK(sw == APDU_NO_RESPONSE);
    uint8_t d[32], m[32];
    ref_hash_struct(&FILT_SCHEMA, DOMAIN_STRUCT_NAME, dom, d);
    ref_hash_struct(&FILT_SCHEMA, "Msg3", msg, m);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
    // the empty array contributed keccak256("") exactly as the reference says
    const review_rec_t *r = rev_last();
    CHECK(rev_find(r, "Note", 0) >= 0);
    CHECK(rev_find(r, "Empties", 0) < 0);  // discarded path is not shown
    assert_approve_712(d, m, false);
    TEST_PASS("G5 empty array + discarded path, digest == reference");
}

static void test_g6_message_info_ordering(void) {
    TEST_BEGIN;
    // (a) before the domain is complete (in FULL mode — in BASIC the filter
    // APDU is a silent no-op, commands_712.c:205-207)
    reset_all();
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    last_sw = SWO_SUCCESS;
    drive_defs(&MAIL_SCHEMA);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = normalize_sw(impl_name(DOMAIN_STRUCT_NAME));
    CHECK(last_sw == SWO_SUCCESS);
    // stream only the first two domain fields
    const rstruct *dst = ref_get_struct(&MAIL_SCHEMA, DOMAIN_STRUCT_NAME);
    stream_field(&MAIL_SCHEMA, &dst->fields[0], dom->kids[0]);
    CHECK(last_sw == SWO_SUCCESS);
    stream_field(&MAIL_SCHEMA, &dst->fields[1], dom->kids[1]);
    CHECK(last_sw == SWO_SUCCESS);
    g_flags_dummy = 0;
    last_sw = handle_eip712_filtering(0x00, 0x00 /*P2_FILT_ACTIVATE*/, NULL, 0,
                                      &g_flags_dummy);
    CHECK(last_sw == SWO_SUCCESS);
    uint16_t sw = filt_message_info("Dapp", 1);
    CHECK(sw == SWO_COMMAND_NOT_ALLOWED);  // domainHash still zero
    CHECK(appState == APP_STATE_IDLE);

    // (b) after the message root has started
    reset_all();
    vpool_n = 0;
    dom = make_std_domain(&MAIL_SCHEMA);
    sw = drive_to_full_mode(&MAIL_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    last_sw = normalize_sw(impl_name("Mail"));
    CHECK(last_sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 1);
    CHECK(sw == SWO_COMMAND_NOT_ALLOWED);  // root is now MESSAGE
    CHECK(appState == APP_STATE_IDLE);
    TEST_PASS("G6 message_info ordering constraints");
}

// ===========================================================================
// G7. post-sign probes (FULL mode flow, final review on screen)
// ===========================================================================
static void run_g7_probe(const char *name, probe_fn fn, uint16_t want_sw, bool want_reset) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    static const uint8_t TITLE[] = "x";
    vnode *dom = make_std_domain(&FILT_SCHEMA);
    const rstruct *msg_st = ref_get_struct(&FILT_SCHEMA, "Msg");
    vnode *msg = vstruct(msg_st, 2);
    static const uint8_t AMOUNT[1] = {0x07};
    msg->kids[0] = vleaf(&MSG_F[0], TITLE, 1);
    msg->kids[1] = vleaf(&MSG_F[1], AMOUNT, 1);
    uint16_t sw = drive_to_full_mode(&FILT_SCHEMA, dom);
    CHECK(sw == SWO_SUCCESS);
    sw = filt_message_info("Dapp", 2);
    CHECK(sw == APDU_NO_RESPONSE);
    last_sw = normalize_sw(impl_name("Msg"));
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Title", false);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(TITLE, 1);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = filt_raw_field("Amount", false);
    CHECK(last_sw == SWO_SUCCESS);
    last_sw = impl_leaf(AMOUNT, 1);
    CHECK(last_sw == SWO_SUCCESS);
    sw = do_sign();
    CHECK(sw == APDU_NO_RESPONSE);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    int reviews_before = g_rev.calls;
    (void) reviews_before;
    uint16_t psw = fn();
    CHECK(psw == want_sw);
    if (want_reset) {
        CHECK(appState == APP_STATE_IDLE);
    }
    // no probe may produce a signature
    ui_typed_message_review_choice(true);
    CHECK(g_sign_calls == 0);
    printf("    G7 probe %-22s sw=0x%04x appState=%u\n", name, psw, appState);
    TEST_PASS(name);
}

static uint16_t g7_struct_def(void) {
    return handle_eip712_struct_def(0x00, (const uint8_t *) "Y", 1);
}
static uint16_t g7_struct_impl_field(void) {
    static const uint8_t chunk[4] = {0x00, 0x02, 'h', 'i'};
    g_flags_dummy = 0;
    return handle_eip712_struct_impl(0x00, 0xFF, chunk, sizeof(chunk), &g_flags_dummy);
}
static uint16_t g7_filt_raw(void) {
    return filt_raw_field("Late", false);
}
static uint16_t g7_sign_replay(void) {
    return do_sign();
}

static void test_g7_post_sign_probes(void) {
    run_g7_probe("G7a STRUCT_DEF", g7_struct_def, SWO_PARAMETER_ERROR_NO_INFO, true);
    run_g7_probe("G7b STRUCT_IMPL FIELD", g7_struct_impl_field, SWO_INCORRECT_DATA, true);
    run_g7_probe("G7c FILT RAW_FIELD", g7_filt_raw, SWO_INCORRECT_DATA, true);
    run_g7_probe("G7d SIGN replay", g7_sign_replay, SWO_COMMAND_NOT_ALLOWED, true);
}

static void test_g8_sign_replay(void) {
    TEST_BEGIN;
    reset_all();
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    vnode *mail = make_mail_message(&MAIL_SCHEMA, CONTENTS, sizeof(CONTENTS) - 1);
    uint8_t d[32], m[32];
    uint16_t sw = drive_full_flow(&MAIL_SCHEMA, DOMAIN_STRUCT_NAME, dom, "Mail", mail, d, m,
                                  true);
    CHECK(sw == APDU_NO_RESPONSE);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    // replayed sign while the review is on screen
    sw = do_sign();
    CHECK(sw == SWO_COMMAND_NOT_ALLOWED);  // eip712_sign_claim() is single-use
    CHECK(appState == APP_STATE_IDLE);     // apdu_reply tore the flow down
    ui_typed_message_review_choice(true);
    CHECK(g_sign_calls == 0);
    CHECK(g_sent.sw == SWO_CONDITIONS_NOT_SATISFIED);
    TEST_PASS("G8 sign replay while review on screen");
}

// ===========================================================================
// H. Mid-review gate matrix for the FULL final review (BASIC verbose flow)
// ===========================================================================
// run the E flow up to the final review, then run fn; diff tmpCtx[0..128)
static probe_result run_h_probe(const char *name, probe_fn fn) {
    probe_result res = {.name = name, .diff_first = -1, .diff_last = -1};
    reset_all();
    N_storage.verbose_eip712 = true;
    N_storage.dataAllowed = true;
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    vnode *mail = make_mail_message(&MAIL_SCHEMA, CONTENTS, sizeof(CONTENTS) - 1);
    uint8_t d[32], m[32];
    uint16_t sw = drive_full_flow(&MAIL_SCHEMA, DOMAIN_STRUCT_NAME, dom, "Mail", mail, d, m,
                                  true);
    CHECK(sw == APDU_NO_RESPONSE);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    uint8_t snap[128];
    memcpy(snap, &tmpCtx, sizeof(snap));
    res.sw = fn();
    res.state_after_handler = appState;
    for (int i = 0; i < 128; i++) {
        if (((const uint8_t *) &tmpCtx)[i] != snap[i]) {
            if (res.diff_first < 0) res.diff_first = i;
            res.diff_last = i;
        }
    }
    if ((res.sw != SWO_SUCCESS) && (res.sw != APDU_NO_RESPONSE) &&
        (res.sw != SWO_COMMAND_CODE_NOT_SUPPORTED)) {
        main_loop_error_replica();
    }
    res.state_final = appState;
    return res;
}

static void test_h_gate_matrix(void) {
    TEST_BEGIN;
    struct {
        const char *name;
        probe_fn fn;
        uint16_t want_sw;
        uint8_t want_state_handler;
        uint8_t want_state_final;
    } matrix[] = {
        {"GET_PUBLIC_KEY", probe_get_public_key_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_SIGNING_EIP712, APP_STATE_IDLE},
        {"SIGN_PERSONAL", probe_sign_personal_fn, SWO_COMMAND_NOT_ALLOWED,
         APP_STATE_SIGNING_EIP712, APP_STATE_IDLE},
        {"STRUCT_DEF", g7_struct_def, SWO_PARAMETER_ERROR_NO_INFO, APP_STATE_IDLE,
         APP_STATE_IDLE},  // ctx alive + DEFINED -> self-reset
        {"FILT RAW_FIELD", g7_filt_raw, SWO_SUCCESS,
         APP_STATE_SIGNING_EIP712, APP_STATE_SIGNING_EIP712},  // BASIC: silent no-op
        {"SIGN replay", g7_sign_replay, SWO_COMMAND_NOT_ALLOWED, APP_STATE_IDLE,
         APP_STATE_IDLE},  // claimed -> self-reset
        {"PROVIDE_ERC20", probe_provide_erc20_fn, SWO_SUCCESS,
         APP_STATE_SIGNING_EIP712, APP_STATE_SIGNING_EIP712},
        {"PROVIDE_NFT", probe_provide_nft_fn, SWO_SUCCESS,
         APP_STATE_SIGNING_EIP712, APP_STATE_SIGNING_EIP712},
    };
    for (size_t i = 0; i < sizeof(matrix) / sizeof(matrix[0]); i++) {
        probe_result r = run_h_probe(matrix[i].name, matrix[i].fn);
        print_probe(&r);
        CHECK(r.sw == matrix[i].want_sw);
        CHECK(r.state_after_handler == matrix[i].want_state_handler);
        CHECK(r.state_final == matrix[i].want_state_final);
        bool state_kept = (r.state_final == APP_STATE_SIGNING_EIP712);
        bool ctx_touched = (r.diff_first >= 0) && (r.diff_first < 108) && (r.diff_last >= 44);
        bool is_asset_probe = (matrix[i].fn == probe_provide_erc20_fn) ||
                              (matrix[i].fn == probe_provide_nft_fn);
        CHECK(!(state_kept && ctx_touched) || is_asset_probe);
        if (is_asset_probe) {
            CHECK(r.diff_first >= 76);
        } else if (r.state_after_handler == APP_STATE_SIGNING_EIP712) {
            CHECK(r.diff_first < 0);
        }
    }
    TEST_PASS("H full-review gate matrix");
}

// H2: approve-after-clobber in the FULL flow (asset probe mid final review)
static void test_h2_full_clobber(void) {
    TEST_BEGIN;
    reset_all();
    N_storage.verbose_eip712 = true;
    N_storage.dataAllowed = true;
    vpool_n = 0;
    vnode *dom = make_std_domain(&MAIL_SCHEMA);
    vnode *mail = make_mail_message(&MAIL_SCHEMA, CONTENTS, sizeof(CONTENTS) - 1);
    uint8_t d[32], m[32];
    uint16_t sw = drive_full_flow(&MAIL_SCHEMA, DOMAIN_STRUCT_NAME, dom, "Mail", mail, d, m,
                                  true);
    CHECK(sw == APDU_NO_RESPONSE);
    const review_rec_t *review = rev_last();  // recorded BEFORE the probe
    CHECK(review != NULL);
    uint16_t psw = probe_provide_erc20_fn();
    CHECK(psw == SWO_SUCCESS);
    CHECK(appState == APP_STATE_SIGNING_EIP712);
    const uint8_t *m_prime = tmpCtx.messageSigningContext712.messageHash;
    CHECK(memcmp(m_prime, m, 32) != 0);
    CHECK(memcmp(tmpCtx.messageSigningContext712.domainHash, d, 32) == 0);  // intact
    // the signed digest commits to the clobbered message hash
    uint8_t m_prime_c[32];
    memcpy(m_prime_c, m_prime, 32);
    assert_approve_712(d, m_prime_c, false);
    uint8_t want_orig[32];
    ref_digest(d, m, want_orig);
    CHECK(memcmp(g_sign_hash, want_orig, 32) != 0);
    // and the recorded final review (before the probe) shows the ORIGINAL values
    CHECK(rev_find(review, "contents", 0) >= 0);
    CHECK(strcmp(review->value[rev_find(review, "contents", 0)], "Hello, Bob") == 0);
    printf("  H2: asset descriptor mid final review -> signature commits to "
           "clobbered messageHash, review shows original\n");
    TEST_PASS("H2 full-flow approve-after-clobber");
}

// ===========================================================================
// I. Fuzz-ish hash equivalence vs the reference encoder
// ===========================================================================
typedef struct {
    rfld fields[6];
    rstruct structs[1 + 3];  // domain + up to 3 custom
    rstruct schema_structs[1 + 3];
    char names[3][8];
    rfld struct_fields[3][6];
    int nstructs;
    int nfields[3];
    rschema sc;
} fuzz_schema;

// random primitive type for a leaf
static void fuzz_rand_type(rfld *f) {
    switch (rnd_below(7)) {
        case 0: f->type = R_INT; f->size = (uint8_t) (1 << rnd_below(5)); break;
        case 1: f->type = R_UINT; f->size = (uint8_t) (1 << rnd_below(5)); break;
        case 2: f->type = R_ADDRESS; break;
        case 3: f->type = R_BOOL; break;
        case 4: f->type = R_STRING; break;
        case 5: f->type = R_BYTESN; f->size = (uint8_t) (1 + rnd_below(32)); break;
        default: f->type = R_BYTES; break;
    }
}

static char fuzz_key_buf[16][8];
static int fuzz_key_n;

static const char *fuzz_key(void) {
    snprintf(fuzz_key_buf[fuzz_key_n], 8, "f%d", fuzz_key_n);
    return fuzz_key_buf[fuzz_key_n++];
}

// generate a random value for a field (leaf raw bytes); each leaf gets its own
// storage (bump-allocated, reset per iteration)
static uint8_t fuzz_raw_pool[96 * 1024];
static size_t fuzz_raw_off;

static const uint8_t *fuzz_raw_alloc(int len) {
    if (fuzz_raw_off + (size_t) len > sizeof(fuzz_raw_pool)) {
        printf("FATAL: fuzz raw pool exhausted\n");
        exit(2);
    }
    const uint8_t *p = &fuzz_raw_pool[fuzz_raw_off];
    fuzz_raw_off += (size_t) len;
    return p;
}

static vnode *fuzz_value(const rschema *sc, const rfld *f);

static vnode *fuzz_value_lvl(const rschema *sc, const rfld *f, int lvl) {
    if (lvl < f->narr) {
        // arr[0] is the outermost level in our model
        uint8_t n;
        if (f->arr[lvl].dyn) {
            n = (uint8_t) (1 + rnd_below(3));  // dynamic, count >= 1 (see FINDING2)
        } else {
            n = f->arr[lvl].size;
        }
        vnode *arr = varray(n);
        for (int i = 0; i < n; i++) {
            arr->kids[i] = fuzz_value_lvl(sc, f, lvl + 1);
        }
        return arr;
    }
    if (f->type == R_CUSTOM) {
        const rstruct *st = ref_get_struct(sc, f->custom);
        vnode *v = vstruct(st, st->nfields);
        for (int i = 0; i < st->nfields; i++) v->kids[i] = fuzz_value(sc, &st->fields[i]);
        return v;
    }
    int len;
    uint8_t *raw;
    switch (f->type) {
        case R_BOOL:
            raw = (uint8_t *) fuzz_raw_alloc(1);
            raw[0] = (uint8_t) rnd_below(2);
            return vleaf(f, raw, 1);
        case R_ADDRESS:
            raw = (uint8_t *) fuzz_raw_alloc(20);
            for (int i = 0; i < 20; i++) raw[i] = (uint8_t) rnd32();
            return vleaf(f, raw, 20);
        case R_INT:
        case R_UINT:
            len = 1 + rnd_below(f->size < 16 ? f->size : 16);  // packed ≤ 16 bytes
            raw = (uint8_t *) fuzz_raw_alloc(len);
            for (int i = 0; i < len; i++) raw[i] = (uint8_t) rnd32();
            return vleaf(f, raw, len);
        case R_BYTESN:
            raw = (uint8_t *) fuzz_raw_alloc(f->size);
            for (int i = 0; i < f->size; i++) raw[i] = (uint8_t) rnd32();
            return vleaf(f, raw, f->size);
        case R_STRING:
            len = (int) rnd_below(300);
            raw = (uint8_t *) fuzz_raw_alloc(len);
            for (int i = 0; i < len; i++) {
                raw[i] = (uint8_t) (0x20 + rnd_below(0x5F));  // printable ASCII
            }
            return vleaf(f, raw, len);
        default:  // R_BYTES
            len = (int) rnd_below(601);
            raw = (uint8_t *) fuzz_raw_alloc(len);
            for (int i = 0; i < len; i++) raw[i] = (uint8_t) rnd32();
            return vleaf(f, raw, len);
    }
}

static vnode *fuzz_value(const rschema *sc, const rfld *f) {
    return fuzz_value_lvl(sc, f, 0);
}

static void fuzz_make_schema(fuzz_schema *fz) {
    fz->nstructs = 1 + rnd_below(3);  // 1..3 custom structs
    fz->sc.structs = fz->schema_structs;
    fz->schema_structs[0].name = DOMAIN_STRUCT_NAME;
    fz->schema_structs[0].fields = DOM_FIELDS;
    fz->schema_structs[0].nfields = DOM_NFIELDS;
    fz->sc.nstructs = 1 + fz->nstructs;
    for (int s = 0; s < fz->nstructs; s++) {
        snprintf(fz->names[s], 8, "S%d", s);
        fz->schema_structs[1 + s].name = fz->names[s];
        fz->schema_structs[1 + s].fields = fz->struct_fields[s];
        int nf = 1 + rnd_below(5);
        fz->schema_structs[1 + s].nfields = nf;
        fz->nfields[s] = nf;
        for (int i = 0; i < nf; i++) {
            rfld *f = &fz->struct_fields[s][i];
            memset(f, 0, sizeof(*f));
            f->key = fuzz_key();
            uint32_t kind = rnd_below(10);
            if ((kind < 2) && (s + 1 < fz->nstructs)) {
                // custom: only FORWARD references (S_i -> S_j, j > i) so the
                // type graph stays acyclic; the root S0 nests up to 2 deep
                int target = s + 1 + (int) rnd_below((uint32_t) (fz->nstructs - s - 1));
                f->type = R_CUSTOM;
                f->custom = fz->names[target];
            } else {
                fuzz_rand_type(f);
            }
            // arrays: ~30%, 1-2 levels, dyn or small fixed.
            // Nested arrays of custom structs deviate from the spec in the app
            // (see test_nested_custom_array_deviation), so the spec-equality
            // fuzz keeps custom-typed fields out of nested array positions:
            // custom fields may be array-typed only in the ROOT struct, and
            // only with a single level (the 1-level case is spec-correct).
            uint32_t arr_lim = (f->type == R_CUSTOM) ? ((s == 0) ? 2 : 1) : 10;
            if (rnd_below(10) < 3 && rnd_below(10) < arr_lim) {
                f->narr = 1 + rnd_below(2);
                if (f->type == R_CUSTOM) f->narr = 1;  // never nested for custom
                for (int a = 0; a < f->narr; a++) {
                    if (rnd_below(2)) {
                        f->arr[a].dyn = 1;
                    } else {
                        f->arr[a].dyn = 0;
                        f->arr[a].size = (uint8_t) (1 + rnd_below(3));
                    }
                }
            }
        }
    }
}

// spot-check: the formatted value of one pair matches the reference formatting
static void fuzz_spot_check_pair(const review_rec_t *r, const rschema *sc,
                                 const rstruct *st, const vnode *v, int *leaf_idx) {
    for (int i = 0; i < st->nfields; i++) {
        const rfld *f = &st->fields[i];
        const vnode *kid = v->kids[i];
        if (f->narr == 0 && f->type == R_CUSTOM) {
            fuzz_spot_check_pair(r, sc, ref_get_struct(sc, f->custom), kid, leaf_idx);
            continue;
        }
        if (f->narr > 0 || kid->kind != V_LEAF) continue;
        int my = (*leaf_idx)++;
        if (my % 25 != 0) continue;
        int idx = rev_find(r, f->key, 0);
        if (idx < 0) {
            CHECK(!"shown leaf missing from review pairs");
            continue;
        }
        char expect[400];
        switch (f->type) {
            case R_STRING:
                snprintf(expect, sizeof(expect), "%.*s", kid->raw_len,
                         (const char *) kid->raw);
                break;
            case R_ADDRESS:
                getEthDisplayableAddress(kid->raw, expect, 43, 1);
                break;
            case R_BOOL:
                snprintf(expect, sizeof(expect), "%s", kid->raw[0] ? "true" : "false");
                break;
            case R_UINT:
                exp_uint_string(kid->raw, kid->raw_len, expect);
                break;
            case R_INT:
                exp_int_string(f, kid->raw, kid->raw_len, expect);
                break;
            default:
                exp_bytes_string(kid->raw, kid->raw_len, expect, sizeof(expect));
                break;
        }
        CHECK(strcmp(r->value[idx], expect) == 0);
        (void) sc;
    }
}


// DEBUG: bisect iter-16's nested-array constructs
static void dbg_run(const char *name, const rfld *s1f, int n1, const rfld *s0f, int n0,
                    vnode *(*mk)(const rschema *)) {
    TEST_BEGIN;
    const rstruct structs[3] = {
        {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
        {.name = "S0", .fields = s0f, .nfields = n0},
        {.name = "S1", .fields = s1f, .nfields = n1},
    };
    const rschema sc = {.structs = structs, .nstructs = 3};
    reset_all();
    N_storage.verbose_eip712 = true;
    N_storage.dataAllowed = true;
    g_chunk_mode = 0;
    vpool_n = 0;
    vnode *dom = make_std_domain(&sc);
    vnode *msg = mk(&sc);
    uint8_t d[32], m[32];
    uint16_t sw = drive_full_flow(&sc, DOMAIN_STRUCT_NAME, dom, "S0", msg, d, m, true);
    CHECK(sw == APDU_NO_RESPONSE);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
    assert_approve_712(d, m, false);
    TEST_PASS(name);
}

static const rfld D1_S1F[] = {{.type = R_STRING, .narr = 1, .arr = {{.dyn = 1}}, .key = "f3"}};
static const rfld D1_S0F[] = {{.type = R_CUSTOM, .custom = "S1", .key = "x"}};
static vnode *mk_d1(const rschema *sc) {
    static const uint8_t s0[] = "abc", s1[] = "de";
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *s1v = vstruct(ref_get_struct(sc, "S1"), 1);
    vnode *arr = varray(2);
    arr->kids[0] = vleaf(&D1_S1F[0], s0, 3);
    arr->kids[1] = vleaf(&D1_S1F[0], s1, 2);
    s1v->kids[0] = arr;
    m->kids[0] = s1v;
    return m;
}

static const rfld D2_S1F[] = {{.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.size = 2}},
                               .key = "f6"}};
static const rfld D2_S0F[] = {{.type = R_CUSTOM, .custom = "S1", .key = "x"}};
static vnode *mk_d2(const rschema *sc) {
    static const uint8_t b0[1] = {0}, b1[1] = {1};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *s1v = vstruct(ref_get_struct(sc, "S1"), 1);
    vnode *outer = varray(2);
    for (int o = 0; o < 2; o++) {
        vnode *inner = varray(2);
        inner->kids[0] = vleaf(&D2_S1F[0], b0, 1);
        inner->kids[1] = vleaf(&D2_S1F[0], b1, 1);
        outer->kids[o] = inner;
    }
    s1v->kids[0] = outer;
    m->kids[0] = s1v;
    return m;
}

static const rfld D3_S1F[] = {{.type = R_STRING, .key = "s"}};
static const rfld D3_S0F[] = {{.type = R_CUSTOM, .custom = "S1", .narr = 2,
                               .arr = {{.dyn = 1}, {.size = 2}}, .key = "f2"}};
static vnode *mk_d3(const rschema *sc) {
    static const uint8_t t[] = "zz";
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(1);
    vnode *inner = varray(2);
    for (int k = 0; k < 2; k++) {
        vnode *s1v = vstruct(ref_get_struct(sc, "S1"), 1);
        s1v->kids[0] = vleaf(&D3_S1F[0], t, 2);
        inner->kids[k] = s1v;
    }
    outer->kids[0] = inner;
    m->kids[0] = outer;
    return m;
}

static const rfld D5_S0F[] = {{.type = R_CUSTOM, .custom = "S1", .narr = 1,
                               .arr = {{.dyn = 1}}, .key = "x"}};
static vnode *mk_d5(const rschema *sc) {
    static const uint8_t t[] = "zz";
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *arr = varray(2);
    for (int k = 0; k < 2; k++) {
        vnode *s1v = vstruct(ref_get_struct(sc, "S1"), 1);
        s1v->kids[0] = vleaf(&D3_S1F[0], t, 2);
        arr->kids[k] = s1v;
    }
    m->kids[0] = arr;
    return m;
}

static const rfld D7_S0F[] = {{.type = R_CUSTOM, .custom = "S1", .narr = 1,
                               .arr = {{.dyn = 1}}, .key = "x"}};
static vnode *mk_d7(const rschema *sc) {
    static const uint8_t t[] = "zz";
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *arr = varray(0);  // EMPTY custom array
    m->kids[0] = arr;
    (void) t;
    return m;
}

static const rfld D8_S0F[] = {{.type = R_BOOL, .narr = 2, .arr = {{.size = 1}, {.dyn = 1}},
                               .key = "f8"}};  // bool [fix1 outer][dyn inner]
static vnode *mk_d8(const rschema *sc) {
    static const uint8_t b0[1] = {0}, b1[1] = {1};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(1);  // fixed outer of 1
    vnode *inner = varray(2);  // dyn inner of 2
    inner->kids[0] = vleaf(&D8_S0F[0], b0, 1);
    inner->kids[1] = vleaf(&D8_S0F[0], b1, 1);
    outer->kids[0] = inner;
    m->kids[0] = outer;
    return m;
}

static const rfld D9_S0F[] = {{.type = R_ADDRESS, .narr = 2, .arr = {{.dyn = 1}, {.size = 1}},
                               .key = "f12"}};  // address [dyn outer][fix1 inner]
static vnode *mk_d9(const rschema *sc) {
    static const uint8_t a[20] = {0x11};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(2);  // dyn outer of 2
    for (int o = 0; o < 2; o++) {
        vnode *inner = varray(1);  // fixed inner of 1
        inner->kids[0] = vleaf(&D9_S0F[0], a, 20);
        outer->kids[o] = inner;
    }
    m->kids[0] = outer;
    return m;
}

static const rfld D10_S0F[] = {{.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}},
                                .key = "f0"}};  // bool [dyn][dyn]
static vnode *mk_d10(const rschema *sc) {
    static const uint8_t b0[1] = {0}, b1[1] = {1};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(2);
    vnode *i0 = varray(1);
    i0->kids[0] = vleaf(&D10_S0F[0], b0, 1);
    vnode *i1 = varray(2);
    i1->kids[0] = vleaf(&D10_S0F[0], b1, 1);
    i1->kids[1] = vleaf(&D10_S0F[0], b0, 1);
    outer->kids[0] = i0;
    outer->kids[1] = i1;
    m->kids[0] = outer;
    return m;
}

// d11: 2-deep custom nesting S0{S1 x}, S1{S2 y}, S2{string s}
static const rfld D11_S2F[] = {{.type = R_STRING, .key = "s"}};
static const rfld D11_S1F[] = {{.type = R_CUSTOM, .custom = "S2", .key = "y"}};
static const rfld D11_S0F[] = {{.type = R_CUSTOM, .custom = "S1", .key = "x"}};
static const rfld D12_S0F[] = {{.type = R_BYTES, .key = "b"}};
static vnode *mk_d12(const rschema *sc) {
    static const uint8_t raw[37] = {0xde, 0xad, 0xbe, 0xef};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    m->kids[0] = vleaf(&D12_S0F[0], raw, sizeof(raw));
    return m;
}

static const rfld D13_S0F[] = {{.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}},
                                .key = "f0"}};  // bool [dyn outer=1][dyn inner=0 EMPTY]
static vnode *mk_d13(const rschema *sc) {
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(1);
    outer->kids[0] = varray(0);  // inner EMPTY
    m->kids[0] = outer;
    return m;
}

static const rfld D14_S0F[] = {{.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}},
                                .key = "f0"}};  // bool [dyn outer=0 EMPTY][...]
static vnode *mk_d14(const rschema *sc) {
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(0);  // outer EMPTY
    m->kids[0] = outer;
    return m;
}

static const rfld D15_S0F[] = {{.type = R_CUSTOM, .custom = "S1", .narr = 1,
                                .arr = {{.dyn = 1}}, .key = "x"}};
static vnode *mk_d15(const rschema *sc) {
    // S1[] with 1 element, whose field is a 2-level primitive array (inner empty)
    static const rfld *f6 = &D2_S1F[0];  // bool f6 [dyn][fix2]
    static const uint8_t b0[1] = {0}, b1[1] = {1};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *arr = varray(1);
    vnode *s1v = vstruct(ref_get_struct(sc, "S1"), 1);
    vnode *outer = varray(1);
    vnode *inner = varray(2);
    inner->kids[0] = vleaf(f6, b0, 1);
    inner->kids[1] = vleaf(f6, b1, 1);
    outer->kids[0] = inner;
    s1v->kids[0] = outer;
    arr->kids[0] = s1v;
    m->kids[0] = arr;
    return m;
}

static const rfld D16_S0F[] = {{.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}},
                                .key = "f0"}};  // bool[dyn][dyn] = [[],[],[]]
static vnode *mk_d16(const rschema *sc) {
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(3);
    outer->kids[0] = varray(0);
    outer->kids[1] = varray(0);
    outer->kids[2] = varray(0);
    m->kids[0] = outer;
    return m;
}

static const rfld D17_S0F[] = {{.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}},
                                .key = "f0"}};  // bool[dyn][dyn] = [[x],[],[x,x]]
static vnode *mk_d17(const rschema *sc) {
    static const uint8_t b1[1] = {1};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *outer = varray(3);
    vnode *i0 = varray(1);
    i0->kids[0] = vleaf(&D17_S0F[0], b1, 1);
    vnode *i2 = varray(2);
    i2->kids[0] = vleaf(&D17_S0F[0], b1, 1);
    i2->kids[1] = vleaf(&D17_S0F[0], b1, 1);
    outer->kids[0] = i0;
    outer->kids[1] = varray(0);
    outer->kids[2] = i2;
    m->kids[0] = outer;
    return m;
}

static const rfld D18_S0F[] = {
    {.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}}, .key = "f0"},
    {.type = R_STRING, .key = "f1"},
};
static vnode *mk_d18(const rschema *sc) {
    static const uint8_t t[] = "after";
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 2);
    vnode *outer = varray(3);
    outer->kids[0] = varray(0);
    outer->kids[1] = varray(0);
    outer->kids[2] = varray(0);
    m->kids[0] = outer;
    m->kids[1] = vleaf(&D18_S0F[1], t, 5);
    return m;
}

static const rfld D19_S0F[] = {
    {.type = R_BOOL, .narr = 2, .arr = {{.dyn = 1}, {.dyn = 1}}, .key = "f0"},
    {.type = R_STRING, .key = "f1"},
};
static vnode *mk_d19(const rschema *sc) {
    static const uint8_t t[] = "after";
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 2);
    vnode *outer = varray(2);
    outer->kids[0] = varray(0);
    outer->kids[1] = varray(0);
    m->kids[0] = outer;
    m->kids[1] = vleaf(&D19_S0F[1], t, 5);
    return m;
}

static const rfld D4_S0F[] = {{.type = R_BOOL, .narr = 1, .arr = {{.size = 2}}, .key = "f1"}};
static vnode *mk_d4(const rschema *sc) {
    static const uint8_t b0[1] = {0}, b1[1] = {1};
    vnode *m = vstruct(ref_get_struct(sc, "S0"), 1);
    vnode *arr = varray(2);
    arr->kids[0] = vleaf(&D4_S0F[0], b0, 1);
    arr->kids[1] = vleaf(&D4_S0F[0], b1, 1);
    m->kids[0] = arr;
    return m;
}

static void test_dbg_bisect(void) {
    dbg_run("d1 dyn-string[] in custom", D1_S1F, 1, D1_S0F, 1, mk_d1);
    dbg_run("d2 bool[][2] in custom", D2_S1F, 1, D2_S0F, 1, mk_d2);
    dbg_run("d4 bool[2] fixed", D3_S1F, 1, D4_S0F, 1, mk_d4);
    dbg_run("d5 S1[] custom 1-level", D3_S1F, 1, D5_S0F, 1, mk_d5);
    dbg_run("d7 S1[] empty custom array", D3_S1F, 1, D7_S0F, 1, mk_d7);
    dbg_run("d8 bool[fix1][dyn] nested primitive array", D3_S1F, 1, D8_S0F, 1, mk_d8);
    dbg_run("d9 address[dyn][fix1] nested primitive array", D3_S1F, 1, D9_S0F, 1, mk_d9);
    dbg_run("d10 bool[dyn][dyn] nested primitive array", D3_S1F, 1, D10_S0F, 1, mk_d10);
    dbg_run("d12 raw bytes field", D3_S1F, 1, D12_S0F, 1, mk_d12);
    dbg_run("d13 bool[dyn][dyn EMPTY inner] nested", D3_S1F, 1, D13_S0F, 1, mk_d13);
    dbg_run("d14 bool[dyn EMPTY outer] nested", D3_S1F, 1, D14_S0F, 1, mk_d14);
    dbg_run("d15 S1[] holding 2-level primitive array", D2_S1F, 1, D15_S0F, 1, mk_d15);
    dbg_run("d16 bool[dyn][dyn] triple empty inner", D3_S1F, 1, D16_S0F, 1, mk_d16);
    dbg_run("d17 bool[dyn][dyn] mixed empty/nonempty", D3_S1F, 1, D17_S0F, 1, mk_d17);
    dbg_run("d18 triple empty then following field", D3_S1F, 1, D18_S0F, 1, mk_d18);
    dbg_run("d19 double empty then following field", D3_S1F, 1, D19_S0F, 1, mk_d19);
    {
        TEST_BEGIN;
        const rstruct structs[4] = {
            {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
            {.name = "S0", .fields = D11_S0F, .nfields = 1},
            {.name = "S1", .fields = D11_S1F, .nfields = 1},
            {.name = "S2", .fields = D11_S2F, .nfields = 1},
        };
        const rschema sc = {.structs = structs, .nstructs = 4};
        reset_all();
        N_storage.verbose_eip712 = true;
        N_storage.dataAllowed = true;
        vpool_n = 0;
        static const uint8_t t[] = "deep";
        vnode *s2v = vstruct(ref_get_struct(&sc, "S2"), 1);
        s2v->kids[0] = vleaf(&D11_S2F[0], t, 4);
        vnode *s1v = vstruct(ref_get_struct(&sc, "S1"), 1);
        s1v->kids[0] = s2v;
        vnode *msg = vstruct(ref_get_struct(&sc, "S0"), 1);
        msg->kids[0] = s1v;
        vnode *dom = make_std_domain(&sc);
        uint8_t d[32], m[32];
        uint16_t sw = drive_full_flow(&sc, DOMAIN_STRUCT_NAME, dom, "S0", msg, d, m, true);
        CHECK(sw == APDU_NO_RESPONSE);
        CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
        if (memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) != 0) {
            char hx[65];
            lowerhex(tmpCtx.messageSigningContext712.messageHash, 32, hx);
            printf("  d11 app  msgHash=%s\n", hx);
            lowerhex(m, 32, hx);
            printf("  d11 spec msgHash=%s\n", hx);
            printf("  capture: ");
            for (size_t i = 0; i < g_capture_len; i++) printf("%02x", g_capture[i]);
            printf("\n");
        }
        assert_approve_712(d, m, false);
        TEST_PASS("d11 2-deep custom nesting");
    }
}

// ===========================================================================
// FINDING TEST (real app bug): nested arrays of custom structs are hashed in a
// way that deviates from the EIP-712 spec. For the message
//   S1 { string s; }   S0 { S1 f2[][2]; }   with f2 = [[S1{"zz"}, S1{"zz"}]]
// the spec commits to
//   keccak(th_S0 ‖ keccak(keccak(hs ‖ hs))),  hs = keccak(th_S1‖keccak("zz"))
// while the app computes
//   keccak(th_S0 ‖ keccak(keccak(th_S1‖keccak(keccak("zz"))‖hs)))
// — the first inner element loses its typeHash, and that typeHash is glued
// into the array-level hash. Signatures for such messages will not verify
// against spec-compliant implementations.
// ===========================================================================
static void test_nested_custom_array_deviation(void) {
    TEST_BEGIN;
    const rstruct structs[3] = {
        {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
        {.name = "S0", .fields = D3_S0F, .nfields = 1},
        {.name = "S1", .fields = D3_S1F, .nfields = 1},
    };
    const rschema sc = {.structs = structs, .nstructs = 3};
    reset_all();
    N_storage.verbose_eip712 = true;
    N_storage.dataAllowed = true;
    vpool_n = 0;
    vnode *dom = make_std_domain(&sc);
    vnode *msg = mk_d3(&sc);
    uint8_t d_spec[32], m_spec[32];
    uint16_t sw = drive_full_flow(&sc, DOMAIN_STRUCT_NAME, dom, "S0", msg, d_spec, m_spec,
                                  true);
    CHECK(sw == APDU_NO_RESPONSE);
    // the app does NOT commit to the spec digest
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m_spec, 32) != 0);
    // ...but to the decoded app construction (verified byte-exact):
    // th_S0, th_S1, K=keccak("zz"), H=keccak(th_S1‖K)
    uint8_t th_s0[32], th_s1[32], kzz[32], hs[32], app_m[32];
    ref_typehash(&sc, "S0", th_s0);
    ref_typehash(&sc, "S1", th_s1);
    keccak256_oneshot((const uint8_t *) "zz", 2, kzz);
    keccak256_ctx c;
    keccak256_init(&c);
    keccak256_update(&c, th_s1, 32);
    keccak256_update(&c, kzz, 32);
    keccak256_final(&c, hs);
    // X1 = keccak(K); N = keccak(th_S1‖X1‖H); W = keccak(N); app = keccak(th_S0‖W)
    keccak256_init(&c);
    keccak256_update(&c, kzz, 32);
    keccak256_final(&c, app_m);  // X1
    keccak256_init(&c);
    keccak256_update(&c, th_s1, 32);
    keccak256_update(&c, app_m, 32);
    keccak256_update(&c, hs, 32);
    keccak256_final(&c, app_m);  // N
    keccak256_init(&c);
    keccak256_update(&c, app_m, 32);
    keccak256_final(&c, app_m);  // W
    keccak256_init(&c);
    keccak256_update(&c, th_s0, 32);
    keccak256_update(&c, app_m, 32);
    keccak256_final(&c, app_m);
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, app_m, 32) == 0);
    char hx[65];
    lowerhex(app_m, 32, hx);
    printf("  FINDING: nested custom array — app commits to %s\n", hx);
    lowerhex(m_spec, 32, hx);
    printf("           (spec would be  %s)\n", hx);
    // and the signed digest (approve) equals that app construction, not the spec
    g_capture_len = 0;
    uint8_t d_copy[32], m_copy[32];
    memcpy(d_copy, tmpCtx.messageSigningContext712.domainHash, 32);
    memcpy(m_copy, tmpCtx.messageSigningContext712.messageHash, 32);
    CHECK(memcmp(d_copy, d_spec, 32) == 0);  // domain side is unaffected
    ui_typed_message_review_choice(true);
    uint8_t want_stream[66];
    want_stream[0] = 0x19;
    want_stream[1] = 0x01;
    memcpy(want_stream + 2, d_copy, 32);
    memcpy(want_stream + 34, m_copy, 32);
    CHECK(g_capture_len == sizeof(want_stream));
    CHECK(memcmp(g_capture, want_stream, sizeof(want_stream)) == 0);
    uint8_t want_dg[32];
    ref_digest(d_copy, m_copy, want_dg);
    CHECK(g_sign_calls == 1);
    CHECK(memcmp(g_sign_hash, want_dg, 32) == 0);
    TEST_PASS("FINDING nested custom array digest deviates from spec");
}

static void fuzz_dump_vnode(const vnode *v, int depth) {
    for (int i = 0; i < depth * 2; i++) fprintf(stderr, " ");
    if (v->kind == V_LEAF) {
        fprintf(stderr, "leaf type=%u len=%d:", v->f->type, v->raw_len);
        for (int i = 0; i < v->raw_len && i < 12; i++) fprintf(stderr, "%02x", v->raw[i]);
        fprintf(stderr, "\n");
    } else if (v->kind == V_STRUCT) {
        fprintf(stderr, "struct %s\n", v->st->name);
        for (int i = 0; i < v->nkids; i++) fuzz_dump_vnode(v->kids[i], depth + 1);
    } else {
        fprintf(stderr, "array[%d]\n", v->nkids);
        for (int i = 0; i < v->nkids; i++) fuzz_dump_vnode(v->kids[i], depth + 1);
    }
}

static void test_i_fuzz(void) {
    TEST_BEGIN;
    g_rng_state = 0x712F5EED1234ULL;
    int fails0 = g_failures;
    int n_ok = 0;
    for (int it = 0; it < 300; it++) {
        fuzz_schema fz;
        memset(&fz, 0, sizeof(fz));
        fuzz_key_n = 0;
        fuzz_make_schema(&fz);
        reset_all();
        N_storage.verbose_eip712 = true;
        N_storage.dataAllowed = true;
        g_chunk_mode = (it % 3 == 0) ? 1 : 0;  // some runs use random P1_PARTIAL splits
        vpool_n = 0;
        fuzz_raw_off = 0;
        vnode *dom = make_std_domain(&fz.sc);
        const char *root = fz.schema_structs[1].name;
        const rstruct *mst = ref_get_struct(&fz.sc, root);
        vnode *msg = vstruct(mst, mst->nfields);
        for (int i = 0; i < mst->nfields; i++) msg->kids[i] = fuzz_value(&fz.sc, &mst->fields[i]);
        uint8_t d[32], m[32];
        uint16_t sw = drive_full_flow(&fz.sc, DOMAIN_STRUCT_NAME, dom, root, msg, d, m, true);
        if (sw != APDU_NO_RESPONSE) {
            fprintf(stderr, "DBG fuzz iter %d broke sw=0x%04x; schema:\n", it, sw);
            for (int s = 0; s < fz.sc.nstructs; s++) {
                const rstruct *st = &fz.sc.structs[s];
                fprintf(stderr, "  struct %s:\n", st->name);
                for (int fi = 0; fi < st->nfields; fi++) {
                    const rfld *f = &st->fields[fi];
                    fprintf(stderr, "    %s type=%u size=%u custom=%s narr=%u",
                           f->key, f->type, f->size, f->custom ? f->custom : "-", f->narr);
                    for (int a = 0; a < f->narr; a++)
                        fprintf(stderr, " [%s%u]", f->arr[a].dyn ? "dyn" : "fix", f->arr[a].size);
                    fprintf(stderr, "\n");
                }
            }
            CHECK(!"fuzz flow failed to reach the final review");
            continue;
        }
        // tmpCtx hashes == reference
        CHECK(memcmp(tmpCtx.messageSigningContext712.domainHash, d, 32) == 0);
        if (memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) != 0) {
            fprintf(stderr, "DBG fuzz iter %d digest mismatch; schema:\n", it);
            for (int s = 0; s < fz.sc.nstructs; s++) {
                const rstruct *st = &fz.sc.structs[s];
                fprintf(stderr, "  struct %s:\n", st->name);
                for (int fi = 0; fi < st->nfields; fi++) {
                    const rfld *f = &st->fields[fi];
                    fprintf(stderr, "    %s type=%u size=%u custom=%s narr=%u",
                           f->key, f->type, f->size, f->custom ? f->custom : "-", f->narr);
                    for (int a = 0; a < f->narr; a++)
                        fprintf(stderr, " [%s%u]", f->arr[a].dyn ? "dyn" : "fix", f->arr[a].size);
                    fprintf(stderr, "\n");
                }
            }
            char hx[65];
            lowerhex(tmpCtx.messageSigningContext712.messageHash, 32, hx);
            fprintf(stderr, "  app msgHash=%s\n", hx);
            lowerhex(m, 32, hx);
            fprintf(stderr, "  ref msgHash=%s\n", hx);
            fprintf(stderr, "  values:\n");
            for (int fi = 0; fi < mst->nfields; fi++) {
                fprintf(stderr, "    field %s (type %u, narr %u)\n", mst->fields[fi].key,
                        mst->fields[fi].type, mst->fields[fi].narr);
            }
            fuzz_dump_vnode(msg, 1);
        }
        CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
        int leaf_idx = 0;
        fuzz_spot_check_pair(rev_last(), &fz.sc, mst, msg, &leaf_idx);
        assert_approve_712(d, m, false);
        n_ok++;
    }
    printf("  I fuzz: %d/300 random schemas/messages — digest == reference every time\n", n_ok);
    CHECK(n_ok == 300);
    if (g_failures == fails0) printf("  PASS: I randomized hash equivalence (300)\n");
    (void) 0;
    TEST_PASS("I randomized hash equivalence (300)");
}

// ===========================================================================
// J. INT semantics (packed vs full-width sign extension)
// ===========================================================================
static void run_j_case(const char *name,
                       const rfld *intf,
                       const uint8_t *raw,
                       int raw_len,
                       const char *want_display) {
    reset_all();
    N_storage.verbose_eip712 = true;
    N_storage.dataAllowed = true;
    const rfld jf[1] = {*intf};
    const rstruct jstructs[2] = {
        {.name = DOMAIN_STRUCT_NAME, .fields = DOM_FIELDS, .nfields = DOM_NFIELDS},
        {.name = "J", .fields = jf, .nfields = 1},
    };
    const rschema jsc = {.structs = jstructs, .nstructs = 2};
    vpool_n = 0;
    vnode *dom = make_std_domain(&jsc);
    const rstruct *mst = ref_get_struct(&jsc, "J");
    vnode *msg = vstruct(mst, 1);
    msg->kids[0] = vleaf(&jf[0], raw, raw_len);
    uint8_t d[32], m[32];
    uint16_t sw = drive_full_flow(&jsc, DOMAIN_STRUCT_NAME, dom, "J", msg, d, m, true);
    CHECK(sw == APDU_NO_RESPONSE);
    const review_rec_t *r = rev_last();
    int idx = rev_find(r, intf->key, 0);
    CHECK(idx >= 0);
    if (idx >= 0) CHECK(strcmp(r->value[idx], want_display) == 0);
    // digest == reference using the same (display-consistent) rule
    CHECK(memcmp(tmpCtx.messageSigningContext712.messageHash, m, 32) == 0);
    assert_approve_712(d, m, false);
    printf("  J %s: display=\"%s\" digest==reference\n", name, want_display);
}

static void test_j_int_semantics(void) {
    TEST_BEGIN;
    // int8 value 0x80, full width (len == type_size): negative per spec
    static const rfld int8_f = {.type = R_INT, .size = 1, .key = "v"};
    static const uint8_t raw80[1] = {0x80};
    run_j_case("int8 0x80 full-width", &int8_f, raw80, 1, "-128");
    // int256 with a 4-byte packed value 0xFFFFFFFB: positive (length < type_size)
    static const rfld int256_f = {.type = R_INT, .size = 32, .key = "v"};
    static const uint8_t rawfb[4] = {0xFF, 0xFF, 0xFF, 0xFB};
    run_j_case("int256 packed 0xFFFFFFFB", &int256_f, rawfb, 4, "4294967291");
    // int16 full-width negative
    static const rfld int16_f = {.type = R_INT, .size = 2, .key = "v"};
    static const uint8_t raw8000[2] = {0x80, 0x00};
    run_j_case("int16 0x8000 full-width", &int16_f, raw8000, 2, "-32768");
    // int16 packed 0x80: positive 128 (length < type_size)
    run_j_case("int16 packed 0x80", &int16_f, raw80, 1, "128");
    TEST_PASS("J int semantics (display == hash rule)");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);  // keep output on crash
    printf("EIP-712 signing-oracle PoC harness (app-ethereum @ 5a489407)\n");
    test_0_self();
    test_0_reference();
    printf("A. v0 happy path\n");
    test_a_v0_happy();
    printf("B. v0 gates\n");
    test_b_v0_gates();
    printf("C. v0 mid-review gate matrix\n");
    test_c_v0_gate_matrix();
    printf("D. approve-after-clobber\n");
    test_d_approve_after_clobber();
    test_d_reject_policy();
    printf("E. full flow BASIC verbose\n");
    test_e_full_verbose();
    printf("F. BASIC non-verbose + blind gate\n");
    test_f_basic_nonverbose();
    test_f_blind_gate();
    printf("G. FULL filtering mode\n");
    test_g_full_happy();
    test_g_struct_lock();
    test_g1_unregistered_hidden();
    test_g2_array_occurrence_without_filter();
    test_g3_filter_mid_field();
    test_g4_array_filter_uninstantiated();
    test_g5_empty_array_discarded();
    test_g6_message_info_ordering();
    test_g7_post_sign_probes();
    test_g8_sign_replay();
    printf("H. full-review gate matrix\n");
    test_h_gate_matrix();
    test_h2_full_clobber();
    printf("I. randomized hash equivalence\n");
    test_dbg_bisect();
    test_nested_custom_array_deviation();
    test_empty_array_then_custom_deviation();
    test_i_fuzz();
    printf("J. int semantics\n");
    test_j_int_semantics();
    // cross-run coverage: both parities (and xGTn) reached the sign oracle
    CHECK(g_seen_parity[0]);
    CHECK(g_seen_parity[1]);
    CHECK((g_seen_info_bits & CX_ECCINFO_xGTn) != 0);
    if (g_failures == 0) {
        printf("ALL TESTS PASSED\n");
        return 0;
    }
    printf("%d CHECK(S) FAILED\n", g_failures);
    return 1;
}
