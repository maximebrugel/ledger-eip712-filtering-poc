# PoC harness — the EIP-712 signing oracle

Host harness for LedgerHQ/app-ethereum @
`5a489407c3f6a143bed40aa517edd185a4c1850c` (app v1.22.5).

It links the REAL app units of both EIP-712 flows (legacy v0 and the full
struct-def/struct-impl/filtering flow) and checks: the signed digest commits
exactly to `keccak256(0x19 0x01 ‖ domainSeparator ‖ hashStruct(message))` per
an INDEPENDENT reference encoder, displayed pairs correspond to signed bytes,
the state machine and the tmpCtx union survive hostile mid-review APDUs, and
the filtering accounting is enforced.

**Three real app bugs were found and are documented below (sections F1–F3).**

## Build & run

```sh
./build.sh   # gcc -std=c11 (Apple clang); builds + runs plain and ASan+UBSan
             # variants; both must print ALL TESTS PASSED
```

Requires `BOLOS_SDK` (`/tmp/lssdk` @ `e77602df…`) and `PLUGIN_SDK`
(`/tmp/eplugsdk/src` @ `fe7d8b05`). Built with `-DSCREEN_SIZE_WALLET` (NBGL
review path) and **`-fshort-enums`** (see ABI note).

## What is real vs stubbed vs reimplemented

**Real app units under test** (compiled from the audited tree):

- `src/features/sign_message_eip712/`: `commands_712.c`, `context_712.c`,
  `typed_data.c`, `path.c`, `field_hash.c`, `encode_field.c`, `type_hash.c`,
  `format_hash_field_type.c`, `sol_typenames.c`, `schema_hash.c`, `filtering.c`,
  `ui_logic.c`
- `src/features/sign_message_eip712_common/common_712.c` — approve-time digest + sign site
- `src/features/sign_message_eip712_v0/cmd_sign_message_eip712.c` — legacy v0 handler
- `src/features/sign_message/cmd_sign_message.c`, `ui_common_sign_message.c` (SIGN_PERSONAL probes)
- `src/nbgl/{ui_sign_712,ui_message_signing,ui_sign_message,ui_utils}.c`
- `src/manage_asset_info.c`, `src/features/provide_erc20_token_information/cmd_provide_token_info.c`,
  `src/features/provide_nft_information/cmd_provide_nft_info.c`
- `src/features/get_public_key/cmd_get_public_key.c`,
  `src/features/get_challenge/cmd_get_challenge.c`,
  `src/features/get_app_configuration/cmd_get_app_configuration.c`
- `src/{hash_bytes,mem_utils,utils,time_format,uint256,uint128}.c`
- `src/features/generic_tx_parser/calldata.c` (real calldata object)
- `ethereum-plugin-sdk/src/common_utils.c`
- SDK: `lib_standard_app/{crypto_helpers,bip32,read,write,format}.c`,
  `lib_alloc/{app_mem_utils,mem_alloc}.c`, `lib_lists/lists.c`

**Stubbed** (deterministic, fault-injectable): crypto syscalls (derive/ecfp/
ecdomain/sign variants), the signing oracle `cx_ecdsa_sign_rs_no_throw`
(records curve/path/hash/hashID/mode, r/s = hash^mark, cycles parity/xGTn),
PKI `check_signature_with_pubkey` (policy ACCEPT_ALL/REJECT_ALL),
`get_public_key_string` (controlled probe), `get_public_key` (0x11 filler for
filtering.c:861), NBGL entry points (`nbgl_useCaseAdvancedReview` records every
rendered pair on every redraw; `nbgl_useCaseReviewStatus`), `ui_idle`,
`ui_error_blind_signing`, `ui_display_public_key`,
`ui_tx_simulation_finish_str`, network registry (`get_network_name_from_chain_id`
→ NULL, `get_displayable_ticker` → "ETH", `chain_id_is_signable` → true),
`get_implem_contract`/`get_trusted_name` → NULL, GTP/tx-ctx boundary
(`validate_instruction_hash` → false, `tx_ctx_init` records + bumps,
`get_tx_ctx_count`, `gcs_cleanup`, `process_empty_txs_after`,
`get_root_calldata`), cleanups (`trusted_name_cleanup`, `enum_value_cleanup`,
`proxy_cleanup`, `clear_safe_account`), `io_seproxyhal_send_status` (mimics
`src/main.c:148-166` minus `io_exchange`), `os_longjmp`, `assert_exit`.

**Reimplemented 1:1 / verbatim** (origin at each site): `parseBip32`
(`src/main.c:168-193`), `set_result_get_publicKey`
(`get_public_key.c:46-58`), `get_tx_chain_id` (`src/network.c:211-229`),
`bytes_to_lowercase_hex` (BOLOS os.c via the app's unit-test mock),
`cx_math_mult_no_throw` (for the real `uint256.c`), `cx_crc32_update` (zlib
CRC32 — self-consistent for filter/occurrence paths), `is_zeroes_buffer`,
`reset_app_context` (mirrors `src/main.c:88-136` incl. `message_cleanup`,
`eip712_context_deinit` at main.c:99, `ui_all_cleanup` at main.c:127), the cx
hash layer — dispatch per context kind: captured keccak-256 (EIP-712 engine)
vs uncaptured SHA-256/SHA-224 (schema hash, filter signature preimages), all
harness-written, byte-packed for the 4-byte-aligned heap, and an INDEPENDENT
EIP-712 reference encoder (typeHash with sorted transitive deps, encodeData,
domainSeparator, final digest) written from the spec and cross-validated
against pycryptodome on the canonical Mail vector (typeHash/domainSeparator/
hashStruct/digest constants embedded in test 0).

**ABI note (`-fshort-enums`)**: the device build sets `-fshort-enums`
(`Makefile.defines:89`), so enums are 1 byte there. The app's wire parsers use
`sizeof(enum-typed field)` in bounds checks (e.g. `typed_data.c`
`set_struct_field_array` on `s_struct_712_field_array_level.type`). With the
host default (enum = 4-byte int), those checks wrongly reject valid APDUs at
buffer boundaries (a 1-level dynamic array field whose level type byte sits
near the end of the payload). `-fshort-enums` makes the harness ABI match the
device. Key tmpCtx offsets were re-verified under it (`extraInfo` @77,
`domainHash` @44, `messageHash` @76 unchanged).

**UBSan note**: ~500 reports, all one benign host-artifact class: pointer-
bearing structs (`s_path`, `t_ui_context`, `s_struct_712_field`, flist nodes,
nbgl pair structs) living in the 4-byte-aligned app heap
(`PAYLOAD_ALIGNEMENT=4`); on device 32-bit pointers make 4-byte alignment
sufficient. No OOB / use-after-free / overflow reports in any run.

## Display-behavior note (wallet vs nano)

On `SCREEN_SIZE_WALLET` builds, BASIC mode shows **every** field regardless of
`verbose_eip712` (ui_logic.c:136-138); the "message fields hidden unless
verbose" matrix applies to Nano only. The `verbose=false,dataAllowed=false`
blind-sign gate (ui_logic.c:300-306) applies on both. Test F asserts the wallet
behavior and documents the divergence.

## Test groups

- **0** — keccak/sha-256/sha-224 vectors; reference encoder against the
  canonical EIP-712 Mail vector (externally cross-checked).
- **A** — v0 happy path: displayed pairs are exactly "Domain hash"/"Message
  hash" (0x-UPPERCASE-hex, via `array_bytes_string`→`format_hex`); approve signs
  `keccak(0x1901‖d‖m)`; path/curve/envelope.
- **B** — v0 gates: p1≠0, appState≠IDLE, dataAllowed=false, dataLength<64.
- **C** — v0 mid-review gate matrix (see probe table below).
- **D** — v0 approve-after-clobber: PROVIDE_ERC20 (ACCEPT) mid-review rewrites
  `extraInfo[0]` @77, which overlaps `messageHash[1..31]`; the approve then
  signs `keccak(0x1901‖d‖m')` while the recorded review still shows the
  original `m`. REJECT_ALL policy → flow torn down, approve refused.
- **E** — full flow BASIC verbose: the canonical Mail message end-to-end;
  tmpCtx hashes == externally validated vector; every field pair matches
  (address EIP-55, uint decimal, strings verbatim); approve signs the
  reference digest.
- **F** — BASIC non-verbose wallet (+displayHash pairs); blind-sign gate.
- **G** — FULL filtering: happy path with labels; struct lock after ACTIVATE;
  G1 unregistered field hidden (by design) with digest still committing;
  **G2 → finding F1**; G3 mid-field filter rejected; G4 uninstantiated array
  filter rejected; G5 empty array + discarded path; G6 message_info ordering;
  G7 post-sign probes (all end reset, no signature); G8 single-use sign claim.
- **H** — full-review gate matrix; H2: asset descriptor mid final review →
  signature commits to clobbered messageHash, review shows original.
- **I** — 300 randomized spec-conformant schemas/messages: digest == reference
  every time (nested custom arrays and empty-then-custom constructs are
  excluded because they hit the F2/F3 deviations; both are covered by named
  finding tests).
- **J** — int semantics: full-width negative sign-extension (int8 0x80 → "-128",
  int16 0x8000 → "-32768") vs packed-short positive zero-padding (int256
  packed 0xFFFFFFFB → "4294967291", int16 packed 0x80 → "128") — display ==
  hash rule, matching `encode_field.c:77` and `utils.c:41`.
- **d-series** — construct regression tests: nested primitive arrays
  (dyn/fix/empty variants), single-level custom arrays, empty custom arrays,
  2-deep custom nesting, raw bytes, mixed empty/nonempty arrays.

## Findings

### F1 — FULL-mode repeated-filter guard is vacuous (ui_logic.c:172)

`ui_712_check_field_filtering()` computes the current path CRC from an
**uninitialized** `uint32_t path_crc`, while the filter-registration path seeds
it to 0 (`commands_712.c:199`) and `hash_filtering_path_internal`
(`filtering.c:43`) never initializes it. The check can therefore never match a
registered CRC, so the guard described at ui_logic.c:163-170 ("every further
occurrence must come with a freshly verified filter") never fires: a second
array element streamed **without a fresh filter is hashed but hidden**, and
`handle_eip712_sign` SUCCEEDS (the review shows only the first element while
the signed digest commits to all of them). Demonstrated live in G2 (sw=0x0000,
`broken=0`, review shows `Vote='1'`, digest commits to both votes), and the
mechanism is proven by calling the real `filtering_compute_current_path_crc`
at the votes[1] path position with a 0 seed (yields exactly the registered
`b44e01d6`) vs a garbage seed (`0db3c1ee`).

### F2 — nested arrays of custom structs are hashed off-spec

For `S1{string s}` and `S0{S1 f2[][2]}` with `f2 = [[S1{"zz"}, S1{"zz"}]]`:

- spec (and the harness reference): `keccak(th_S0 ‖ keccak(keccak(hs‖hs)))`,
  `hs = keccak(th_S1‖keccak("zz"))` = `576ca178…`
- the app commits instead to
  `keccak(th_S0 ‖ keccak(keccak(th_S1‖keccak(keccak("zz"))‖hs)))` =
  `c2afcdb4…` (verified byte-exact against the device capture)

The first element of a nested custom-array level loses its typeHash, and that
typeHash is glued into the array-level hash. Root area: the descent/juggling
in `path.c` `path_new_array_depth` + `path_update` for custom-typed array
fields. Single-level custom arrays, empty custom arrays, nested primitive
arrays (any level kinds, incl. empties) are all spec-correct (d-series).

### F3 — a custom field immediately after an empty array loses its typeHash

The size-0 skip loop in `path.c` `path_new_array_depth` (`path.c:637`) advances
the path with `path_advance(false)` (do_typehash = false), so a custom field
following an empty array gets its struct hash context created **without the
struct's typeHash ever being fed**. For `S1{int32 v}`, `S0{bool f0[][]; S1 f1}`
with `f0 = [[]]`, `v = 0x35`:

- spec: `keccak(th_S0 ‖ keccak(keccak("")) ‖ keccak(th_S1‖word(0x35)))`
- app:  `keccak(th_S0 ‖ keccak(keccak("")) ‖ keccak(word(0x35)))`

The capture provably contains no `S1(int32 v)` typestring absorb. The trigger
matrix: `[[]]`, `[]`, `[[x],[]]` before a custom field all deviate;
`[[],[x]]`, `[[x]]` before one are fine (a non-empty last array element makes
the next advance go through `path_advance(true)`).

## Probe result tables

C (v0 review pending; extraInfo @77; tmpCtx diff over [0..128)):

| probe | sw | appState handler→final | tmpCtx diff |
|---|---|---|---|
| GET_PUBLIC_KEY | 0x6980 | 6→0 | none |
| SIGN_PERSONAL | 0x6980 | 6→0 | none |
| SIGN_EIP712 v0 | 0x6980 | 6→0 | none |
| STRUCT_DEF (no ctx) | 0x6980 | 6→0 | none |
| STRUCT_IMPL (no ctx) | 0x6980 | 0→0 | [0..107] (self-reset) |
| FILTERING (no ctx) | 0x6980 | 0→0 | [0..107] (self-reset) |
| PROVIDE_ERC20 | 0x9000 | 6→6 | [77..107] |
| PROVIDE_NFT | 0x9000 | 6→6 | [77..107] |
| GET_CHALLENGE | 0x9000 | 6→6 | none |
| GET_APP_CONFIG | 0x9000 | 6→6 | none |

H (full final review pending):

| probe | sw | appState handler→final | tmpCtx diff |
|---|---|---|---|
| GET_PUBLIC_KEY | 0x6980 | 6→0 | none |
| SIGN_PERSONAL | 0x6980 | 6→0 | none |
| STRUCT_DEF | 0x6a00 | 0→0 (self-reset) | wiped |
| FILT RAW_FIELD | 0x9000 | 6→6 | none (BASIC: silent no-op, commands_712.c:205) |
| SIGN replay | 0x6980 | 0→0 (self-reset) | wiped |
| PROVIDE_ERC20 | 0x9000 | 6→6 | [77..107] |
| PROVIDE_NFT | 0x9000 | 6→6 | [77..107] |

D (approve-after-clobber geometry): `messageHash[0]` survives; `[1..20]` become
the USDT token address, `[21..24]` `"USDT"`, `[25..31]` zero — exactly the
`extraInfo[0]` slot image @77. The signed digest commits to those bytes; the
recorded review displays the original message hash.

Notes on skipped probes (documented, not silently dropped): SIGN_TX first
chunk (requires the whole tx-parser link set; its gate is the same appState
pattern covered by the gate matrices here), SIGN_EIP7702 (7702 units not
linked),
PROVIDE_TRUSTED_NAME / ENUM_VALUE / NETWORK_CONFIGURATION (TLV/PKI machinery,
"if easily linkable" per plan).
