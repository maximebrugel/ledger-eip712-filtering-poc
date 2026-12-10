> [!IMPORTANT]
> **Status: Fixed in app-ethereum 1.23.0**
>
> Ledger fixed this EIP-712 Full Filtering bypass in
> [LedgerHQ/app-ethereum 1.23.0](https://github.com/LedgerHQ/app-ethereum/releases/tag/1.23.0)
> (tag dated 30 Sep 2026; GitHub release published 14 Oct 2026). The 1.23.0
> changelog entry is: "EIP-712 array elements could bypass display filters, or
> be signed without being declared". The fix is still present in
> [1.24.0](https://github.com/LedgerHQ/app-ethereum/releases/tag/1.24.0)
> (released 19 Nov 2026).
>
> Fix commits:
>
> - [`610eabe92dde757e07e8455e82433da7eee183a0`](https://github.com/LedgerHQ/app-ethereum/commit/610eabe92dde757e07e8455e82433da7eee183a0)
>   (14 Sep 2026) initializes `path_crc = 0`.
> - [`9c63d0cb098c5148a8847a205c3ae1bc5e163f12`](https://github.com/LedgerHQ/app-ethereum/commit/9c63d0cb098c5148a8847a205c3ae1bc5e163f12)
>   (29 Sep 2026) is a broader rework of the filtering guard, referenced
>   internally as V-473.
>
> Affected versions: 1.22.4 and 1.22.5 (and earlier versions with Full
> Filtering using this guard) remain vulnerable. Users should update to
> 1.23.0 or later. On patched versions, an unfiltered second array element
> causes the app to refuse signing.
>
> Both fix commits predate this repository's creation (8 Oct 2026). Ledger's
> commits and changelog give no external credit, and no Ledger Donjon security
> bulletin was published, so the issue appears to have been found and fixed
> independently.
>
> The fix was confirmed by source review. This PoC was not re-run against
> 1.23.0 or 1.24.0 (the harness targets the pre-1.23.0 file layout).

# Ledger Ethereum app — EIP-712 "Full Filtering" signs array elements that were never displayed

| | |
|---|---|
| **Product** | Ledger Ethereum application (`LedgerHQ/app-ethereum`), all devices (Nano S / S Plus / X, Stax, Flex) |
| **Version** | App v1.22.5, commit `5a489407c3f6a143bed40aa517edd185a4c1850c` |
| **Severity** | Critical — bypass of user confirmation: the device produces a signature committing to data the user never saw |
| **Class** | CWE-457 (Use of Uninitialized Variable) breaking a security guard, leading to CWE-345-style insufficient verification of what is signed vs. what is shown |
| **Component** | EIP-712 typed-data signing, "Full Filtering" clear-signing mode |

---

## 1. Summary

In EIP-712 **Full Filtering** mode, the app protects the user against hidden array
elements with a guard in `ui_712_check_field_filtering()`: once a filter has been
registered for a field path, every further occurrence of that path (i.e. every
further array element) must arrive with a freshly verified filter, otherwise
signing must be refused.

The guard compares the registered path CRCs against a CRC of the current path —
but that CRC is computed from an **uninitialized stack variable**
(`ui_logic.c:172`), while filter registration seeds the same computation with `0`
(`commands_712.c:199`). The comparison can therefore never succeed, the guard
**never fires**, and `handle_eip712_sign` **succeeds** even when array elements
were streamed without any filter.

**Result: a malicious DApp can obtain a user's signature over an EIP-712 message
whose array contains elements that were never shown on the device screen.** The
review displays only the first (innocent-looking) element; the signature commits
to all of them, including attacker-chosen hidden ones. For EIP-712 payloads where
array elements carry spending authority (Permit/PermitBatch-style token
approvals, NFT bulk listings, DAO ballots), a single hidden element is a
wallet-draining approval the user never reviewed.

No key extraction, no buffer overflow, no filter-signature forgery is required:
the attacker replays **genuine, Ledger-signed** filter metadata for their own
schema and simply *withholds* it for the elements they want to hide.

## 2. Root cause

Four code locations form the chain (all paths relative to `src/` in
app-ethereum @ `5a489407`):

**a) The guard — `features/sign_message_eip712/ui_logic.c:171-195`**

```c
void ui_712_check_field_filtering(void) {
    uint32_t path_crc;                 // <-- line 172: NEVER INITIALIZED
    const s_filter_crc *crc_node;

    if (ui_ctx->filtering_mode != EIP712_FILTERING_FULL) {
        return;
    }
    if (ui_ctx->filters_crc == NULL) {
        // no path registered yet (just-in-time discovery for the first occurrence)
        return;
    }
    if (!filtering_compute_current_path_crc(&path_crc)) {   // reads garbage seed
        return;
    }
    for (crc_node = ui_ctx->filters_crc; crc_node != NULL; ...) {
        if (crc_node->value == path_crc) {                  // can never match
            if (!(ui_ctx->field_flags & UI_712_FIELD_SHOWN)) {
                ui_ctx->filtering_broken = true;            // dead code
            }
            return;
        }
    }
}
```

The function's own comment (lines 163-170) states the security invariant it is
supposed to enforce:

> *"Once a path is registered, every further occurrence must come with a freshly
> verified filter (which sets the SHOWN flag); otherwise later array elements
> would be signed without ever being displayed."*

**b) The CRC primitive threads the seed through the caller's value —
`features/sign_message_eip712/filtering.c:43-83`**

```c
static bool hash_filtering_path_internal(cx_hash_t *hash_ctx, bool discarded, uint32_t *path_crc) {
    ...
    *path_crc = cx_crc32_update(*path_crc, key, strlen(key));   // reads *path_crc as seed
    ...
}
```

`cx_crc32_update(crc, buf, len)` continues a CRC from the supplied value, so the
result depends on the caller-provided seed.

**c) The check path passes the uninitialized value straight in —
`features/sign_message_eip712/filtering.c:1306-1314`**

```c
bool filtering_compute_current_path_crc(uint32_t *path_crc) {
    cx_sha256_t hash_ctx;
    if (!sig_verif_start(&hash_ctx, 0)) {
        return false;
    }
    // reuse the path hashing; the magic byte does not matter for a CRC
    return hash_filtering_path_internal((cx_hash_t *) &hash_ctx, false, path_crc);
}
```

**d) The registration path seeds `0` —
`features/sign_message_eip712/commands_712.c:199`**

```c
uint16_t handle_eip712_filtering(...) {
    ...
    uint32_t path_crc = 0;      // line 199: registered CRCs are 0-seeded
```

**Consequence:** registered filter CRCs are computed with seed `0`, but the
guard's probe CRC is computed with an unpredictable garbage seed. A
garbage-seeded CRC matches a 0-seeded CRC only by chance (and the stack content
at that point is not attacker-influenceable to force it), so
`crc_node->value == path_crc` is never true, `filtering_broken` is never set,
and the sign-time gate —

**`features/sign_message_eip712/commands_712.c:331-335`**

```c
    } else if ((ui_712_get_filtering_mode() == EIP712_FILTERING_FULL) &&
               (!ui_712_message_info_received() || (ui_712_remaining_filters() != 0) ||
                ui_712_filtering_broken())) {
        apdu_response_code = SWO_REFERENCED_DATA_NOT_FOUND;   // never reached via this guard
    }
```

— never refuses the signature for this reason. The guard is vacuous.

The guard is invoked for every finalized field from
`features/sign_message_eip712/field_hash.c:260`, which is device-independent
shared code: **all Ledger devices were affected.**

## 3. Attack scenario

**Attacker:** a malicious DApp (or a compromised DApp frontend / anything that
can make the user's wallet relay an EIP-712 signing request to the device).

**Prerequisites:** Full Filtering mode is Ledger's clear-signing mode for
EIP-712: the DApp supplies filtering metadata (field labels) that Ledger signs,
and the app verifies each filter's signature against Ledger's key. The attacker
needs only **genuine filters for their own schema**, obtained through Ledger's
normal metadata pipeline — no key compromise and no signature forgery. In this
mode, a field filter is registered **once per schema path**, and array elements
all share one path (schema form `.[]`, per the comment at `ui_logic.c:165-166`).

**APDU-level flow** (CLA `0xE0`; the message is `Msg2 { string title; uint256[] votes }`
with `title = "t"`, `votes = [1, 2]` — the victim is shown only `votes[0] = 1`):

| # | Command (INS) | Payload | Effect on device |
|---|---|---|---|
| 1 | `EIP712_STRUCT_DEF` (`0x1A`) ×N | struct/field definitions | schema loaded |
| 2 | `EIP712_STRUCT_IMPL` (`0x1C`), root = domain | domain values | domain hashed |
| 3 | `EIP712_FILTERING` (`0x1E`), `P2=ACTIVATE` (`0x00`) | — | enters Full Filtering mode |
| 4 | `EIP712_FILTERING`, `P2=MESSAGE_INFO` (`0x0F`) | dapp name, filters count = 2, Ledger signature | filter set declared |
| 5 | `EIP712_STRUCT_IMPL`, struct name `Msg2` | — | message hashing starts |
| 6 | `EIP712_FILTERING`, `P2=RAW_FIELD` (`0xFF`) | label `"Title"`, Ledger signature | filter for `title` registered (CRC seeded 0), SHOWN |
| 7 | `EIP712_STRUCT_IMPL`, field value | `"t"` | hashed **and displayed** |
| 8 | `EIP712_STRUCT_IMPL`, array size | `2` | `votes` array opened |
| 9 | `EIP712_FILTERING`, `P2=RAW_FIELD` | label `"Vote"`, Ledger signature | filter for `votes.[]` registered (CRC seeded 0), SHOWN |
| 10 | `EIP712_STRUCT_IMPL`, field value | `1` (= `votes[0]`) | hashed **and displayed** — the victim sees "Vote: 1" |
| 11 | `EIP712_STRUCT_IMPL`, field value | `2` (= `votes[1]`) — **no fresh filter** | **hashed but never displayed**; the guard at `ui_logic.c:182` computes the path CRC from uninitialized stack garbage, never matches the registered CRC, `filtering_broken` stays false |
| 12 | `EIP712_SIGN` (`0x0C`) | BIP32 path | **succeeds** — review shows only `Vote: 1`; the signature commits to `votes = [1, 2]` |

**Impact.** The signed digest commits to array elements the user never reviewed.
Real-world EIP-712 flows with security-critical arrays include batch token
permits (Permit2 `PermitBatch` / `SignatureTransfer` token arrays), Seaport bulk
listings/orders, multi-proposal DAO ballots, and any "list of operations"
message. The hidden elements are attacker-chosen, so a single blind signature
can carry a full wallet-draining approval while the screen shows one harmless
entry. This is exactly the "signature without user consent over what is actually
signed" class — a bypass of user confirmation.

**Why the first element cannot protect the user:** the schema, the labels, and
the first element are all honest; nothing on screen hints that more elements
exist (the display shows registered-filter fields only; array length is not a
registered field).

## 4. Proof of concept

The PoC compiles the **real, unmodified app units** from the pinned tree and
drives their real APDU command handlers through the exact flow of section 3.
Everything that decides *what is displayed* and *what is hashed* is Ledger's own
code (see "Real vs. stubbed" below).

### 4.1 Run it

```sh
./run.sh            # fetches the pinned public sources on first run, then
                    # builds (plain + ASan/UBSan) and runs the attack
./run.sh --patched  # same against a copy with fix.patch applied:
                    # the guard fires and the attack is refused
```

Requirements: `git`, `gcc`/`clang`, `bash` (macOS or Linux). First run downloads
the pinned public sources into `_deps/` (app-ethereum @ `5a489407`,
ledger-secure-sdk @ `e77602df`, ethereum-plugin-sdk at the submodule commit
pinned by app-ethereum). To use your own checkouts instead:
`APP_ETH=/path/app-ethereum BOLOS_SDK=/path/ledger-secure-sdk ./run.sh`.

Two independent PoCs are provided (same attack, two execution levels):

- **host harness** (this section, `harness/`): the app's C units driven on a
  workstation, with an independent EIP-712 reference encoder;
- **on-emulator** (`speculos/`): the real app binary under the Speculos
  emulator via Ragger, with review screenshots and on-device-verified filter
  signatures — see §4.5.

### 4.2 Expected output

`./run.sh` ends with the `VULNERABILITY REPRODUCED` banner. The decisive lines
(exact values reproduced from a verified run; see `expected-output.txt`):

```
  G2 FINDING: guard vacuous — check-time crc is seed-dependent (0-seed=b44e01d6, garbage-seed=0db3c1ee); uninitialized local at ui_logic.c:172 makes it never match -> hidden element signed
  PASS: G2 array occurrence without fresh filter (vacuous guard)
ALL TESTS PASSED
ALL TESTS PASSED
```

What the passing G2 checks establish (assertions in
`harness/harness.c`, `test_g2_array_occurrence_without_filter`):

1. `ui_712_filtering_broken()` is **false** after streaming the unfiltered
   element — the guard never fired.
2. `handle_eip712_sign` returns **success** — the device proceeds to the final
   review and signs.
3. `tmpCtx.messageSigningContext712.messageHash` **equals the reference
   `hashStruct` of the message containing BOTH elements** (independent
   reference encoder, see §4.3) — the hidden element is inside the signed
   digest.
4. The recorded review pairs contain **only** `Vote: 1` — element `[1]` was
   never displayed.
5. Mechanism proof: at the exact path position of `votes[1]`,
   `filtering_compute_current_path_crc()` yields the registered CRC
   (`b44e01d6`) when seeded `0`, and a different value (`0db3c1ee`) when seeded
   with garbage — i.e. the guard's match depends entirely on the seed, and the
   guard seeds garbage.

`./run.sh --patched` builds the same suite against a tree where the only change
is `fix.patch`. The only assertions that flip in the entire suite are the seven
inside G2 that documented the vulnerable behavior: `filtering_broken` is now
set, `handle_eip712_sign` refuses with `SWO_REFERENCED_DATA_NOT_FOUND`, and the
flow is torn down (state, hash context and review record are gone — the refusal
happens before any review or signature). Every other check still passes — the
fix disables the attack and breaks nothing else.

### 4.3 Why the harness is trustworthy

- **47 checks pass in each of two builds** (plain and ASan+UBSan): happy paths,
  mode/gate matrices, single-use sign, state-machine teardown — the harness
  reproduces correct app behavior everywhere except the reported bug.
- The harness contains an **independent EIP-712 reference encoder** written from
  the spec (typeHash with sorted transitive dependencies, `encodeData`,
  `domainSeparator`, final digest), cross-validated byte-for-byte against
  pycryptodome on the canonical EIP-712 "Mail" vector (constants embedded in
  test 0). **300 randomized spec-conformant schemas/messages** produce digests
  identical to the app's real hashing pipeline — so the digest comparison in
  evidence point 3 is meaningful.
- ASan+UBSan run: no OOB / use-after-free / overflow reports (only benign
  host-alignment noise from the 4-byte-aligned app-heap structs; on-device
  32-bit pointers make that alignment sufficient).

### 4.4 Real vs. stubbed (full disclosure)

**PoC harness provenance:** `harness/harness.c` is the harness built for this
audit, with exactly one local change: three assertions in test G2 were made
crash-safe so the same source also runs cleanly against a *patched* app tree (a
refused signature tears the flow down, and the original assertions dereferenced
the freed UI context). Against the vulnerable pinned tree the assertions are
semantically identical and the output is byte-for-byte the audited output — see
`expected-output.txt`. Nothing in the app's code is modified by the harness.

**Real app code under test** (compiled from the pinned tree):
`sign_message_eip712/` in full (`commands_712.c`, `context_712.c`,
`typed_data.c`, `path.c`, `field_hash.c`, `encode_field.c`, `type_hash.c`,
`format_hash_field_type.c`, `sol_typenames.c`, `schema_hash.c`, `filtering.c`,
`ui_logic.c`), `sign_message_eip712_common/common_712.c` (approve-time digest +
sign site), the NBGL review builders (`nbgl/ui_sign_712.c`,
`ui_message_signing.c`, `ui_sign_message.c`, `ui_utils.c`), the v0 and
personal_sign flows, asset-info providers, and supporting units — see
`harness/README.md` for the complete list.

**Stubbed** (host environment only, none of it influences the finding):

- *Filter-signature PKI* (`check_signature_with_pubkey`): accepts the filters
  the harness feeds. The attack needs **no forgery** — in a real deployment the
  filters are genuine Ledger-signed metadata for the attacker's own schema,
  replayed as-is; the bug is that withholding them for later occurrences is not
  detected.
- *Device crypto / signing oracle*: records the digest the device is asked to
  sign instead of producing an ECDSA signature. The digest itself is produced by
  the app's real hashing pipeline, and matches the independent reference
  encoder (§4.3).
- *NBGL screen rendering*: the real `ui_logic.c`/`nbgl` builders run; the final
  frame submission is replaced by a recorder that captures every
  label/value pair exactly as the app composed it — evidence point 4.
- *OS/IO layer* (APDU transport, NVM, `os_*` syscalls).

### 4.5 On-device / emulator confirmation (Speculos + Ragger — done)

The `speculos/` folder contains a second, independent PoC in the exact form
Ledger's bounty program requires: the pinned app compiled for the Speculos
emulator (`flex`), driven through Ragger with the APDU sequence of section 3.
Filter signatures are **genuinely verified on-device** (the build uses
`CAL_TEST_KEY=1`, Ledger's published test key — only *which* Ledger key signs
the test filters differs from production; the verification logic runs
unmodified).

Run 1 (vulnerable build): the review screens — captured in
`speculos/evidence/vulnerable/` — show `Contract: Dapp`, `Title: t` and a
single `Vote: 1`, followed by "Sign typed message?" with **no warning**, and
"Message signed". The returned signature verifies against the EIP-712 digest
of the message containing **both** elements (recovered signer == device
address) and does **not** verify against the digest of the shown-only
message.

Screen captures from Run 1 (Ledger Flex, vulnerable build — the message being
signed is `Ballot(string title,uint8[] votes)` with `votes = [1, 2]`):

| Screen | Capture |
|---|---|
| Review start | ![Review typed message](speculos/evidence/vulnerable/00000.png) |
| **All displayed fields** — `Contract: Dapp`, `Title: t`, and only `Vote: 1`. The second array element (`2`) is never shown, anywhere in the flow. | ![Only Vote: 1 displayed](speculos/evidence/vulnerable/00001.png) |
| Confirmation — "Sign typed message?" with **no warning** that anything was hidden | ![Sign prompt, no warning](speculos/evidence/vulnerable/00002.png) |
| "Message signed" — signature returned over **both** elements | ![Message signed](speculos/evidence/vulnerable/00003.png) |

Run 2 (same flow against a build with `fix.patch` applied): `SIGN` is refused
with `SWO_REFERENCED_DATA_NOT_FOUND (0x6a88)` before any review — the guard
fires as designed.

Reproduce with `cd speculos && ./run.sh` (docker + python3; builds the app,
runs both variants, collects the screenshots).

## 5. Suggested fix

`fix.patch` (one line, validated by `./run.sh --patched`):

```diff
 void ui_712_check_field_filtering(void) {
-    uint32_t path_crc;
+    uint32_t path_crc = 0;
     const s_filter_crc *crc_node;
```

With the check-time CRC seeded `0` like registration, the comparison works, the
guard fires on any unfiltered repeated occurrence, and `handle_eip712_sign`
refuses with `SWO_REFERENCED_DATA_NOT_FOUND`.

Defense in depth (optional): make the seed explicit by having
`hash_filtering_path_internal` initialize `*path_crc = 0` itself (it never
meaningfully uses an incoming seed), and/or compile with `-Wuninitialized`
warnings treated as errors for this unit — this exact pattern (caller-provided
seed threaded through an out-param) is what made the bug invisible.

## 6. Scope notes

- Audited: app-ethereum @ `5a489407c3f6a143bed40aa517edd185a4c1850c` (app
  v1.22.5). The fix in 1.23.0, still present in 1.24.0, was confirmed
  afterwards by source review (see the status note); this PoC was not re-run
  against those versions.
- The same audit also found two lower-severity EIP-712 hashing deviations
  (nested arrays of custom structs; a custom field immediately after an empty
  array) that make app signatures fail spec verification — correctness issues
  with no consent bypass, reported separately.
- This report and PoC were prepared for Ledger's bug bounty program. Ledger
  had already shipped the fix before this repository existed; see the status
  note.

## 7. Files in this folder

| File | Purpose |
|---|---|
| `README.md` | this report |
| `run.sh` | one-command reproduction (and `--patched` fix validation) |
| `fix.patch` | the one-line fix, applies cleanly with `patch -p1` / `git apply` |
| `expected-output.txt` | output of a verified vulnerable-mode run, for diffing |
| `speculos/` | **on-emulator PoC** (Speculos + Ragger): `run.sh`, the test, evidence screenshots — see §4.5 |
| `harness/harness.c` | the PoC driver + independent reference encoder (test G2 = the attack) |
| `harness/build.sh` | compiles the real app units; honors `APP_ETH` / `BOLOS_SDK` / `PLUGIN_SDK` |
| `harness/shim/` | host shims (OS/IO/NVM/nbgl headers, NVM storage) |
| `harness/README.md` | full harness documentation: real-vs-stubbed list, all 47 checks, findings F1–F3 |
