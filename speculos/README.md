# On-emulator PoC (Speculos + Ragger)

End-to-end reproduction of the finding on the **Speculos device emulator**,
using the **Ragger** framework — the exact PoC form required by Ledger's bug
bounty program ("the PoC must demonstrate exploitation through APDUs sent to
the device ... using either the Speculos emulator and the Ragger Python
testing framework or an actual device").

It complements the host harness in `../harness/` (same attack driven through
the app's C handlers on a workstation) with a run against the **real app
binary**, built from the pinned sources, executed under the emulator, with
the review screens captured as images.

## What it proves

Message `Msg2 { string title; uint256[] votes }` with `votes = [1, 2]`, full
filtering mode, one genuine verified filter for `title` and one for
`votes.[]` (sent once, before `votes[0]`); `votes[1]` is streamed **without**
a fresh filter:

| Run | Build | Result |
|---|---|---|
| 1 | vulnerable (pinned `5a489407`) | review shows only **`Vote: 1`** (screenshots below) with **no warning**, user approves, and the returned signature **verifies against the EIP-712 digest of `votes = [1, 2]`** — and not against the digest of the shown-only message |
| 2 | patched (`../fix.patch`) | `SIGN` is refused with `SWO_REFERENCED_DATA_NOT_FOUND (0x6a88)` before any review |

Device-screen evidence (captured from the emulator during run 1):

| File | Screen |
|---|---|
| `evidence/vulnerable/00000.png` | "Review typed message" (1 of 3) |
| `evidence/vulnerable/00001.png` | review content: `Contract: Dapp`, `Title: t`, **`Vote: 1`** — the only vote shown, no warning (2 of 3) |
| `evidence/vulnerable/00002.png` | "Sign typed message?" + "Hold to sign" — still no warning (3 of 3) |
| `evidence/vulnerable/00003.png` | "Message signed" |
| `evidence/vulnerable/00004.png` | back to the home screen |

## Run it

```sh
./run.sh
```

Requirements: `docker`, `git`, `python3` (≥ 3.9), `bash`; macOS or Linux.
First run takes a few minutes (pulls the Ledger builder image, compiles the
app twice, creates a venv). The script:

1. fetches the pinned app sources (`../_deps/app-ethereum`, shared with the
   host-harness `../run.sh`; override with `APP_ETH=/path ./run.sh`),
2. compiles two `flex` binaries with `CAL_TEST_KEY=1` — vulnerable and
   patched — in the official `ledger-app-builder` image,
3. creates `.venv` with `ragger` + `speculos`, and applies
   `dockerize_speculos.py` so the emulator runs inside the official Speculos
   Docker image (required on macOS, where speculos has no native qemu; works
   identically on Linux),
4. runs `poc_hidden_array_element.py` through Ragger against both builds and
   copies the review screenshots into `evidence/vulnerable/`.

To re-run only the tests (builds and venv cached):

```sh
cd _work/runner
POC_EXPECT=ok      SPECULOS_DOCKER=1 ../../.venv/bin/pytest --device flex -s poc_hidden_array_element.py --golden_run
POC_EXPECT=refused SPECULOS_DOCKER=1 ../../.venv/bin/pytest --device flex -s poc_hidden_array_element.py
```

(point `build/flex/bin/app.elf` at the variant under test — `run.sh` does
this for you.)

## Why `CAL_TEST_KEY=1` (nothing is bypassed)

EIP-712 filters are trusted metadata signed by Ledger. The app verifies each
filter signature against a compiled-in public key (`ledger_pki.c`, legacy
path — no PKI certificate is loaded by this PoC). The build flag
`CAL_TEST_KEY=1` swaps **which** Ledger key is trusted: the published test
key (whose private half ships in app-ethereum's own test suite, copied here
as `cal.pem`) instead of the production key. Every filter signature in this
PoC is **genuinely verified on-device**; the bug lives entirely downstream of
signature verification, in the repeated-occurrence guard that never fires.

## Files

| File | Purpose |
|---|---|
| `poc_hidden_array_element.py` | the Ragger test: exact APDU attack sequence, screen capture, signature verification (signed `[1, 2]` vs. shown `[1]`), patched-build refusal check |
| `conftest.py` | registers Ragger's fixtures (same as app-ethereum's test suite) |
| `cal.pem` | Ledger's published CAL **test** private key (from app-ethereum `tests/ragger/client/keychain/`) |
| `run.sh` | one-command pipeline (fetch, build ×2, emulate ×2, collect evidence) |
| `dockerize_speculos.py` | idempotent patcher that makes the pip `speculos` package re-exec its CLI inside the official Docker image and hardens the client's readiness probe (test-environment tooling only; the app under test is untouched) |
| `requirements.txt` | python dependencies |
| `evidence/vulnerable/*.png` | review screens captured from the emulator |

## On a physical device

The APDU sequence in `poc_hidden_array_element.py` is device-agnostic; on a
real device with a production app the filter signatures would need to come
from Ledger's production metadata pipeline (which is precisely what a
malicious DApp obtains legitimately — see `../README.md` §3). The emulator
run above differs only in which Ledger key signs the test filters.
