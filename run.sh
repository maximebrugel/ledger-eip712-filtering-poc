#!/bin/bash
# =============================================================================
# PoC: EIP-712 "Full Filtering" signs array elements that were never displayed
#      Ledger app-ethereum @ 5a489407c3f6a143bed40aa517edd185a4c1850c (v1.22.5)
#
# Usage:
#   ./run.sh            Fetch the pinned public sources (if needed), build the
#                       REAL app code, run the attack, print the evidence.
#   ./run.sh --patched  Same against a copy with fix.patch applied: the guard
#                       fires and the attack is refused (validates the fix).
#
# Requirements: git, gcc or clang, bash. macOS and Linux.
# Skip fetching by pointing at your own checkouts:
#   APP_ETH=/path/app-ethereum BOLOS_SDK=/path/ledger-secure-sdk ./run.sh
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

APP_ETH_REPO=https://github.com/LedgerHQ/app-ethereum.git
APP_ETH_SHA=5a489407c3f6a143bed40aa517edd185a4c1850c
SDK_REPO=https://github.com/LedgerHQ/ledger-secure-sdk.git
SDK_SHA=e77602df85301daa2bde08f2b02dd2ed629bde87

MODE=vulnerable
[ "${1:-}" = "--patched" ] && MODE=patched

fetch() { # $1 repo url, $2 commit sha, $3 dest dir
    if [ ! -d "$3" ]; then
        echo ">> fetching $3 @ ${2:0:12} (shallow)"
        mkdir -p "$3"
        git -C "$3" init -q
        git -C "$3" remote add origin "$1"
        git -C "$3" fetch -q --depth 1 origin "$2"
        git -C "$3" checkout -q FETCH_HEAD
    fi
}

# --- resolve the three source trees ----------------------------------------
APP_ETH=${APP_ETH:-}
BOLOS_SDK=${BOLOS_SDK:-}
if [ -z "$APP_ETH" ]; then
    fetch "$APP_ETH_REPO" "$APP_ETH_SHA" _deps/app-ethereum
    if [ ! -f _deps/app-ethereum/ethereum-plugin-sdk/src/common_utils.c ]; then
        echo ">> fetching ethereum-plugin-sdk submodule (pinned by app-ethereum)"
        git -C _deps/app-ethereum submodule update --init --depth 1 ethereum-plugin-sdk
    fi
    APP_ETH=$PWD/_deps/app-ethereum
fi
if [ -z "$BOLOS_SDK" ]; then
    fetch "$SDK_REPO" "$SDK_SHA" _deps/ledger-secure-sdk
    BOLOS_SDK=$PWD/_deps/ledger-secure-sdk
fi
PLUGIN_SDK=${PLUGIN_SDK:-$APP_ETH/ethereum-plugin-sdk/src}

mkdir -p _out
LOG=_out/$MODE.log

if [ "$MODE" = patched ]; then
    echo ">> preparing patched copy of the app tree (fix.patch)"
    rm -rf _out/app-ethereum-patched
    cp -R "$APP_ETH" _out/app-ethereum-patched
    patch -s -d _out/app-ethereum-patched -p1 < fix.patch
    # keep an explicitly supplied PLUGIN_SDK; only relocate it when it was
    # auto-derived from the tree we just copied
    if [ "$PLUGIN_SDK" = "$APP_ETH/ethereum-plugin-sdk/src" ]; then
        PLUGIN_SDK=$PWD/_out/app-ethereum-patched/ethereum-plugin-sdk/src
    fi
    APP_ETH=$PWD/_out/app-ethereum-patched
fi

export APP_ETH BOLOS_SDK PLUGIN_SDK

echo ">> app-ethereum : $APP_ETH"
echo ">> secure-sdk   : $BOLOS_SDK"
echo ">> plugin-sdk   : $PLUGIN_SDK"
echo ">> compiling the REAL app units and running the PoC"
echo "   (plain + ASan/UBSan variants; full log: $LOG)"
set +e
harness/build.sh > "$LOG" 2>&1
RC=$?
set -e

if [ "$MODE" = vulnerable ]; then
    N_PASS=$(grep -c "ALL TESTS PASSED" "$LOG" || true)
    if [ "$RC" != 0 ] || [ "$N_PASS" != 2 ]; then
        echo "!! UNEXPECTED: the harness did not pass cleanly (rc=$RC)."
        echo "   The PoC relies on the full suite passing; inspect $LOG"
        tail -30 "$LOG"
        exit 1
    fi
    echo
    echo "--- finding evidence (test G2) -----------------------------------"
    grep -E "G2 FINDING|PASS: G2" "$LOG"
    echo "------------------------------------------------------------------"
    cat <<'EOF'

===================  VULNERABILITY REPRODUCED  ===================

  The device signs EIP-712 array elements that were NEVER displayed.

  Test G2 (harness/harness.c, test_g2_array_occurrence_without_filter)
  drives the REAL app handlers through the attack described in README.md:

    * the filter for the array field is registered once (CRC seeded 0),
    * element [0] is shown on the review screen ("Vote: 1"),
    * element [1] is streamed WITHOUT a fresh filter:
        - accepted by the parser,
        - the repeated-occurrence guard (ui_logic.c:171-195) computes the
          path CRC from an UNINITIALIZED variable, so it can never match
          the registered CRC and never sets filtering_broken,
        - handle_eip712_sign SUCCEEDS,
        - the signed digest commits to BOTH elements (verified against an
          independent EIP-712 reference encoder),
        - the review screen shows ONLY element [0].

  The "G2 FINDING" line above proves the mechanism: the very same
  filtering_compute_current_path_crc() at the very same path position
  yields the registered CRC with a 0 seed (what filter registration uses)
  but a different value with a garbage seed (what the guard passes via its
  uninitialized local, ui_logic.c:172).

  All other checks pass (2x ALL TESTS PASSED: plain and ASan/UBSan):
  happy paths, gates, and 300 randomized schemas match the independent
  reference encoder byte-for-byte — the harness is honest, the deviation
  is the bug.

  Now run:  ./run.sh --patched
==================================================================
EOF
else
    # With fix.patch applied, the guard must fire inside G2: filtering_broken
    # is set and signing is refused, tearing the flow down. The seven G2
    # assertions that documented the vulnerable behavior (and only those) must
    # flip to FAIL in both build variants; everything else keeps passing.
    N_BROKEN=$(grep -c "FAIL harness.c:[0-9]*: !broken_after_stream" "$LOG" || true)
    N_SIGN=$(grep -c "FAIL harness.c:[0-9]*: sw == APDU_NO_RESPONSE" "$LOG" || true)
    N_FAIL=$(grep -c "FAIL harness.c:" "$LOG" || true)
    N_SUM=$(grep -c "7 CHECK(S) FAILED" "$LOG" || true)
    N_PASS=$(grep -c "ALL TESTS PASSED" "$LOG" || true)
    N_SEGV=$(grep -c "Segmentation" "$LOG" || true)
    if [ "$N_BROKEN" = 2 ] && [ "$N_SIGN" = 2 ] && [ "$N_FAIL" = 14 ] &&
       [ "$N_SUM" = 2 ] && [ "$N_PASS" = 0 ] && [ "$N_SEGV" = 0 ]; then
        grep -E "FAIL harness.c:|CHECK\(S\) FAILED" "$LOG" | sort -u
        cat <<'EOF'

======================  FIX VALIDATED  ============================

  With fix.patch applied (uint32_t path_crc = 0; at ui_logic.c:172):

    * the repeated-occurrence guard now matches the registered CRC,
    * filtering_broken is set for the unfiltered array element,
    * handle_eip712_sign refuses with SWO_REFERENCED_DATA_NOT_FOUND
      (commands_712.c:331-335) and the flow is torn down.

  The only flipped assertions in the whole suite (7 per build variant,
  listed above) are the ones inside the G2 vulnerability demonstration
  that documented the vulnerable behavior; everything else still passes.
==================================================================
EOF
    else
        echo "!! UNEXPECTED patched-run result; inspect $LOG"
        grep -E "FAIL|CHECK\(S\) FAILED|ALL TESTS" "$LOG" | head -20
        exit 1
    fi
fi
