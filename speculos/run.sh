#!/bin/bash
# =============================================================================
# On-emulator PoC: EIP-712 "Full Filtering" signs hidden array elements
# Ledger app-ethereum @ 5a489407c3f6a143bed40aa517edd185a4c1850c (v1.22.5)
#
# Builds the pinned app for Speculos (flex) with CAL_TEST_KEY=1 (filter
# signatures are genuinely verified on-device against Ledger's published test
# key), then runs the ragger test twice:
#   1. vulnerable build -> review shows only "Vote: 1", yet the signature
#      commits to votes = [1, 2]  (evidence/vulnerable/*.png)
#   2. patched build (../fix.patch) -> SIGN refused 0x6a88, no review
#
# Requirements: docker, git, python3 (>= 3.9), bash. macOS and Linux.
# Speculos runs inside the official Docker image (no local qemu needed).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

APP_ETH_REPO=https://github.com/LedgerHQ/app-ethereum.git
APP_ETH_SHA=5a489407c3f6a143bed40aa517edd185a4c1850c
PLUGIN_SDK_REPO=https://github.com/LedgerHQ/ethereum-plugin-sdk.git
PLUGIN_SDK_SHA=61ad5e8c2a4915206e561107b2265e5a5a0c0d8c   # submodule pin of $APP_ETH_SHA
BUILDER_IMAGE=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-builder:latest

WORK=$PWD/_work
VENV=$PWD/.venv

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

# --- 1. app source tree -------------------------------------------------------
APP_ETH=${APP_ETH:-$PWD/../_deps/app-ethereum}
if [ ! -d "$APP_ETH/src" ]; then
    fetch "$APP_ETH_REPO" "$APP_ETH_SHA" "$APP_ETH"
fi
echo ">> app source: $APP_ETH"

# --- 2. python environment ----------------------------------------------------
PY=${PYTHON:-python3}
if [ ! -x "$VENV/bin/python" ]; then
    echo ">> creating venv ($VENV)"
    "$PY" -m venv "$VENV"
    "$VENV/bin/pip" install -q --upgrade pip
    "$VENV/bin/pip" install -q -r requirements.txt
fi
echo ">> enabling dockerized speculos in the venv"
"$VENV/bin/python" dockerize_speculos.py

# --- 3. build the two app variants --------------------------------------------
prepare_tree() { # $1 dest, $2 "patched"|"vuln"
    mkdir -p "$1"
    rsync -a --delete --exclude .git --exclude ethereum-plugin-sdk "$APP_ETH/" "$1/"
    fetch "$PLUGIN_SDK_REPO" "$PLUGIN_SDK_SHA" "$1/ethereum-plugin-sdk"
    if [ "$2" = patched ]; then
        patch -s -d "$1" -p1 < ../fix.patch
    fi
    # the SDK build discovers sources through git (Makefile.rules)
    if [ ! -d "$1/.git" ]; then
        git -C "$1" init -q
        git -C "$1" add -A 2>/dev/null || true
        git -C "$1" -c user.email=poc@local -c user.name=poc commit -qm "build tree"
    fi
}

build_variant() { # $1 tree
    docker run --rm -v "$1":/app "$BUILDER_IMAGE" \
        bash -lc 'make -j BOLOS_SDK=$FLEX_SDK CAL_TEST_KEY=1' > "$1/build.log" 2>&1
    test -f "$1/build/flex/bin/app.elf"
}

for variant in vuln patched; do
    tree=$WORK/app-$variant
    if [ ! -f "$tree/build/flex/bin/app.elf" ]; then
        echo ">> building app ($variant, flex, CAL_TEST_KEY=1)"
        prepare_tree "$tree" "$variant"
        build_variant "$tree"
    fi
done

# --- 4. assemble the ragger runner ---------------------------------------------
RUNNER=$WORK/runner
mkdir -p "$RUNNER/build/flex/bin"
if [ ! -d "$RUNNER/.git" ]; then
    git -C "$RUNNER" init -q
    git -C "$RUNNER" commit -qm init --allow-empty
fi
cp "$WORK/app-vuln/ledger_app.toml" "$RUNNER/"
cp conftest.py poc_hidden_array_element.py cal.pem "$RUNNER/"

export PATH="$VENV/bin:$PATH"
export SPECULOS_DOCKER=1
PYTEST="$VENV/bin/pytest --device flex -s poc_hidden_array_element.py"

# --- 5. vulnerable run ----------------------------------------------------------
echo ">> running the attack on the VULNERABLE build (Speculos, flex)"
cp "$WORK/app-vuln/build/flex/bin/app.elf" "$RUNNER/build/flex/bin/app.elf"
(cd "$RUNNER" && POC_EXPECT=ok $PYTEST --golden_run --log_apdu_file="$WORK/apdu-vuln.log")
mkdir -p evidence/vulnerable
cp "$RUNNER"/snapshots/flex/poc_hidden_array_element/*.png evidence/vulnerable/ 2>/dev/null || true

# --- 6. patched run ---------------------------------------------------------------
echo ">> running the same flow on the PATCHED build (fix applied)"
cp "$WORK/app-patched/build/flex/bin/app.elf" "$RUNNER/build/flex/bin/app.elf"
(cd "$RUNNER" && POC_EXPECT=refused $PYTEST --log_apdu_file="$WORK/apdu-patched.log")

cat <<'EOF'

================  ON-EMULATOR PROOF COMPLETE  ================

  Vulnerable build : review showed only "Vote: 1" (see
                     evidence/vulnerable/*.png) while the returned
                     signature commits to votes = [1, 2].
  Patched build    : SIGN refused with SWO_REFERENCED_DATA_NOT_FOUND
                     (0x6a88) before any review.

  Both runs used genuine, on-device-verified filter signatures
  (CAL test key) and the app's own APDU protocol.
==============================================================
EOF
