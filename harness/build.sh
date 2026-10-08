#!/bin/bash
# Build & run the PoC harness against the audited app tree.
# Two variants: plain and ASan+UBSan. Both must print ALL TESTS PASSED.
#
# Source trees (override via environment, or let ../run.sh fetch them):
#   APP_ETH    - path to a checkout of LedgerHQ/app-ethereum
#                (default: ../../../../app-ethereum relative to this script)
#   BOLOS_SDK  - path to a checkout of LedgerHQ/ledger-secure-sdk
#   PLUGIN_SDK - path to the ethereum-plugin-sdk src/ directory
#                (default: $APP_ETH/ethereum-plugin-sdk/src)
set -euo pipefail
cd "$(dirname "$0")"

APP_ETH=${APP_ETH:-$(cd "$(dirname "$0")/../../../.." && pwd)/app-ethereum}
APP=$APP_ETH/src
SDK=${BOLOS_SDK:-/tmp/lssdk}
PLUGIN_SDK=${PLUGIN_SDK:-$APP_ETH/ethereum-plugin-sdk/src}

CFLAGS="-std=c11 -Wall -Wextra -Wno-unused-parameter -g -O1 \
    -fshort-enums \
    -include shim/preinclude.h \
    -DTEST \
    -DSCREEN_SIZE_WALLET \
    -DHAVE_ECC -DHAVE_ECDSA -DHAVE_ECDH -DHAVE_EDDSA -DHAVE_RNG \
    -DHAVE_HASH -DHAVE_SHA256 -DHAVE_SHA3 -DHAVE_MATH \
    -DHAVE_SECP_CURVES -DHAVE_CV_CURVES -DHAVE_ECC_WEIERSTRASS -DHAVE_ECC_MONTGOMERY \
    -DHAVE_SPRINTF -DHAVE_SNPRINTF -DHAVE_SNPRINTF_FORMAT_U \
    -DHAVE_SWAP -DHAVE_SHA224 -DHAVE_CRC"

INCLUDES="-I . \
    -I shim \
    -I $APP \
    -I $APP/../tests/unit/mocks \
    -I $APP/features/sign_message \
    -I $APP/features/sign_tx \
    -I $APP/features/get_public_key \
    -I $APP/features/get_challenge \
    -I $APP/features/get_app_configuration \
    -I $APP/features/provide_erc20_token_information \
    -I $APP/features/provide_nft_information \
    -I $APP/features/provide_tx_simulation \
    -I $APP/features/provide_trusted_name \
    -I $APP/features/provide_proxy_info \
    -I $APP/features/provide_enum_value \
    -I $APP/features/provide_safe_account \
    -I $APP/features/provide_gating \
    -I $APP/features/sign_message_eip712 \
    -I $APP/features/sign_message_eip712_common \
    -I $APP/features/sign_message_eip712_v0 \
    -I $APP/features/generic_tx_parser \
    -I $APP/plugins \
    -I $APP/swap \
    -I $APP/nbgl \
    -I $PLUGIN_SDK \
    -I $SDK/include \
    -I $SDK/lib_cxng/include \
    -I $SDK/lib_standard_app \
    -I $SDK/io/include \
    -I $SDK/io_legacy/include \
    -I $SDK/lib_nbgl/include \
    -I $SDK/lib_lists \
    -I $SDK/lib_tlv \
    -I $SDK/lib_alloc"

SRCS="harness.c \
    shim/nvm_shim.c \
    $APP/features/sign_message_eip712/commands_712.c \
    $APP/features/sign_message_eip712/context_712.c \
    $APP/features/sign_message_eip712/typed_data.c \
    $APP/features/sign_message_eip712/path.c \
    $APP/features/sign_message_eip712/field_hash.c \
    $APP/features/sign_message_eip712/encode_field.c \
    $APP/features/sign_message_eip712/type_hash.c \
    $APP/features/sign_message_eip712/format_hash_field_type.c \
    $APP/features/sign_message_eip712/sol_typenames.c \
    $APP/features/sign_message_eip712/schema_hash.c \
    $APP/features/sign_message_eip712/filtering.c \
    $APP/features/sign_message_eip712/ui_logic.c \
    $APP/features/sign_message_eip712_common/common_712.c \
    $APP/features/sign_message_eip712_v0/cmd_sign_message_eip712.c \
    $APP/features/sign_message/cmd_sign_message.c \
    $APP/features/sign_message/ui_common_sign_message.c \
    $APP/nbgl/ui_sign_712.c \
    $APP/nbgl/ui_message_signing.c \
    $APP/nbgl/ui_sign_message.c \
    $APP/nbgl/ui_utils.c \
    $APP/manage_asset_info.c \
    $APP/features/provide_erc20_token_information/cmd_provide_token_info.c \
    $APP/features/provide_nft_information/cmd_provide_nft_info.c \
    $APP/features/get_public_key/cmd_get_public_key.c \
    $APP/features/get_challenge/cmd_get_challenge.c \
    $APP/features/get_app_configuration/cmd_get_app_configuration.c \
    $APP/hash_bytes.c \
    $APP/mem_utils.c \
    $APP/utils.c \
    $APP/time_format.c \
    $APP/uint256.c \
    $APP/uint128.c \
    $APP/features/generic_tx_parser/calldata.c \
    $PLUGIN_SDK/common_utils.c \
    $SDK/lib_standard_app/crypto_helpers.c \
    $SDK/lib_standard_app/bip32.c \
    $SDK/lib_standard_app/read.c \
    $SDK/lib_standard_app/write.c \
    $SDK/lib_standard_app/format.c \
    $SDK/lib_alloc/app_mem_utils.c \
    $SDK/lib_alloc/mem_alloc.c \
    $SDK/lib_lists/lists.c"

echo "=== build: plain ==="
gcc $CFLAGS $INCLUDES $SRCS -o harness
rc=0
./harness || rc=1

echo "=== build: asan+ubsan ==="
gcc $CFLAGS $INCLUDES -fsanitize=address,undefined -fno-omit-frame-pointer $SRCS -o harness_asan
./harness_asan || rc=1
exit $rc
