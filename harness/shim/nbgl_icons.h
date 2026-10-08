// Host stand-in for the SDK's generated nbgl_icons.h: the real header maps
// semantic icon names to per-size glyph symbols (C_Review_64px etc.) whose
// definitions live in glyph files generated from PNGs — not linkable on host.
// The only icon the linked units reference is ICON_APP_REVIEW (via
// LARGE_REVIEW_ICON under SCREEN_SIZE_WALLET) in ui_sign_message.c; its
// address is taken, so a real (dummy) object must exist. The harness defines
// t6_shim_icon and never inspects its content.
#pragma once

#include "nbgl_types.h"

extern const nbgl_icon_details_t t6_shim_icon;

#define LARGE_REVIEW_ICON   t6_shim_icon
#define LARGE_WARNING_ICON  t6_shim_icon
#define LARGE_MULTISIG_ICON t6_shim_icon
