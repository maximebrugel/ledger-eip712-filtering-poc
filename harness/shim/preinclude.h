// Forced-include for the harness: decls the app units pick up transitively
// on device (via os_io_seproxyhal.h / io.h / os_seed.h) that the mock os.h does
// not provide.
#pragma once

#include <stddef.h>
#include "decorators.h"   // SYSCALL (empty on host)
#include "ox_ec.h"        // CX_CURVE_* ids, CX_ECCINFO_*
#include "cx.h"           // curve ids, cx types
#include "cx_errors.h"    // CX_CHECK, CX_ASSERT, cx_err_t

// os_seed.h static-inline wrappers are real functions in this harness:
cx_err_t os_derive_bip32_no_throw(cx_curve_t curve,
                                  const unsigned int *path,
                                  unsigned int path_len,
                                  unsigned char *raw_privkey,
                                  unsigned char *chain_code);

cx_err_t os_derive_bip32_with_seed_no_throw(unsigned int derivation_mode,
                                            cx_curve_t curve,
                                            const unsigned int *path,
                                            unsigned int path_len,
                                            unsigned char raw_privkey[static 64],
                                            unsigned char *chain_code,
                                            unsigned char *seed,
                                            unsigned int seed_len);

// From os_seed.h (not included on host; mocks shadow os.h):
#ifndef HDW_NORMAL
#define HDW_NORMAL         0
#define HDW_ED25519_SLIP10 1
#define HDW_SLIP21         2
#endif

#ifndef OS_IO_SEPH_BUFFER_SIZE
#define OS_IO_SEPH_BUFFER_SIZE 273  // harness-local; exact size irrelevant to the checks
#endif

#include "os_io_legacy.h"  // IO_ASYNCH_REPLY, IO_RETURN_AFTER_TX
#include "os_io.h"         // OS_IO_BUFFER_SIZE, G_io_tx_buffer decl

// lcx_ecdomain.h is not in the host include set; crypto_helpers.c calls this:
cx_err_t cx_ecdomain_parameters_length(cx_curve_t curve, size_t *length);

// os.h on device; the mock os.h does not define it (lists.c, network code):
#ifndef PIC
#define PIC(x) (x)
#endif

#include "os_utils.h"  // U4BE_ENCODE / U2BE_ENCODE

// App version normally injected by the Makefile (app-ethereum/Makefile):
#ifndef MAJOR_VERSION
#define MAJOR_VERSION 1
#define MINOR_VERSION 22
#define PATCH_VERSION 5
#endif

// macOS libc lacks explicit_bzero; harness.c provides an instrumented one.
void explicit_bzero(void *, size_t);

// Optional printf debugging of the real app units (-DHARNESS_DEBUG_PRINTF).
// os_print.h defines PRINTF(...) to nothing unless HAVE_PRINTF; pull it in
// (pragma-once) so the redefinition below sticks for every TU.
#ifdef HARNESS_DEBUG_PRINTF
#include "os_print.h"
#undef PRINTF
#include <stdio.h>
#define PRINTF(...) fprintf(stderr, __VA_ARGS__)
#endif

// Device-only entry points the linked units reference; defined in harness.c.
void os_sched_exit(unsigned int exit_code);

// os_pki.h is entirely behind HAVE_LEDGER_PKI, and enabling it drags the full
// device curve matrix (os_pki.h:156 needs CX_CURVE_TWISTED_EDWARDS_END, which
// does not exist in the host curve set — same workaround class as the T-4
// harness). The app only needs these two usage IDs from it (values verified
// against os_pki.h:88,86):
#ifndef CERTIFICATE_PUBLIC_KEY_USAGE_COIN_META
#define CERTIFICATE_PUBLIC_KEY_USAGE_COIN_META 0x08
#endif
#ifndef CERTIFICATE_PUBLIC_KEY_USAGE_NFT_METADATA
#define CERTIFICATE_PUBLIC_KEY_USAGE_NFT_METADATA 0x03
#endif
