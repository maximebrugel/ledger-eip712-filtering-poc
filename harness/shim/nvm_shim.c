// Writable host stand-in for N_storage_real.
//
// shared_context.h declares `extern const internalStorage_t N_storage_real;`
// because on device the struct lives in NVM and is only mutated through the
// nvm_write() syscall. Defining a non-const object against that extern is a
// hard compile error (conflicting types), and writing through a cast into a
// const object lands in read-only .rodata on macOS (segfault). The harness
// needs to flip dataAllowed/contractDetails per test, so this TU — which
// deliberately does NOT include shared_context.h — defines a writable symbol
// with the identical layout. harness.c _Static_asserts the size matches the
// real type. (Cross-TU type mismatch is invisible to the C linker; the layout
// is what matters, and all fields are bool.)

#include <stdbool.h>

typedef struct {
    bool dataAllowed;
    bool contractDetails;
    bool displayNonce;
    bool verbose_eip712;
    // HAVE_TRANSACTION_CHECKS / HAVE_GATING_SUPPORT are not defined in this
    // build, matching the harness compile flags.
    bool eip7702_enable;
    bool displayHash;
    bool initialized;
} internalStorage_mirror_t;

internalStorage_mirror_t N_storage_real;
