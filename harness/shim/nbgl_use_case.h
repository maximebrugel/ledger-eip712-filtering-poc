// Minimal host stand-in for the SDK's nbgl_use_case.h (the app's unit-test
// mock at app-ethereum/tests/unit/mocks/nbgl_use_case.h reduces the pair types
// to `char` and cannot compile the REAL ui_utils.c / ui_sign_message.c).
// Struct layouts and enum values are copied VERBATIM from
// ledger-secure-sdk @ e77602df lib_nbgl/include/{nbgl_use_case,nbgl_content}.h,
// trimmed only in pointer-target types that the linked units never dereference
// (declared as opaque). This TU-local view is consistent for every consumer.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nbgl_types.h"  // nbgl_icon_details_t

// ---- callbacks (signatures as in the SDK, param names omitted) -------------
typedef void (*nbgl_callback_t)(void);
typedef void (*nbgl_choiceCallback_t)(bool);

// ---- nbgl_content.h: tag/value pairs (verbatim layout) ---------------------
struct nbgl_contentTagValueList_s;
typedef bool (*nbgl_contentTagValueCallback_t)(uint8_t,
                                               struct nbgl_contentTagValueList_s *,
                                               bool,
                                               nbgl_callback_t);
typedef void (*nbgl_contentActionCallback_t)(uint8_t, uint8_t);

typedef struct {
    const char *item;   ///< string giving the tag name
    const char *value;  ///< string giving the value name
    union {
        const nbgl_icon_details_t *valueIcon;
        const void *extension;
    };
    uint8_t forcePageStart : 1;
    uint8_t centeredInfo : 1;
    uint8_t aliasValue : 1;
} nbgl_contentTagValue_t;

typedef struct nbgl_contentTagValueList_s {
    const nbgl_contentTagValue_t *pairs;
    nbgl_contentTagValueCallback_t callback;
    uint8_t nbPairs;
    uint8_t startIndex;
    bool hideEndOfLastLine;
    uint8_t nbMaxLinesForValue;
    uint8_t token;
    bool smallCaseForValue;
    bool wrapping;
    nbgl_contentActionCallback_t actionCallback;
} nbgl_contentTagValueList_t;

// ---- nbgl_use_case.h: operation/review types (verbatim values) -------------
typedef uint32_t nbgl_operationType_t;

typedef enum {
    TYPE_TRANSACTION = 0,
    TYPE_MESSAGE,
    TYPE_OPERATION
} nbgl_opType_t;

typedef enum {
    STATUS_TYPE_TRANSACTION_SIGNED = 0,
    STATUS_TYPE_TRANSACTION_REJECTED,
    STATUS_TYPE_MESSAGE_SIGNED,
    STATUS_TYPE_MESSAGE_REJECTED,
    STATUS_TYPE_OPERATION_SIGNED,
    STATUS_TYPE_OPERATION_REJECTED,
    STATUS_TYPE_ADDRESS_VERIFIED,
    STATUS_TYPE_ADDRESS_REJECTED,
} nbgl_reviewStatusType_t;

// ---- pre-defined warning types (verbatim values) ---------------------------
typedef enum {
    W3C_ISSUE_WARN = 0,
    W3C_RISK_DETECTED_WARN,
    W3C_THREAT_DETECTED_WARN,
    W3C_NO_THREAT_WARN,
    BLIND_SIGNING_WARN,
    GATED_SIGNING_WARN,
    NB_WARNING_TYPES
} nbgl_warningType_t;

// ---- warning struct (verbatim field set; pointed-to details are opaque) ----
typedef struct nbgl_warningDetails_s nbgl_warningDetails_t;
typedef struct nbgl_contentCenter_s nbgl_contentCenter_t;
typedef struct nbgl_preludeDetails_s nbgl_preludeDetails_t;
typedef struct nbgl_tipBox_s nbgl_tipBox_t;

typedef struct {
    uint32_t predefinedSet;
    const char *dAppProvider;
    const char *reportUrl;
    const char *reportProvider;
    const char *providerMessage;
    const nbgl_warningDetails_t *introDetails;
    const nbgl_warningDetails_t *reviewDetails;
    const nbgl_contentCenter_t *info;
    const nbgl_icon_details_t *introTopRightIcon;
    const nbgl_icon_details_t *reviewTopRightIcon;
    const nbgl_preludeDetails_t *prelude;
} nbgl_warning_t;

// ---- entry points stubbed by the harness -----------------------------------
// modifier flags for nbgl_operationType_t (verbatim from the SDK header)
#define REAL_TYPE_MASK      0xF
#define SKIPPABLE_OPERATION (1 << 4)
#define BLIND_OPERATION     (1 << 5)
#define RISKY_OPERATION     (1 << 6)

void nbgl_useCaseAdvancedReview(nbgl_operationType_t operationType,
                                const nbgl_contentTagValueList_t *tagValueList,
                                const nbgl_icon_details_t *icon,
                                const char *reviewTitle,
                                const char *reviewSubTitle,
                                const char *finishTitle,
                                const nbgl_tipBox_t *tipBox,
                                const nbgl_warning_t *warning,
                                nbgl_choiceCallback_t choiceCallback);

void nbgl_useCaseReviewStatus(nbgl_reviewStatusType_t reviewStatusType,
                              nbgl_callback_t quitCallback);
