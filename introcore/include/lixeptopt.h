/*
 * Shared Linux EPT optimization helpers.
 *
 * These helpers keep OPEN/REARM lifecycle integration consistent across
 * Linux subsystems (baseline/idt/kernel/module/vdso) while preserving
 * best-effort behavior when glue support is missing.
 */

#ifndef _LIXEPTOPT_H_
#define _LIXEPTOPT_H_

#include "introtypes.h"

#define LIX_EPT_OPT_REASON_ACCESS_MASK  0x7U
#define LIX_EPT_OPT_REASON_FAMILY_SHIFT 16U
#define LIX_EPT_OPT_REASON_SOURCE_SHIFT 24U

static inline DWORD
IntLixEptOptComposeReason(
    _In_ BYTE AccessType,
    _In_ DWORD Family,
    _In_ DWORD Source
    )
{
    return ((DWORD)AccessType & LIX_EPT_OPT_REASON_ACCESS_MASK) |
           ((Family & 0xFFU) << LIX_EPT_OPT_REASON_FAMILY_SHIFT) |
           ((Source & 0xFFU) << LIX_EPT_OPT_REASON_SOURCE_SHIFT);
}

void
IntLixEptOptRequestOpenBestEffort(
    _In_ QWORD Address,
    _In_ BYTE AccessType,
    _In_ DWORD WindowMs,
    _In_ DWORD Family,
    _In_ DWORD Source,
    _In_opt_ const char *LogTag
    );

void
IntLixEptOptHookLifecycleUpdateBestEffort(
    _In_ QWORD Address,
    _In_ SIZE_T Length,
    _In_ BYTE AccessType,
    _In_ DWORD Family,
    _In_ DWORD Mode,
    _In_ BOOLEAN Register,
    _In_opt_ const char *LogTag
    );

void
IntLixEptOptGpaHookLifecycleUpdateBestEffort(
    _In_ QWORD Gpa,
    _In_ BYTE AccessType,
    _In_ DWORD Family,
    _In_ DWORD Mode,
    _In_ BOOLEAN Register,
    _In_opt_ const char *LogTag
    );

#endif // _LIXEPTOPT_H_
