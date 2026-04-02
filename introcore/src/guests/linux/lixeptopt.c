/*
 * Copyright (c) 2020 Bitdefender
 * SPDX-License-Identifier: Apache-2.0
 */
#include "lixeptopt.h"

#include "glue.h"
#include "guests.h"

static const char *
IntLixEptOptLogTag(
    _In_opt_ const char *Tag
    )
{
    return (NULL != Tag && '\0' != *Tag) ? Tag : "LIX-EPT";
}

void
IntLixEptOptRequestOpenBestEffort(
    _In_ QWORD Address,
    _In_ BYTE AccessType,
    _In_ DWORD WindowMs,
    _In_ DWORD Family,
    _In_ DWORD Source,
    _In_opt_ const char *LogTag
    )
{
    const DWORD reason = IntLixEptOptComposeReason(AccessType, Family, Source);
    const DWORD view = INVALID_EPTP_INDEX;

    INTSTATUS status = IntEptOptRequestOpen(view, Address, AccessType, WindowMs, reason, Family);

    if (!INT_SUCCESS(status) &&
        status != INT_STATUS_OPERATION_NOT_IMPLEMENTED &&
        status != INT_STATUS_NOT_SUPPORTED)
    {
        WARNING("[%s] IntEptOptRequestOpen failed gpa=0x%016llx view=%u access=0x%x family=%u source=%u: 0x%08x\n",
                IntLixEptOptLogTag(LogTag), Address, view, AccessType, Family, Source, status);
    }
}

void
IntLixEptOptHookLifecycleUpdateBestEffort(
    _In_ QWORD Address,
    _In_ SIZE_T Length,
    _In_ BYTE AccessType,
    _In_ DWORD Family,
    _In_ DWORD Mode,
    _In_ BOOLEAN Register,
    _In_opt_ const char *LogTag
    )
{
    if (0 == Address || 0 == Length)
    {
        return;
    }

    if (INVALID_EPTP_INDEX == gGuest.UntrustedEptIndex)
    {
        return;
    }

    const DWORD view = gGuest.UntrustedEptIndex;
    const QWORD end = Address + (QWORD)Length - 1;

    for (QWORD va = (Address & PAGE_MASK); va <= (end & PAGE_MASK); va += PAGE_SIZE)
    {
        QWORD gpa = 0;
        INTSTATUS status = IntTranslateVirtualAddress(va, gGuest.Mm.SystemCr3, &gpa);
        if (!INT_SUCCESS(status))
        {
            continue;
        }

        status = Register
                 ? IntEptOptRegisterHookPage(view, gpa, AccessType, Family, Mode)
                 : IntEptOptUnregisterHookPage(view, gpa, AccessType, Family, Mode);

        if (!INT_SUCCESS(status) &&
            status != INT_STATUS_OPERATION_NOT_IMPLEMENTED &&
            status != INT_STATUS_NOT_SUPPORTED)
        {
            WARNING("[%s] %s failed gva=0x%016llx gpa=0x%016llx view=%u access=0x%x family=%u mode=%u: 0x%08x\n",
                    IntLixEptOptLogTag(LogTag),
                    Register ? "IntEptOptRegisterHookPage" : "IntEptOptUnregisterHookPage",
                    va, gpa, view, AccessType, Family, Mode, status);
        }
    }
}

void
IntLixEptOptGpaHookLifecycleUpdateBestEffort(
    _In_ QWORD Gpa,
    _In_ BYTE AccessType,
    _In_ DWORD Family,
    _In_ DWORD Mode,
    _In_ BOOLEAN Register,
    _In_opt_ const char *LogTag
    )
{
    if (0 == Gpa || INVALID_EPTP_INDEX == gGuest.UntrustedEptIndex)
    {
        return;
    }

    const DWORD view = gGuest.UntrustedEptIndex;
    INTSTATUS status = Register
                       ? IntEptOptRegisterHookPage(view, Gpa, AccessType, Family, Mode)
                       : IntEptOptUnregisterHookPage(view, Gpa, AccessType, Family, Mode);

    if (!INT_SUCCESS(status) &&
        status != INT_STATUS_OPERATION_NOT_IMPLEMENTED &&
        status != INT_STATUS_NOT_SUPPORTED)
    {
        WARNING("[%s] %s failed gpa=0x%016llx view=%u access=0x%x family=%u mode=%u: 0x%08x\n",
                IntLixEptOptLogTag(LogTag),
                Register ? "IntEptOptRegisterHookPage" : "IntEptOptUnregisterHookPage",
                Gpa, view, AccessType, Family, Mode, status);
    }
}
