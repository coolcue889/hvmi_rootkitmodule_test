/*
 * Tracing-related detour handlers (ftrace/kprobe registration behavior view).
 *
 * These callbacks are wired to in-guest detours on:
 *   - register_ftrace_function / unregister_ftrace_function
 *   - register_kprobe / unregister_kprobe
 *   - register_kretprobe* / unregister_kretprobe*
 *
 * The goal is "strong identification" of tracing usage at the registration
 * APIs (low frequency), not on the hot-path tracing callbacks.
 */

#include "lixrootkit.h"
#include "lixprocess.h"
#include "guests.h"
#include "kernvm.h"


QWORD
IntLixDetourGetCallerRip(void)
{
    const QWORD rsp = gVcpu->Regs.Rsp;

    //
    // Best-effort callsite attribution:
    //  - VMEXIT occurs inside the shared in-guest vmcall helper (detour page), so RIP points to the detour page.
    //  - Stack top contains a mix of saved registers + multiple return addresses; scan a small window and return
    //    the first address that looks like a code address belonging to a driver (kernel/module), but not the
    //    detour page itself.
    //
    BYTE stackBuf[0x100];
    INTSTATUS status = IntKernVirtMemRead(rsp, sizeof(stackBuf), stackBuf, NULL);
    if (INT_SUCCESS(status))
    {
        const QWORD detourStart = gLixGuest->MmAlloc.Detour.Code.Address;
        const QWORD detourLen   = gLixGuest->MmAlloc.Detour.Code.Length;

        const QWORD *q = (const QWORD *)stackBuf;
        const DWORD count = (DWORD)(sizeof(stackBuf) / sizeof(QWORD));

        for (DWORD i = 0; i < count; i++)
        {
            const QWORD cand = q[i];

            if (!IS_KERNEL_POINTER_LIX(cand))
            {
                continue;
            }

            if (IN_RANGE_LEN(cand, detourStart, detourLen))
            {
                continue;
            }

            KERNEL_DRIVER *pDrv = IntDriverFindByAddress(cand);
            if (NULL == pDrv)
            {
                continue;
            }

            if (pDrv->Lix.Initialized)
            {
                if (IN_RANGE_LEN(cand, pDrv->Lix.CoreLayout.Base, pDrv->Lix.CoreLayout.RoSize))
                {
                    return cand;
                }
            }
            else
            {
                if (IN_RANGE_LEN(cand, pDrv->Lix.InitLayout.Base, pDrv->Lix.InitLayout.Size))
                {
                    return cand;
                }
            }
        }
    }

    //
    // Fallback: keep the old behavior for robustness (even if attribution is less accurate).
    //
    QWORD callerRip = 0;
    (void)IntKernVirtMemFetchQword(rsp, &callerRip);
    if (0 == callerRip)
    {
        callerRip = gVcpu->Regs.Rip;
    }

    return callerRip;
}


INTSTATUS
IntLixFtraceRegisterFunctionHandle(
    _In_ void *Detour
    )
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    const LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD opsGva = gVcpu->Regs.R8;
    const QWORD callerRip = IntLixDetourGetCallerRip();

    IntLixRootkitOnFtraceRegisterFunction(pTask, opsGva, callerRip);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixFtraceUnregisterFunctionHandle(
    _In_ void *Detour
    )
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    const LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD opsGva = gVcpu->Regs.R8;
    const QWORD callerRip = IntLixDetourGetCallerRip();

    IntLixRootkitOnFtraceUnregisterFunction(pTask, opsGva, callerRip);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixKprobeRegisterHandle(
    _In_ void *Detour
    )
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    const LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD kprobeGva = gVcpu->Regs.R8;
    const QWORD callerRip = IntLixDetourGetCallerRip();

    IntLixRootkitOnKprobeRegister(pTask, kprobeGva, callerRip);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixKprobeUnregisterHandle(
    _In_ void *Detour
    )
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    const LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD kprobeGva = gVcpu->Regs.R8;
    const QWORD callerRip = IntLixDetourGetCallerRip();

    IntLixRootkitOnKprobeUnregister(pTask, kprobeGva, callerRip);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixKretprobeRegisterHandle(
    _In_ void *Detour
    )
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    const LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD kretprobeGva = gVcpu->Regs.R8;
    const QWORD callerRip = IntLixDetourGetCallerRip();

    IntLixRootkitOnKretprobeRegister(pTask, kretprobeGva, callerRip);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixKretprobeUnregisterHandle(
    _In_ void *Detour
    )
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    const LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD kretprobeGva = gVcpu->Regs.R8;
    const QWORD callerRip = IntLixDetourGetCallerRip();

    IntLixRootkitOnKretprobeUnregister(pTask, kretprobeGva, callerRip);

    return INT_STATUS_SUCCESS;
}
