/*
 * Netfilter-related detour handlers (CV-8 behavior view).
 *
 * These callbacks are wired to in-guest detours on nf_register_net_hook /
 * nf_unregister_net_hook and forward lightweight context to the Linux
 * rootkit monitoring subsystem. Detection logic itself lives in
 * lixrootkit.c in order to keep all high-level rootkit events in one
 * place.
 */

#include "lixrootkit.h"
#include "lixprocess.h"
#include "guests.h"


INTSTATUS
IntLixNfRegisterNetHookHandle(
    _In_ void *Detour
    )
///
/// @brief Detour handler for nf_register_net_hook.
///
/// Guest-side detour passes:
///  - R8  = struct net *net;
///  - R9  = const struct nf_hook_ops *ops;
/// Introcore uses the current RIP as CallerRip in order to infer the
/// originator module.
///
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD netGva    = gVcpu->Regs.R8;
    const QWORD opsGva    = gVcpu->Regs.R9;
    const QWORD callerRip = gVcpu->Regs.Rip;

    IntLixRootkitOnNfRegisterHook(pTask, netGva, opsGva, callerRip);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixNfUnregisterNetHookHandle(
    _In_ void *Detour
    )
///
/// @brief Detour handler for nf_unregister_net_hook.
///
/// Guest-side detour passes the same arguments layout as
/// IntLixNfRegisterNetHookHandle.
///
{
    UNREFERENCED_PARAMETER(Detour);

    if (!IntLixRootkitIsInitialized())
    {
        return INT_STATUS_SUCCESS;
    }

    LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);

    const QWORD netGva    = gVcpu->Regs.R8;
    const QWORD opsGva    = gVcpu->Regs.R9;
    const QWORD callerRip = gVcpu->Regs.Rip;

    IntLixRootkitOnNfUnregisterHook(pTask, netGva, opsGva, callerRip);

    return INT_STATUS_SUCCESS;
}

