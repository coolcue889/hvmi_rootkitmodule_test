/*
 * Limited eBPF behavior view (CV-11, lightweight version).
 *
 * This file wires a detour on sys_bpf/__x64_sys_bpf into the Linux
 * rootkit monitoring subsystem. The goal is not to build a full
 * bpf_prog/bpf_map cross-view, but to collect basic statistics on
 * sensitive BPF commands (prog_load/attach/raw_tp/link_create) per
 * process and surface suspicious usage as rootkit events.
 */

#include "lixrootkit.h"
#include "lixprocess.h"
#include "guests.h"


INTSTATUS
IntLixBpfSyscallHandle(
    _In_ void *Detour
    )
///
/// @brief Detour handler for __x64_sys_bpf / sys_bpf.
///
/// Guest-side detour passes:
///  - R8  = current task GVA (preferred path) or int cmd (legacy path);
///  - R9  = int cmd or union bpf_attr *attr;
///  - R10 = union bpf_attr *attr when current task GVA is provided;
/// Introcore uses the current RIP as CallerRip in order to provide
/// some context if needed. The heavy lifting (scoring / alerts) is
/// delegated to the rootkit module.
///
{
    UNREFERENCED_PARAMETER(Detour);

    if (IntLixRootkitIsInitialized())
    {
        LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);
        DWORD cmd = 0;
        QWORD attrGva = 0;
        const QWORD callerRip = gVcpu->Regs.Rip;
        const QWORD currentTaskGva = gVcpu->Regs.R8;

        if (IS_KERNEL_POINTER_LIX(currentTaskGva))
        {
            cmd = (DWORD)gVcpu->Regs.R9;
            attrGva = gVcpu->Regs.R10;

            if (NULL == pTask)
            {
                pTask = IntLixTaskFindByGva(currentTaskGva);
            }
        }
        else
        {
            cmd = (DWORD)gVcpu->Regs.R8;
            attrGva = gVcpu->Regs.R9;
        }

        if (pTask != NULL && !pTask->KernelMode && 0 != pTask->Pid)
        {
            IntLixRootkitOnBpfSyscall(pTask, cmd, attrGva, callerRip);
        }
    }

    return INT_STATUS_SUCCESS;
}
