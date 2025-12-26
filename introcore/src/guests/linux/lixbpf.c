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
///  - R8  = int cmd;
///  - R9  = union bpf_attr *attr;
/// Introcore uses the current RIP as CallerRip in order to provide
/// some context if needed. The heavy lifting (scoring / alerts) is
/// delegated to the rootkit module.
///
{
    UNREFERENCED_PARAMETER(Detour);

    // 暂时只做最小化采样，先验证 detour 稳定性；后续再启用具体逻辑。
    if (IntLixRootkitIsInitialized())
    {
        LIX_TASK_OBJECT *pTask = IntLixTaskGetCurrent(IG_CURRENT_VCPU);
        const DWORD cmd      = (DWORD)gVcpu->Regs.R8;
        const QWORD attrGva  = gVcpu->Regs.R9;
        const QWORD callerRip = gVcpu->Regs.Rip;

        // 仅在任务存在且非内核线程时上报，避免空指针或早期初始化阶段的风险。
        if (pTask != NULL && !pTask->KernelMode && 0 != pTask->Pid)
        {
            IntLixRootkitOnBpfSyscall(pTask, cmd, attrGva, callerRip);
        }
    }

    return INT_STATUS_SUCCESS;
}
