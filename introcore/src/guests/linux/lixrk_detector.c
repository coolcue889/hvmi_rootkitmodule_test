/*
 * Linux rootkit detector – cross‑view diff rules (skeleton).
 *
 * This file implements simple cross‑view diff detectors for processes and
 * modules. For now it only looks for entries that are present in the
 * physical view but missing from the logical view and emits Rootkit
 * events. The quality of the detection depends on how "physical" views
 * are populated; at the moment physical views are placeholders mirroring
 * the logical view, so no differences will be found – but the plumbing
 * is ready for future enhancements.
 */

#include "lixrk_detector.h"

#include "alerts.h"
#include "guests.h"
#include "lixprocess.h"

//
// Helpers to emit Rootkit events.
//

static void
IntLixRkReportHiddenProcess(
    _In_ const LIX_RK_PROCESS_ENTRY *Entry
    )
{
    //
    // 过滤典型的 CPU idle 线程:
    //  - 仅来自 runqueue 近似视图 (src = rq)
    //  - pid = 0, tgid = 0
    //  - 运行在内核态, CR3 = 0
    //
    // 这些线程是调度器内部使用的“空转”任务, 即使在逻辑视图中缺失, 也不应被视为
    // 隐藏进程候选, 否则会造成高频误报。
    //
    // 注意: 这里选择基于典型 idle 特征做过滤, 理论上非常针对性的 rootkit 可以伪装
    // 出相同特征来逃避这一条规则; 不过这种对手在其它检测面 (inline hook、静态锚点、
    // cred 提权等) 仍然会暴露, 工程上接受这部分风险以换取更干净的告警信号。
    //
    if ((Entry->Source & 0x02) != 0 &&       // 来自 runqueue 视图
        Entry->KernelMode &&                 // 内核线程
        0 == Entry->Pid && 0 == Entry->Tgid &&  // pid0 / tgid0
        0 == Entry->Cr3)                     // 常见 idle CR3 形态
    {
        // 认为是正常的 CPU idle 线程, 直接忽略。
        return;
    }

    //
    // 内核 idle 进程 (init_task, 通常 pid=0/tgid=0, kernel=1) 是调度器的内部线程,
    // 不应被视为隐藏进程候选。这里仅对真实的 init_task 进行豁免；任何其它伪装成
    // pid=0/tgid=0 的 task_struct 仍会被视为可疑。
    //
    if (0 == Entry->Pid && 0 == Entry->Tgid && Entry->KernelMode)
    {
        QWORD initTask = 0;
        INTSTATUS status = IntLixGetInitTask(&initTask);

        if (INT_SUCCESS(status) && initTask == Entry->TaskGva)
        {
            // 这是内核的 init_task/idle 线程, 跳过。
            return;
        }

        // 若 TaskGva 与 init_task 不一致, 则认为是可疑伪装, 继续按隐藏进程处理。
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;

    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventHiddenProcess;

    //
    // 如果该 hidden process 是通过 runqueue 视图发现的（Source bit1 置位），
    // 说明它当前/最近正在 CPU 上调度运行，可视为更高风险，轻微提高 severity。
    //
    if (Entry->Source & 0x02)
    {
        pEvent->Severity = 90;
    }
    else
    {
        pEvent->Severity = 80;
    }

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-PROC-HIDE",   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "hidden_process", sizeof(pEvent->RuleName) - 1);

    pEvent->Victim.Type     = introObjectTypeProcess;
    pEvent->Originator.Type = introObjectTypeInternal;

    const char *srcStr = "unknown";
    switch (Entry->Source & 0x03)
    {
        case 0x01: srcStr = "life"; break;            // 仅生命周期视图
        case 0x02: srcStr = "rq";   break;            // 仅 runqueue 近似视图
        case 0x03: srcStr = "life|rq"; break;         // 同时出现在两者中
        default:   srcStr = "unknown"; break;
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "hidden process candidate: pid=%u tgid=%u task_gva=0x%016llx cr3=0x%016llx kernel=%u src=%s",
             Entry->Pid, Entry->Tgid, Entry->TaskGva, Entry->Cr3,
             Entry->KernelMode ? 1u : 0u, srcStr);

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = 0;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/hidden_process) failed: 0x%08x\n",
                status);
    }
}


static void
IntLixRkReportHiddenModule(
    _In_ const LIX_RK_MODULE_ENTRY *Entry
    )
{
    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;

    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventHiddenModule;
    pEvent->Severity  = 80;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-MOD-HIDE",   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "hidden_module", sizeof(pEvent->RuleName) - 1);

    pEvent->Victim.Type     = introObjectTypeKmModule;
    pEvent->Originator.Type = introObjectTypeInternal;

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "hidden module candidate: core_base=0x%016llx core_size=0x%x name='%s'",
             Entry->CoreBase, Entry->CoreSize, Entry->Name);

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = 0;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/hidden_module) failed: 0x%08x\n",
                status);
    }
}


//
// Public detectors.
//

INTSTATUS
IntLixRkDetectProcessCrossView(
    _In_ const LIX_RK_PROCESS_VIEWS *Views
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    // Naive O(N^2) diff: for each physical‑view entry, check if there is a
    // matching logical‑view entry (by TaskGva). If not, report a candidate
    // hidden process.

    for (DWORD i = 0; i < Views->PhysicalCount; i++)
    {
        const LIX_RK_PROCESS_ENTRY *pPhys = &Views->Physical[i];
        BOOLEAN found = FALSE;

        for (DWORD j = 0; j < Views->LogicalCount; j++)
        {
            const LIX_RK_PROCESS_ENTRY *pLog = &Views->Logical[j];

            if (pLog->TaskGva == pPhys->TaskGva)
            {
                found = TRUE;
                break;
            }
        }

        if (!found)
        {
            IntLixRkReportHiddenProcess(pPhys);
        }
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkDetectModuleCrossView(
    _In_ const LIX_RK_MODULE_VIEWS *Views
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    // Same naive O(N^2) diff as above, keyed on CoreBase.

    for (DWORD i = 0; i < Views->PhysicalCount; i++)
    {
        const LIX_RK_MODULE_ENTRY *pPhys = &Views->Physical[i];
        BOOLEAN found = FALSE;

        for (DWORD j = 0; j < Views->LogicalCount; j++)
        {
            const LIX_RK_MODULE_ENTRY *pLog = &Views->Logical[j];

            if (pLog->CoreBase == pPhys->CoreBase)
            {
                found = TRUE;
                break;
            }
        }

        if (!found)
        {
            IntLixRkReportHiddenModule(pPhys);
        }
    }

    return INT_STATUS_SUCCESS;
}
