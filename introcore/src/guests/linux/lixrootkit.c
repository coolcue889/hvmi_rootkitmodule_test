/*
 * Linux rootkit monitoring – skeleton implementation.
 *
 * This file currently wires basic lifecycle and a first event entry
 * point (commit_creds detour) into introcore. Detection logic will
 * be filled in gradually; for now we only log that the plumbing
 * works end‑to‑end.
 */

#include "lixrootkit.h"
#include "lixprocess.h"
#include "lixcred.h"
#include "alerts.h"
#include "lixrk_baseline.h"
#include "lixrk_views.h"
#include "lixrk_detector.h"

#include <string.h>     // for strncpy
#include "guests.h"
#include "introcore.h"  // IntVirtMemMap / IntVirtMemUnmap

// Simple internal flag to avoid doing work when the subsystem is
// disabled or failed to initialize.
static BOOLEAN gLixRootkitInitialized = FALSE;

static void
IntLixRootkitReportCommitCredsTestEvent(
    _In_ QWORD TaskGva,
    _In_ QWORD OldCredGva,
    _In_ QWORD NewCredGva,
    _In_ QWORD CallerRip
    )
///
/// @brief  构造并发送一个针对 commit_creds 的 Rootkit 测试事件。
///
/// 目前只用来验证事件通路是否打通：introcore -> daemon 日志。
///
{
    const LIX_TASK_OBJECT *pTask = IntLixTaskFindByGva(TaskGva);
    if (NULL == pTask)
    {
        return;
    }

    //
    // 跳过内核 idle/内核线程: pid=0 或 KernelMode=1 的任务属于内核内部管理线程,
    // 不作为用户态提权/隐藏的检测对象, 否则会在正常内核路径上产生大量噪音。
    //
    if (0 == pTask->Pid || pTask->KernelMode)
    {
        return;
    }

    //
    // 仅在“从非 root → root”的明显提权模式下触发测试事件。
    // 这里使用 struct cred 中的 uid/euid/fsuid 等字段来粗略判断 root 身份。
    //
    typedef struct _LIX_RK_INTERNAL_CRED_VIEW
    {
        int usage;
        unsigned int uid;
        unsigned int guid;
        unsigned int suid;
        unsigned int sgid;
        unsigned int euid;
        unsigned int egid;
        unsigned int fsuid;
        unsigned int fsgid;
    } LIX_RK_INTERNAL_CRED_VIEW;

    BOOLEAN oldValid = FALSE, newValid = FALSE;
    BOOLEAN oldRoot  = FALSE, newRoot  = FALSE;

    if (0 != OldCredGva)
    {
        LIX_RK_INTERNAL_CRED_VIEW *cOld = NULL;
        INTSTATUS status = IntVirtMemMap(
            OldCredGva,
            sizeof(*cOld),
            gGuest.Mm.SystemCr3,
            0,
            (void **)&cOld);
        if (INT_SUCCESS(status) && NULL != cOld)
        {
            oldRoot = (0 == cOld->uid)  ||
                      (0 == cOld->euid) ||
                      (0 == cOld->fsuid) ||
                      (0 == cOld->suid);

            oldValid = TRUE;
            IntVirtMemUnmap((void **)&cOld);
        }
    }

    if (0 != NewCredGva)
    {
        LIX_RK_INTERNAL_CRED_VIEW *cNew = NULL;
        INTSTATUS status = IntVirtMemMap(
            NewCredGva,
            sizeof(*cNew),
            gGuest.Mm.SystemCr3,
            0,
            (void **)&cNew);
        if (INT_SUCCESS(status) && NULL != cNew)
        {
            newRoot = (0 == cNew->uid)  ||
                      (0 == cNew->euid) ||
                      (0 == cNew->fsuid) ||
                      (0 == cNew->suid);

            newValid = TRUE;
            IntVirtMemUnmap((void **)&cNew);
        }
    }

    // 没有可靠的新凭证视图, 或者新凭证不是 root, 则不认定为“明显提权”。
    if (!newValid || !newRoot)
    {
        return;
    }

    // oldValid==TRUE 且 oldRoot==TRUE -> root->root 更新, 也不算“明显提权”。
    if (oldValid && oldRoot)
    {
        return;
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    // 填 Header 基本信息
    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action = introGuestNotAllowed;       // 先标成“不允许”，后续可调整策略
    pEvent->Header.Reason = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;                 // MITRE T1014 Rootkit

    // 事件语义：先当作“异常提权测试事件”
    pEvent->EventType = rkEventCredEscalation;
    pEvent->Severity  = 50;                             // TODO: 以后根据规则细化

    // Safe copy constant strings into fixed-size buffers.
    // NOTE: keep them short enough to avoid truncation.
    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
    strncpy(pEvent->RuleId, "RK-CRED-TEST", sizeof(pEvent->RuleId) - 1);
    strncpy(pEvent->RuleName, "test_commit_creds_path", sizeof(pEvent->RuleName) - 1);

    // 受害者：当前进程
    pEvent->Victim.Type = introObjectTypeProcess;
    IntAlertFillLixProcess(pTask, &pEvent->Victim.Process);

    // 行为来源：先留空/占位，后续可以通过 CallerRip 映射到模块
    pEvent->Originator.Type = introObjectTypeInternal;

    // 简单描述，方便在 daemon 侧直接打印
    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "commit_creds test event: pid=%d task=0x%016llx oldCred=0x%016llx "
             "newCred=0x%016llx callerRip=0x%016llx",
             pTask->Pid, pTask->Gva, OldCredGva, NewCredGva, CallerRip);

    pEvent->ChangeSummary.OldValue = OldCredGva;
    pEvent->ChangeSummary.NewValue = NewCredGva;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation) failed: 0x%08x\n", status);
    }
}

INTSTATUS
IntLixRootkitInit(
    void
    )
{
    INTSTATUS status;

    // Initialize the baseline subsystem first. If this fails we log the
    // error but still allow the rootkit module to initialize so that
    // behavior-only detectors can be exercised.
    status = IntLixRkBaselineInit();
    if (!INT_SUCCESS(status))
    {
        ERROR("[ERROR] IntLixRkBaselineInit failed: 0x%08x\n", status);
        // Do not return here; allow partial functionality.
    }

    gLixRootkitInitialized = TRUE;

    LOG("[LIX-RK] Linux rootkit monitoring subsystem initialized.\n");

    //
    // 如果静态锚点已经启用（例如 daemon 在 guest 启动后加载了 T0 并执行 !rk_bl_enable），
    // 则在 guest 初始化完成的这一确定时刻立即执行一次完整的锚点检查，以便安装函数前缀
    // EPT WRITE hook，而无需等待定时器或其它事件。若此时尚未启用 (pending flag 为 FALSE)，
    // 但稍后启用了，也会通过 gLixRkInitialCheckPending 由其它路径触发检查。
    //
    {
        BOOLEAN needInitialCheck = FALSE;

        if (IntLixRkBaselineConsumeInitialCheckPending())
        {
            needInitialCheck = TRUE;
        }
        else if (IntLixRkBaselineIsEnabled())
        {
            needInitialCheck = TRUE;
        }

        LOG("[LIX-RK-BL] Rootkit init baseline check: enabled=%d needInitialCheck=%d\n",
            IntLixRkBaselineIsEnabled(), needInitialCheck);

        if (needInitialCheck)
        {
            status = IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourcePeriodic, NULL);
            if (!INT_SUCCESS(status) && status != INT_STATUS_NOT_NEEDED_HINT)
            {
                WARNING("[LIX-RK-BL] Initial baseline check in rootkit init failed: 0x%08x\n",
                        status);
            }
            else
            {
                LOG("[LIX-RK-BL] Initial baseline check in rootkit init completed (status=0x%08x).\n",
                    status);
            }
        }
        else
        {
            LOG("[LIX-RK-BL] Rootkit init baseline check skipped (no pending request).\n");
        }
    }

    return INT_STATUS_SUCCESS;
}


void
IntLixRootkitUninit(
    void
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    gLixRootkitInitialized = FALSE;

    // Tear down baseline state.
    IntLixRkBaselineUninit();

    LOG("[LIX-RK] Linux rootkit monitoring subsystem uninitialized.\n");
}

BOOLEAN
IntLixRootkitIsInitialized(
    void
    )
{
    return gLixRootkitInitialized;
}


// 周期性静态锚点检查的间隔（秒）。在将大部分锚点改为周期性检查之后, 适当缩短
// 周期以减少检测延迟, 同时保留事件驱动的 EPT hook 仅覆盖少数高价值函数。
// 这里采用约 10 秒级别的兜底周期。
#define LIX_RK_PERIODIC_ANCHOR_CHECK_INTERVAL_SEC   10u

// 进程/模块交叉视图检查相比锚点检查更加“重”, 包含全表扫描与 O(N^2) 差集。
// 在嵌套虚拟化环境或资源有限场景下, 每秒运行一次会给 guest 带来明显压力。
// 因此单独设置较长的周期, 例如 60 秒, 用于降低总体开销。
#define LIX_RK_CROSSVIEW_CHECK_INTERVAL_SEC         60u


void
IntLixRootkitPeriodicCheck(
    void
    )
{
    static QWORD sLastAnchorCheckTick     = 0;
    static QWORD sLastCrossViewCheckTick = 0;

    if (!gLixRootkitInitialized)
    {
        return;
    }

    //
    // 1) 静态锚点完整性检查 (T0 vs 当前值)。
    //
    //    为了降低性能开销，这里不再在每个 timer tick 上运行完整扫描，而是基于
    //    全局 gGuest.TimerCalls 与 IG_TIMER_FREQUENCY 做“几分钟一次”的兜底检查。
    //    绝大多数情况下仍然依赖 EPT/MSR/写事件驱动的局部检查。
    //
    const QWORD intervalTicks =
        (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_PERIODIC_ANCHOR_CHECK_INTERVAL_SEC;

    if (IntLixRkBaselineConsumeInitialCheckPending())
    {
        IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourcePeriodic, NULL);
    }

    if (0 == sLastAnchorCheckTick ||
        (gGuest.TimerCalls - sLastAnchorCheckTick) >= intervalTicks)
    {
        sLastAnchorCheckTick = gGuest.TimerCalls;

        IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourcePeriodic, NULL);
    }

    //
    // 2) 交叉视图构建 + 简单差集检测。
    //
    //    这部分逻辑开销明显高于静态锚点检查，因此使用单独的、更长的周期控制，
    //    避免每个 timer tick 都进行全量扫描而拖慢 guest。
    //
    const QWORD crossViewIntervalTicks =
        (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_CROSSVIEW_CHECK_INTERVAL_SEC;

    if (0 == sLastCrossViewCheckTick ||
        (gGuest.TimerCalls - sLastCrossViewCheckTick) >= crossViewIntervalTicks)
    {
        sLastCrossViewCheckTick = gGuest.TimerCalls;

        LIX_RK_PROCESS_VIEWS *procViews = NULL;
        INTSTATUS status = IntLixRkBuildProcessViews(&procViews);
        if (INT_SUCCESS(status) && procViews != NULL)
        {
            // 进程交叉视图差集检测（当前实现为简单 O(N^2) diff）
            IntLixRkDetectProcessCrossView(procViews);

            IntLixRkFreeProcessViews(&procViews);
        }

        LIX_RK_MODULE_VIEWS *modViews = NULL;
        status = IntLixRkBuildModuleViews(&modViews);
        if (INT_SUCCESS(status) && modViews != NULL)
        {
            // 模块交叉视图差集检测
            IntLixRkDetectModuleCrossView(modViews);

            IntLixRkFreeModuleViews(&modViews);
        }
    }
}



void
IntLixRootkitOnCommitCreds(
    _In_ QWORD TaskGva,
    _In_ QWORD OldCredGva,
    _In_ QWORD NewCredGva,
    _In_ QWORD CallerRip
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    // 现有调试日志保留
    LOG("[LIX-RK] commit_creds called for task 0x%016llx: old_cred=0x%016llx,"
        " new_cred=0x%016llx, caller RIP=0x%016llx\n",
        TaskGva, OldCredGva, NewCredGva, CallerRip);

    // 暂时总是发一个“测试事件”，验证通路
    IntLixRootkitReportCommitCredsTestEvent(TaskGva,
                                            OldCredGva,
                                            NewCredGva,
                                            CallerRip);
}
