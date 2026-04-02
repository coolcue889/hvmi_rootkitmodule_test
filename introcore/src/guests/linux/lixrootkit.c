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
#include "lixrk_evidence.h"
#include "lixfiles.h"
#include "lixmodule.h"
#include "hook.h"
#include "hook_cr.h"
#include "lixksym.h"
#include "processor.h"

#include <string.h>     // for strncpy
#include <ctype.h>      // for isdigit
#include "guests.h"
#include "introcore.h"  // IntVirtMemMap / IntVirtMemUnmap
#include "drivers.h"    // KERNEL_DRIVER / IntDriverFindByAddress

// Simple internal flag to avoid doing work when the subsystem is
// disabled or failed to initialize.
static BOOLEAN gLixRootkitInitialized = FALSE;
// Whether to run periodic cross-view/behavior checks; default启用。
static BOOLEAN gLixRkViewsEnabled     = TRUE;
// CV-7 socket cross-view can be unstable on some guests; keep it disabled by default.
static BOOLEAN gLixRkCvSocketEnabled  = FALSE;

//
// CR0.WP monitoring: detect write-protect disable windows (often used by rootkits to patch ro-data/text).
//
static HOOK_CR *gLixRkCr0Hook = NULL;

// Simple throttle to avoid spamming in case of repeated CR0 writes.
static QWORD gLixRkLastCr0WpOffTick = 0;
static QWORD gLixRkLastCr0WpOffRip  = 0;

static BOOLEAN
IntLixRootkitShouldReportCr0WpOffThrottled(
    _In_ QWORD CallerRip
    )
{
    const QWORD now = gGuest.TimerCalls;
    const QWORD throttleTicks = (QWORD)IG_TIMER_FREQUENCY; // 1 second

    if (CallerRip == gLixRkLastCr0WpOffRip &&
        (0 != gLixRkLastCr0WpOffTick) &&
        (now - gLixRkLastCr0WpOffTick) < throttleTicks)
    {
        return FALSE;
    }

    gLixRkLastCr0WpOffTick = now;
    gLixRkLastCr0WpOffRip  = CallerRip;
    return TRUE;
}

static void
IntLixRootkitReportCr0WpOffEvent(
    _In_ QWORD OldValue,
    _In_ QWORD NewValue,
    _In_ QWORD CallerRip
    )
{
    KERNEL_DRIVER *pDrv = (0 != CallerRip) ? IntDriverFindByAddress(CallerRip) : NULL;
    const char *drvName = (NULL != pDrv && NULL != pDrv->Name && 0 != pDrv->NameLength)
                          ? (const char *)pDrv->Name
                          : "";

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    // CR0.WP disables kernel write-protect; treat as high-risk by default.
    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // Attach CPU context & current process for stable correlation on the daemon side.
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    if (0 != CallerRip && pEvent->Header.CpuContext.Valid)
    {
        pEvent->Header.CpuContext.Rip = CallerRip;
    }
    IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);

    pEvent->EventType = rkEventOther;
    pEvent->Severity  = 70;    // high-risk behavior, but may occur in benign patching scenarios

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
    strncpy(pEvent->RuleId,   "RK-CR0-WP",                 sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "cr0_write_protect_disable", sizeof(pEvent->RuleName) - 1);

    // Victim: internal (control register state).
    pEvent->Victim.Type = introObjectTypeInternal;

    // Originator: best-effort module attribution using the CR0 write RIP.
    if (NULL != pDrv)
    {
        pEvent->Originator.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(pDrv, &pEvent->Originator.Module);
    }
    else
    {
        pEvent->Originator.Type = introObjectTypeInternal;
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CR0.WP disabled: module='%s' callerRip=0x%016llx cr0=0x%016llx->0x%016llx",
             drvName,
             CallerRip,
             OldValue,
             NewValue);

    pEvent->ChangeSummary.OldValue = OldValue;
    pEvent->ChangeSummary.NewValue = NewValue;

    // Attach baseline/modifier info to enable trust/behavior policies.
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    (void)IntLixRkBaselineGetModifierInfoForDriver(pDrv, &modId, &trust, NULL);
    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    strlcpy(pEvent->ModifierName, drvName ? drvName : "unknown", sizeof(pEvent->ModifierName));

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerDetour);
    pEvent->Evidence.Behavior.Operation        = rkBehaviorCr0Wp;
    pEvent->Evidence.Behavior.CallerRip        = CallerRip;
    pEvent->Evidence.Behavior.CallerModuleBase = (NULL != pDrv) ? pDrv->BaseVa : 0;
    pEvent->Evidence.Behavior.Arg0             = OldValue;
    pEvent->Evidence.Behavior.Arg1             = NewValue;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/cr0_wp) failed: 0x%08x\n", status);
    }
}

static INTSTATUS
IntLixRootkitCr0WriteCallback(
    _In_opt_ void *Context,
    _In_ DWORD Cr,
    _In_ QWORD OldValue,
    _In_ QWORD NewValue,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_5;
    }

    *Action = introGuestAllowed;

    if (!gLixRootkitInitialized || 0 != Cr)
    {
        return INT_STATUS_SUCCESS;
    }

    const BOOLEAN oldWp = (0 != (OldValue & CR0_WP));
    const BOOLEAN newWp = (0 != (NewValue & CR0_WP));

    // Only report WP disable (1->0); WP enable is usually the restoration path.
    if (oldWp && !newWp)
    {
        const QWORD callerRip = gVcpu ? gVcpu->Regs.Rip : 0;
        if (IntLixRootkitShouldReportCr0WpOffThrottled(callerRip))
        {
            IntLixRootkitReportCr0WpOffEvent(OldValue, NewValue, callerRip);
        }
    }

    return INT_STATUS_SUCCESS;
}

//
// Runtime monitoring profile (simplified, fixed sets).
//  - Static anchor checks and EPT-triggered checks remain enabled/available as configured elsewhere.
//  - This only tunes periodic scan frequency and optional heavy evidence collection (inline EXEC tracking, ghost scans).
//
static BOOLEAN gLixRkProfileAutoEnabled = TRUE;
static LIX_RK_MONITOR_PROFILE gLixRkMonitorProfile = lixRkProfileNormal;
static LIX_RK_MONITOR_PROFILE gLixRkAppliedProfile = lixRkProfileNormal;

// Periodic intervals (seconds) - runtime configurable.
static DWORD gLixRkAnchorCheckIntervalSec = 10u;
static DWORD gLixRkCrossViewIntervalSec   = 60u;
static DWORD gLixRkCvProcIntervalSec      = 60u;
static DWORD gLixRkCvProcfsIntervalSec    = 120u;
static DWORD gLixRkCvSocketIntervalSec    = 180u;
static DWORD gLixRkCvSocketTasksPerBatch  = 64u;
static DWORD gLixRkCvModuleIntervalSec    = 120u;
static DWORD gLixRkCvLsmIntervalSec       = 600u;
static DWORD gLixRkCvGhostIntervalSec     = 600u;

// Runtime gating for heavy views.
static BOOLEAN gLixRkCvGhostEnabled = TRUE;

typedef struct _LIX_RK_PROFILE_CFG
{
    DWORD   AnchorCheckIntervalSec;
    DWORD   CrossViewIntervalSec;
    DWORD   CvProcIntervalSec;
    DWORD   CvProcfsIntervalSec;
    DWORD   CvSocketIntervalSec;
    DWORD   CvSocketTasksPerBatch;
    DWORD   CvModuleIntervalSec;
    DWORD   CvLsmIntervalSec;
    DWORD   CvGhostIntervalSec;
    BOOLEAN CvGhostEnabled;
    BOOLEAN InlineExecEnabled;
} LIX_RK_PROFILE_CFG;

static const LIX_RK_PROFILE_CFG gLixRkProfileCfgs[] =
{
    // lixRkProfileRelaxed: lower overhead, keep core detections active but slow down heavy periodic scans.
    {
        .AnchorCheckIntervalSec = 30u,
        .CrossViewIntervalSec   = 120u,
        .CvProcIntervalSec      = 120u,
        .CvProcfsIntervalSec    = 300u,
        .CvSocketIntervalSec    = 600u,
        .CvSocketTasksPerBatch  = 32u,
        .CvModuleIntervalSec    = 300u,
        .CvLsmIntervalSec       = 3600u,
        .CvGhostIntervalSec     = 1800u,
        .CvGhostEnabled         = FALSE,
        .InlineExecEnabled      = FALSE,
    },
    // lixRkProfileNormal: current defaults.
    {
        .AnchorCheckIntervalSec = 10u,
        .CrossViewIntervalSec   = 60u,
        .CvProcIntervalSec      = 60u,
        .CvProcfsIntervalSec    = 120u,
        .CvSocketIntervalSec    = 180u,
        .CvSocketTasksPerBatch  = 64u,
        .CvModuleIntervalSec    = 120u,
        .CvLsmIntervalSec       = 600u,
        .CvGhostIntervalSec     = 600u,
        .CvGhostEnabled         = TRUE,
        .InlineExecEnabled      = TRUE,
    },
    // lixRkProfileAggressive: higher overhead, faster scans + stronger evidence.
    {
        .AnchorCheckIntervalSec = 2u,
        .CrossViewIntervalSec   = 15u,
        .CvProcIntervalSec      = 15u,
        .CvProcfsIntervalSec    = 30u,
        .CvSocketIntervalSec    = 30u,
        .CvSocketTasksPerBatch  = 128u,
        .CvModuleIntervalSec    = 30u,
        .CvLsmIntervalSec       = 60u,
        .CvGhostIntervalSec     = 60u,
        .CvGhostEnabled         = TRUE,
        .InlineExecEnabled      = TRUE,
    },
};

static const char *
IntLixRkProfileToString(
    _In_ LIX_RK_MONITOR_PROFILE Profile
    )
{
    switch (Profile)
    {
    case lixRkProfileRelaxed:    return "relaxed";
    case lixRkProfileAggressive: return "aggressive";
    case lixRkProfileNormal:
    default:                     return "normal";
    }
}

typedef struct _LIX_RK_WORST_TRUST_CTX
{
    LIX_RK_MODIFIER_TRUST_STATE Worst;
    DWORD Count;
} LIX_RK_WORST_TRUST_CTX;

static INTSTATUS
IntLixRkEnumWorstTrustCb(
    _In_ const LIX_RK_MODIFIER *Modifier,
    _In_opt_ void *Context
    )
{
    if (NULL == Modifier || NULL == Context)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    LIX_RK_WORST_TRUST_CTX *ctx = (LIX_RK_WORST_TRUST_CTX *)Context;
    ctx->Count++;

    // Suspect dominates.
    if (Modifier->TrustState == lixRkModifierTrustSuspect)
    {
        ctx->Worst = lixRkModifierTrustSuspect;
        return INT_STATUS_SUCCESS;
    }

    // Unknown/Monitored dominate over benign/kernel.
    if (Modifier->TrustState == lixRkModifierTrustMonitored ||
        Modifier->TrustState == lixRkModifierTrustUnknown)
    {
        if (ctx->Worst != lixRkModifierTrustSuspect)
        {
            ctx->Worst = lixRkModifierTrustMonitored;
        }
    }

    return INT_STATUS_SUCCESS;
}

static LIX_RK_MONITOR_PROFILE
IntLixRkSelectAutoProfile(
    void
    )
{
    LIX_RK_WORST_TRUST_CTX ctx = { .Worst = lixRkModifierTrustBenign, .Count = 0 };

    (void)IntLixRkBaselineEnumModifiers(IntLixRkEnumWorstTrustCb, &ctx);

    // If no modifiers were registered yet, stay conservative.
    if (0 == ctx.Count)
    {
        return lixRkProfileNormal;
    }

    if (ctx.Worst == lixRkModifierTrustSuspect)
    {
        return lixRkProfileAggressive;
    }

    if (ctx.Worst == lixRkModifierTrustMonitored || ctx.Worst == lixRkModifierTrustUnknown)
    {
        return lixRkProfileNormal;
    }

    return lixRkProfileRelaxed;
}

static void
IntLixRkApplyMonitorProfile(
    _In_ LIX_RK_MONITOR_PROFILE Profile,
    _In_ BOOLEAN LogChange
    )
{
    const DWORD idx = (DWORD)Profile;
    if (idx >= ARRAYSIZE(gLixRkProfileCfgs))
    {
        return;
    }

    const LIX_RK_PROFILE_CFG *cfg = &gLixRkProfileCfgs[idx];

    gLixRkAnchorCheckIntervalSec = cfg->AnchorCheckIntervalSec;
    gLixRkCrossViewIntervalSec   = cfg->CrossViewIntervalSec;
    gLixRkCvProcIntervalSec      = cfg->CvProcIntervalSec;
    gLixRkCvProcfsIntervalSec    = cfg->CvProcfsIntervalSec;
    gLixRkCvSocketIntervalSec    = cfg->CvSocketIntervalSec;
    gLixRkCvSocketTasksPerBatch  = cfg->CvSocketTasksPerBatch;
    gLixRkCvModuleIntervalSec    = cfg->CvModuleIntervalSec;
    gLixRkCvLsmIntervalSec       = cfg->CvLsmIntervalSec;
    gLixRkCvGhostIntervalSec     = cfg->CvGhostIntervalSec;
    gLixRkCvGhostEnabled         = cfg->CvGhostEnabled ? TRUE : FALSE;

    if (IntLixRkBaselineIsInlineExecEnabled() != (cfg->InlineExecEnabled ? TRUE : FALSE))
    {
        IntLixRkBaselineSetInlineExecEnabled(cfg->InlineExecEnabled);
    }

    gLixRkAppliedProfile = Profile;

    if (LogChange)
    {
        LOG("[LIX-RK] monitoring profile applied: %s (auto=%u)\n",
            IntLixRkProfileToString(Profile),
            gLixRkProfileAutoEnabled ? 1u : 0u);
    }
}

static void
IntLixRkMaybeUpdateAutoProfile(
    void
    )
{
    if (!gLixRkProfileAutoEnabled)
    {
        return;
    }

    const LIX_RK_MONITOR_PROFILE desired = IntLixRkSelectAutoProfile();
    if (desired != gLixRkMonitorProfile)
    {
        gLixRkMonitorProfile = desired;
    }

    if (gLixRkAppliedProfile != gLixRkMonitorProfile)
    {
        IntLixRkApplyMonitorProfile(gLixRkMonitorProfile, TRUE);
    }
}
// 独立的“物理模块视图”列表，与 gKernelDrivers 解耦。
typedef struct _LIX_RK_PHYS_MODULE
{
    LIST_ENTRY Link;
    QWORD      ModuleGva;
    QWORD      CoreBase;
    DWORD      CoreSize;
    CHAR       Name[LIX_MODULE_NAME_LEN];
} LIX_RK_PHYS_MODULE;

static LIST_HEAD gLixRkModulePhysView = LIST_HEAD_INIT(gLixRkModulePhysView);

void
IntLixRkModulePhysAddOrUpdate(
    _In_ QWORD ModuleGva,
    _In_ QWORD CoreBase,
    _In_ DWORD CoreSize,
    _In_opt_z_ const CHAR *Name
    )
{
    // 简单去重：按 ModuleGva 或 CoreBase 命中即更新。
    list_for_each(gLixRkModulePhysView, LIX_RK_PHYS_MODULE, pMod)
    {
        if (pMod->ModuleGva == ModuleGva || pMod->CoreBase == CoreBase)
        {
            pMod->ModuleGva = ModuleGva;
            pMod->CoreBase  = CoreBase;
            pMod->CoreSize  = CoreSize;
            if (NULL != Name)
            {
                strncpy(pMod->Name, Name, sizeof(pMod->Name) - 1);
                pMod->Name[sizeof(pMod->Name) - 1] = '\0';
            }
            return;
        }
    }

    LIX_RK_PHYS_MODULE *pNew = HpAllocWithTag(sizeof(*pNew), IC_TAG_MODU);
    if (NULL == pNew)
    {
        return;
    }

    memzero(pNew, sizeof(*pNew));
    pNew->ModuleGva = ModuleGva;
    pNew->CoreBase  = CoreBase;
    pNew->CoreSize  = CoreSize;
    if (NULL != Name)
    {
        strncpy(pNew->Name, Name, sizeof(pNew->Name) - 1);
        pNew->Name[sizeof(pNew->Name) - 1] = '\0';
    }

    InsertTailList(&gLixRkModulePhysView, &pNew->Link);
}

void
IntLixRkModulePhysRemove(
    _In_ QWORD ModuleGva
    )
{
    list_for_each(gLixRkModulePhysView, LIX_RK_PHYS_MODULE, pMod)
    {
        if (pMod->ModuleGva == ModuleGva)
        {
            RemoveEntryList(&pMod->Link);
            HpFreeAndNullWithTag(&pMod, IC_TAG_MODU);
            return;
        }
    }
}

static void
IntLixRkModulePhysReset(
    void
    )
{
    list_for_each(gLixRkModulePhysView, LIX_RK_PHYS_MODULE, pMod)
    {
        RemoveEntryList(&pMod->Link);
        HpFreeAndNullWithTag(&pMod, IC_TAG_MODU);
    }
}

void
IntLixRkModulePhysPopulateView(
    _Inout_ LIX_RK_MODULE_VIEWS *Views,
    _In_ DWORD Capacity,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return;
    }

    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    list_for_each(gLixRkModulePhysView, LIX_RK_PHYS_MODULE, pMod)
    {
        if (Views->PhysicalCount >= Capacity)
        {
            break;
        }

        if (NULL != scope && scope->Type == lixRkScopeModule)
        {
            if (scope->Module.ModuleGva != 0 && pMod->ModuleGva != scope->Module.ModuleGva)
            {
                continue;
            }

            if (scope->Module.CoreBase != 0 && pMod->CoreBase != scope->Module.CoreBase)
            {
                continue;
            }

            if (scope->Module.CoreSize != 0 && pMod->CoreSize != scope->Module.CoreSize)
            {
                continue;
            }

            if (scope->Module.Name[0] != '\0' && 0 != strcmp(pMod->Name, scope->Module.Name))
            {
                continue;
            }
        }

        LIX_RK_MODULE_ENTRY *dst = &Views->Physical[Views->PhysicalCount++];
        memzero(dst, sizeof(*dst));
        dst->CoreBase = pMod->CoreBase;
        dst->CoreSize = pMod->CoreSize;
        dst->ModuleGva = pMod->ModuleGva;
        // strlcpy keeps the destination NUL-terminated without triggering gcc truncation warnings.
        strlcpy(dst->Name, pMod->Name, sizeof(dst->Name));
    }
}

// 由 EPT WRITE 回调/行为视图等事件请求的“尽快运行一次交叉视图”的标志。
// 注意：不同 CV 使用不同 pending，以避免语义混用（例如 module scope 误传给 process CV）。
static volatile DWORD gLixRkProcessCvPendingTriggers     = 0;
static volatile DWORD gLixRkModuleCvPendingTriggers      = 0;
static volatile DWORD gLixRkSocketCvPendingTriggers      = 0;
static volatile DWORD gLixRkSocketTruthPendingTriggers   = 0;
static volatile DWORD gLixRkKernelGhostCvPendingTriggers = 0;

// Correlation ids for deferred cross-view requests (best-effort, per-CV).
// Set on the first request until the next periodic tick consumes the pending flags.
static volatile QWORD gLixRkProcessCvCorrelationId     = 0;
static volatile QWORD gLixRkModuleCvCorrelationId      = 0;
static volatile QWORD gLixRkSocketCvCorrelationId      = 0;
static volatile QWORD gLixRkSocketTruthCorrelationId   = 0;
static volatile QWORD gLixRkKernelGhostCvCorrelationId = 0;

// Optional scoped cross-view requests (copied at request time).
static LIX_RK_SCAN_SCOPE gLixRkProcessCvScope;
static volatile BOOLEAN  gLixRkProcessCvScopeValid = FALSE;
static LIX_RK_SCAN_SCOPE gLixRkModuleCvScope;
static volatile BOOLEAN  gLixRkModuleCvScopeValid  = FALSE;
static LIX_RK_SCAN_SCOPE gLixRkSocketCvScope;
static volatile BOOLEAN  gLixRkSocketCvScopeValid  = FALSE;
static LIX_RK_SCAN_SCOPE gLixRkKernelGhostCvScope;
static volatile BOOLEAN  gLixRkKernelGhostCvScopeValid = FALSE;

typedef struct _LIX_RK_SCAN_STATE
{
    LIX_TASK_ITER_CURSOR Cursor;
    BOOLEAN              WindowDone;

    //
    // P0-2: persist best-effort run context across paged scans.
    //  - TriggerFlags/CorrelationId are set when starting a new window, and consumed when the window completes.
    //  - Scope is also persisted so paged builders keep filtering consistently across timer ticks.
    //
    DWORD                TriggerFlags;
    QWORD                CorrelationId;
    BOOLEAN              ScopeValid;
    LIX_RK_SCAN_SCOPE    Scope;
} LIX_RK_SCAN_STATE;

static LIX_RK_SCAN_STATE gLixRkProcScan = { 0 };
static LIX_RK_SCAN_STATE gLixRkSockScan = { 0 };
static LIX_RK_SCAN_STATE gLixRkCredScan = { 0 };
// CV-9 模板滥用分批状态
static LIX_RK_SCAN_STATE gLixRkCredTemplateScan = { 0 };

// CV-1 process cross-view window state (logical snapshot + paged physical accumulation).
static LIX_RK_PROCESS_VIEWS *gLixRkProcScanViews = NULL;

// CV-7 socket cross-view/truth scan window state (paged physical view collection).
static LIX_RK_SOCKET_VIEWS *gLixRkSockScanViews = NULL;
static BOOLEAN gLixRkSockScanTruthMode = FALSE;

//
// 真实 /proc 视图: 由 getdents64 detour 解析得到的 PID 集合。
//
typedef struct _LIX_RK_REAL_PROC_VIEW
{
    BOOLEAN Valid;
    QWORD   LastRefreshTick;
    DWORD   Count;
    DWORD   Pids[LIX_PROCESSES_MAX_COUNT];
} LIX_RK_REAL_PROC_VIEW;

static LIX_RK_REAL_PROC_VIEW gLixRkRealProcView = { 0 };

#define LIX_RK_PROC_FD_CACHE_SIZE    128u
#define LIX_RK_PROC_FD_CACHE_TTL_SEC 300u

typedef struct _LIX_RK_PROC_FD_CACHE_ENTRY
{
    QWORD   TaskGva;
    QWORD   Fd;
    BOOLEAN IsProc;
    QWORD   LastTick;
    BOOLEAN Valid;
} LIX_RK_PROC_FD_CACHE_ENTRY;

static LIX_RK_PROC_FD_CACHE_ENTRY gLixRkProcFdCache[LIX_RK_PROC_FD_CACHE_SIZE];

#define LIX_RK_PROC_DIR_READ_CAP     4096u   ///< 单次解析的 dirent64 缓冲区上限
#define LIX_RK_REAL_PROC_STALE_SEC   5u      ///< 若超过该时间未更新, 视为陈旧
#define LIX_RK_REAL_PROC_RESET_SEC   1u      ///< 跨窗口 reset: 超过该时间间隔认为是新的 /proc 枚举会话

//
// 进程视图 warm‑up: 在 rootkit 子系统启用时, 尽量让 Introcore 的内部进程缓存
// (gLixTasks) 快速覆盖当前 tasklist, 减少 CV‑1/3/7/9 这类基于进程遍历的视图在
// 初始化阶段的“覆盖率不足”问题。
//
// 注意:
//  - 我们只为那些当前尚未存在于 gLixTasks 的 task_struct 创建 LIX_TASK_OBJECT,
//    通过 IntLixTaskFindByGva 做去重, 避免与 IntLixGuestInitAgentCompletion 中
//    的静态枚举产生重复对象;
//  - 对 init_task 本身, 在 Linux 客户端初始化路径里已经通过
//    IntLixTaskIterateGuestTasks(IntLixTaskAdd, TRUE) 创建, 因此这里不再特殊处理,
//    仅在缺失时通过普通路径补齐。
//

static INTSTATUS
IntLixRootkitWarmupTaskCallback(
    _In_ QWORD TaskStructGva,
    _In_ QWORD Aux
    )
{
    UNREFERENCED_PARAMETER(Aux);

    if (!IS_KERNEL_POINTER_LIX(TaskStructGva))
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 已经有对应的 LIX_TASK_OBJECT 时无需重复创建, 直接跳过。
    //
    if (NULL != IntLixTaskFindByGva(TaskStructGva))
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 使用 StaticDetected = FALSE 走常规创建路径, 避免再次触发
    // IntLixTaskCreateInitTask/静态检测逻辑, 减少重复对象的风险。
    //
    return IntLixTaskAdd(TaskStructGva, 0);
}


static void
IntLixRootkitWarmupProcessCache(
    void
    )
{
    //
    // 仅在 Linux 来宾已经完成基本初始化时才尝试 warm‑up; 否则 init_task 尚未
    // 解析出来, IntLixTaskIterateGuestTasks 也会失败。
    //
    if (!gGuest.GuestInitialized)
    {
        return;
    }

    INTSTATUS status = IntLixTaskIterateGuestTasks(IntLixRootkitWarmupTaskCallback, 0);
    if (!INT_SUCCESS(status) && status != INT_STATUS_NOT_SUPPORTED)
    {
        WARNING("[LIX-RK] Warmup: IntLixTaskIterateGuestTasks failed: 0x%08x\n", status);
    }
}

static void
IntLixRootkitRealProcViewReset(
    void
    )
{
    gLixRkRealProcView.Valid           = TRUE;
    gLixRkRealProcView.Count           = 0;
    gLixRkRealProcView.LastRefreshTick = gGuest.TimerCalls;
}

static void
IntLixRootkitRealProcViewAddPid(
    _In_ DWORD Pid
    )
{
    if (0 == Pid || gLixRkRealProcView.Count >= LIX_PROCESSES_MAX_COUNT)
    {
        return;
    }

    for (DWORD i = 0; i < gLixRkRealProcView.Count; i++)
    {
        if (gLixRkRealProcView.Pids[i] == Pid)
        {
            return;
        }
    }

    gLixRkRealProcView.Pids[gLixRkRealProcView.Count++] = Pid;
}

static BOOLEAN
IntLixRootkitProcFdCacheLookup(
    _In_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD Fd,
    _Out_ BOOLEAN *IsProc
    )
{
    if (NULL != IsProc)
    {
        *IsProc = FALSE;
    }

    if (NULL == Task)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;
    const QWORD ttlTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_PROC_FD_CACHE_TTL_SEC;

    for (DWORD i = 0; i < LIX_RK_PROC_FD_CACHE_SIZE; i++)
    {
        LIX_RK_PROC_FD_CACHE_ENTRY *e = &gLixRkProcFdCache[i];

        if (!e->Valid)
        {
            continue;
        }

        if (e->TaskGva == Task->Gva && e->Fd == Fd)
        {
            if (now - e->LastTick > ttlTicks)
            {
                e->Valid = FALSE;
                return FALSE;
            }

            if (NULL != IsProc)
            {
                *IsProc = e->IsProc;
            }

            return TRUE;
        }
    }

    return FALSE;
}

static void
IntLixRootkitProcFdCacheStore(
    _In_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD Fd,
    _In_ BOOLEAN IsProc
    )
{
    if (NULL == Task)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_PROC_FD_CACHE_SIZE; i++)
    {
        LIX_RK_PROC_FD_CACHE_ENTRY *e = &gLixRkProcFdCache[i];

        if (!e->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (e->TaskGva == Task->Gva && e->Fd == Fd)
        {
            e->IsProc   = IsProc;
            e->LastTick = now;
            return;
        }

        if (e->LastTick < oldestTick)
        {
            oldestTick  = e->LastTick;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_PROC_FD_CACHE_ENTRY *e = &gLixRkProcFdCache[idx];

    e->Valid    = TRUE;
    e->TaskGva  = Task->Gva;
    e->Fd       = Fd;
    e->IsProc   = IsProc;
    e->LastTick = now;
}

static INTSTATUS
IntLixRootkitResolveFileFromFd(
    _In_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD Fd,
    _Out_ QWORD *FileGva
    )
{
    if (NULL == Task || NULL == FileGva)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *FileGva = 0;

    INTSTATUS status;
    QWORD files = 0, fdt = 0, fdArray = 0;
    DWORD maxFds = 0;

    status = IntKernVirtMemFetchQword(Task->Gva + LIX_FIELD(TaskStruct, Files), &files);
    if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(files))
    {
        return status;
    }

    status = IntKernVirtMemFetchQword(files + LIX_FIELD(Files, Fdt), &fdt);
    if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(fdt))
    {
        return status;
    }

    status = IntKernVirtMemFetchDword(fdt + LIX_FIELD(FdTable, MaxFds), &maxFds);
    if (!INT_SUCCESS(status))
    {
        return status;
    }

    if (Fd >= maxFds)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    status = IntKernVirtMemFetchQword(fdt + LIX_FIELD(FdTable, Fd), &fdArray);
    if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(fdArray))
    {
        return status;
    }

    QWORD file = 0;
    status = IntKernVirtMemFetchQword(fdArray + Fd * sizeof(QWORD), &file);
    if (!INT_SUCCESS(status))
    {
        return status;
    }

    if (!IS_KERNEL_POINTER_LIX(file))
    {
        return INT_STATUS_INVALID_DATA_SIZE;
    }

    *FileGva = file;
    return INT_STATUS_SUCCESS;
}

static void
IntLixRootkitParseDirent64Buffer(
    _In_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD DirentGva,
    _In_ DWORD Count
    )
{
    if (NULL == Task || 0 == DirentGva || 0 == Count || 0 == Task->Cr3)
    {
        return;
    }

    BYTE buf[LIX_RK_PROC_DIR_READ_CAP] = { 0 };
    const DWORD toRead = MIN(Count, (DWORD)sizeof(buf));
    SIZE_T readLen = 0;

    INTSTATUS status = IntVirtMemRead(DirentGva, toRead, Task->Cr3, buf, &readLen);
    if (!INT_SUCCESS(status) || 0 == readLen)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;
    const QWORD resetTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_REAL_PROC_RESET_SEC;
    if (!gLixRkRealProcView.Valid ||
        (0 != gLixRkRealProcView.LastRefreshTick &&
         (now - gLixRkRealProcView.LastRefreshTick) > resetTicks))
    {
        // Start a new best-effort snapshot window.
        gLixRkRealProcView.Valid = TRUE;
        gLixRkRealProcView.Count = 0;
    }
    gLixRkRealProcView.LastRefreshTick = now;

    DWORD pos = 0;
    while (pos + 19u <= readLen)
    {
        WORD reclen = 0;
        memmove(&reclen, buf + pos + 16u, sizeof(reclen));

        if (reclen < 19u)
        {
            break;
        }

        if (pos + reclen > readLen)
        {
            break;
        }

        const BYTE *name = buf + pos + 19u;
        DWORD nameLen = reclen - 19u;

        DWORD pid = 0;
        BOOLEAN numeric = FALSE;

        for (DWORD i = 0; i < nameLen && '\0' != name[i]; i++)
        {
            if (!isdigit(name[i]))
            {
                numeric = FALSE;
                break;
            }

            numeric = TRUE;
            pid = pid * 10u + (DWORD)(name[i] - '0');
        }

        if (numeric && pid > 0)
        {
            IntLixRootkitRealProcViewAddPid(pid);
        }

        pos += reclen;
    }
}

//
// CV‑3 行为视图的一部分: 记录哪些任务曾经执行过 commit_creds, 作为“合法调用视图”,
// 后续在凭据完整性/静态视图不一致时用于 cross‑view 对比:
//  - View A (行为): 已观测到的 commit_creds 调用 (per‑task 次数/时间);
//  - View B (状态): lixcred 报告的 cred 完整性破坏 / StolenTokens 标记。
//
typedef struct _LIX_RK_COMMIT_VIEW_ENTRY
{
    QWORD   TaskGva;
    DWORD   Pid;
    QWORD   LastTick;   // 最近一次 commit_creds 的 gGuest.TimerCalls
    DWORD   Count;      // 该 task 已观测到的 commit_creds 调用次数
    BOOLEAN Valid;
} LIX_RK_COMMIT_VIEW_ENTRY;

#define LIX_RK_MAX_COMMIT_VIEW_ENTRIES   512u

static LIX_RK_COMMIT_VIEW_ENTRY gLixRkCommitView[LIX_RK_MAX_COMMIT_VIEW_ENTRIES];

//
// 内部简化版 struct cred 视图 – 仅包含 rootkit 检测当前关心的字段，用于在
// rootkit 子系统内部独立解析凭据，而不依赖 IntLixCredAdd/LIX_CREDS 模块。
//
typedef struct _LIX_RK_INTERNAL_CRED_VIEW
{
    int             usage;
    unsigned int    uid;
    unsigned int    guid;
    unsigned int    suid;
    unsigned int    sgid;
    unsigned int    euid;
    unsigned int    egid;
    unsigned int    fsuid;
    unsigned int    fsgid;
} LIX_RK_INTERNAL_CRED_VIEW;

//
// CV‑3 cred DKOM / token steal: 每个进程最近一次“合法”凭据状态快照。
//
typedef struct _LIX_RK_CRED_SNAPSHOT
{
    BOOLEAN Valid;
    QWORD   TaskGva;
    DWORD   Pid;
    QWORD   CredGva;
    DWORD   Uid;
    DWORD   Euid;
    DWORD   Fsuid;
    DWORD   Suid;
} LIX_RK_CRED_SNAPSHOT;

#define LIX_RK_MAX_CRED_SNAPSHOTS     512u

static LIX_RK_CRED_SNAPSHOT gLixRkCredSnapshots[LIX_RK_MAX_CRED_SNAPSHOTS];

//
// 进程白名单: 某些桌面/会话管理进程在典型部署中不太可能作为 rootkit 的主要
// 挂钩目标。这里先给出一个精简白名单, 用于在行为测试阶段减少噪音。后续在
// safe_X 行为谓词完善后, 可以按需扩展或退火策略。
//
static BOOLEAN
IntLixRootkitIsWhitelistedTask(
    _In_ const LIX_TASK_OBJECT *Task
    )
{
    const char *name = NULL;

    if (NULL != Task->ProcName && 0 != Task->ProcNameLength)
    {
        name = Task->ProcName;
    }
    else
    {
        name = Task->Comm;
    }

    if (NULL == name || '\0' == name[0])
    {
        return FALSE;
    }

    //
    // NOTE:
    //  - 这里使用的是基于前缀的简易匹配, 主要针对桌面会话/显示管理组件;
    //  - 白名单仅影响 rootkit 行为告警 (例如 commit_creds 提权测试事件),
    //    不会关闭底层的进程/对象监控逻辑。
    //
    static const char *gProcWhitelist[] =
    {
        "gdm-session-wor",    // GNOME 登录会话 worker
        "gnome-shell",        // 桌面 Shell
        "Xorg",               // X server (如存在)
        "Xwayland",           // Wayland/X 兼容层
        "lightdm",            // 其它桌面登录管理器
        NULL
    };

    for (const char **p = gProcWhitelist; *p != NULL; ++p)
    {
        size_t len = strlen(*p);
        if (0 == strncmp(name, *p, len))
        {
            return TRUE;
        }
    }

    return FALSE;
}


static LIX_RK_CRED_SNAPSHOT *
IntLixRootkitFindOrAllocCredSnapshot(
    _In_ const LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return NULL;
    }

    const QWORD taskGva = Task->Gva;
    const DWORD pid     = Task->Pid;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_CRED_SNAPSHOTS; i++)
    {
        LIX_RK_CRED_SNAPSHOT *s = &gLixRkCredSnapshots[i];

        if (!s->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (s->TaskGva == taskGva && s->Pid == pid)
        {
            return s;
        }

        // NOTE: 目前未使用 LastTick, 仅按 TaskGva 选取一个“最老”的条目以便回收。
        if (oldestTick > s->TaskGva)
        {
            oldestTick  = s->TaskGva;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_CRED_SNAPSHOT *ns = &gLixRkCredSnapshots[idx];

    memzero(ns, sizeof(*ns));

    ns->Valid   = TRUE;
    ns->TaskGva = taskGva;
    ns->Pid     = pid;

    return ns;
}

static void
IntLixRkCommitViewRecordCall(
    _In_ const LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return;
    }

    const QWORD taskGva = Task->Gva;
    const DWORD pid     = Task->Pid;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_COMMIT_VIEW_ENTRIES; i++)
    {
        LIX_RK_COMMIT_VIEW_ENTRY *e = &gLixRkCommitView[i];

        if (!e->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (e->TaskGva == taskGva && e->Pid == pid)
        {
            e->LastTick = gGuest.TimerCalls;
            e->Count++;
            return;
        }

        if (e->LastTick < oldestTick)
        {
            oldestTick  = e->LastTick;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_COMMIT_VIEW_ENTRY *ne = &gLixRkCommitView[idx];

    ne->Valid    = TRUE;
    ne->TaskGva  = taskGva;
    ne->Pid      = pid;
    ne->LastTick = gGuest.TimerCalls;
    ne->Count    = 1;
}


static BOOLEAN
IntLixRkCommitViewGetHistory(
    _In_ const LIX_TASK_OBJECT *Task,
    _Out_opt_ DWORD *Count
    )
{
    if (NULL != Count)
    {
        *Count = 0;
    }

    if (NULL == Task)
    {
        return FALSE;
    }

    const QWORD taskGva = Task->Gva;
    const DWORD pid     = Task->Pid;

    for (DWORD i = 0; i < LIX_RK_MAX_COMMIT_VIEW_ENTRIES; i++)
    {
        const LIX_RK_COMMIT_VIEW_ENTRY *e = &gLixRkCommitView[i];

        if (!e->Valid)
        {
            continue;
        }

        if (e->TaskGva == taskGva && e->Pid == pid)
        {
            if (NULL != Count)
            {
                *Count = e->Count;
            }

            return TRUE;
        }
    }

    return FALSE;
}


//
// 行为视图: 每‑module 的敏感 kallsyms 查询统计, 用于对
//  - 符号敏感度 (sys_call_table / commit_creds / security_hook_heads);
//  - 频率 (短时间内连续查询次数);
//  - 模块可疑度 (非 "kernel" LKM)
// 进行简单打分, 并在高风险时触发一次交叉视图 (CV‑4) 以复查模块状态。
//
typedef struct _LIX_RK_KSYM_VIEW_ENTRY
{
    QWORD   ModuleBase;         // 对应 KERNEL_DRIVER->BaseVa
    QWORD   FirstTick;          // 首次命中敏感符号的 gGuest.TimerCalls
    QWORD   WindowStartTick;    // 当前频率窗口起点
    QWORD   LastTick;           // 最近一次命中
    DWORD   TotalSensitive;     // 累计敏感符号查询次数
    DWORD   WindowSensitive;    // 当前窗口内敏感查询次数
    BOOLEAN Valid;
} LIX_RK_KSYM_VIEW_ENTRY;

#define LIX_RK_MAX_KSYM_VIEW_ENTRIES      128u
// 频率窗口长度 (秒)：在该窗口内累积的 WindowSensitive 用于频率打分。
#define LIX_RK_KSYM_WINDOW_SEC            5u

static LIX_RK_KSYM_VIEW_ENTRY gLixRkKsymView[LIX_RK_MAX_KSYM_VIEW_ENTRIES];

static LIX_RK_KSYM_VIEW_ENTRY *
IntLixRkKsymViewGetEntry(
    _In_ const KERNEL_DRIVER *Drv
    )
{
    if (NULL == Drv)
    {
        return NULL;
    }

    const QWORD base = Drv->BaseVa;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_KSYM_VIEW_ENTRIES; i++)
    {
        LIX_RK_KSYM_VIEW_ENTRY *e = &gLixRkKsymView[i];

        if (!e->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }

            continue;
        }

        if (e->ModuleBase == base)
        {
            return e;
        }

        if (e->LastTick < oldestTick)
        {
            oldestTick  = e->LastTick;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_KSYM_VIEW_ENTRY *ne = &gLixRkKsymView[idx];

    memzero(ne, sizeof(*ne));

    ne->Valid          = TRUE;
    ne->ModuleBase     = base;
    ne->FirstTick      = gGuest.TimerCalls;
    ne->WindowStartTick = gGuest.TimerCalls;
    ne->LastTick       = gGuest.TimerCalls;
    ne->TotalSensitive = 0;
    ne->WindowSensitive = 0;

    return ne;
}

//
// CV‑11: eBPF 行为视图 (有限监控版) – 针对 sys_bpf 调用的 per‑process 频率视图。
//
typedef struct _LIX_RK_BPF_VIEW_ENTRY
{
    DWORD   Pid;              // 进程 PID
    QWORD   FirstTick;        // 首次观察到敏感 BPF 命令的时间
    QWORD   WindowStartTick;  // 当前频率窗口起点
    QWORD   LastTick;         // 最近一次调用时间
    QWORD   LastAlertTick;    // 最近一次产生告警的时间 (节流)
    DWORD   LastAlertCmd;     // 最近一次告警的命令 (调试/聚合用)
    DWORD   TotalSensitive;   // 敏感 BPF 命令累计次数
    DWORD   WindowSensitive;  // 当前窗口内敏感命令次数
    BOOLEAN Valid;
} LIX_RK_BPF_VIEW_ENTRY;

#define LIX_RK_MAX_BPF_VIEW_ENTRIES   128u
#define LIX_RK_BPF_WINDOW_SEC         5u
#define LIX_RK_BPF_ALERT_THROTTLE_SEC 30u

static LIX_RK_BPF_VIEW_ENTRY gLixRkBpfView[LIX_RK_MAX_BPF_VIEW_ENTRIES];

// Forward declaration (defined later in this file).
static __forceinline BOOLEAN
IntLixRkStrStartsWithI(
    _In_opt_z_ const char *Str,
    _In_opt_z_ const char *Prefix
    );

static LIX_RK_BPF_VIEW_ENTRY *
IntLixRkBpfViewGetEntry(
    _In_ const LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return NULL;
    }

    const DWORD pid = Task->Pid;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_BPF_VIEW_ENTRIES; i++)
    {
        LIX_RK_BPF_VIEW_ENTRY *e = &gLixRkBpfView[i];

        if (!e->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (e->Pid == pid)
        {
            return e;
        }

        if (e->LastTick < oldestTick)
        {
            oldestTick  = e->LastTick;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_BPF_VIEW_ENTRY *ne = &gLixRkBpfView[idx];

    memzero(ne, sizeof(*ne));

    ne->Valid          = TRUE;
    ne->Pid            = pid;
    ne->FirstTick      = gGuest.TimerCalls;
    ne->WindowStartTick = gGuest.TimerCalls;
    ne->LastTick       = gGuest.TimerCalls;
    ne->TotalSensitive = 0;
    ne->WindowSensitive = 0;

    return ne;
}

static __forceinline BOOLEAN
IntLixRkIsSystemdPid1(
    _In_opt_ const LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return FALSE;
    }

    // systemd as PID 1 legitimately uses eBPF on modern kernels (cgroup-bpf).
    if (Task->Pid != 1)
    {
        return FALSE;
    }

    {
        char commBuf[LIX_COMM_SIZE + 1];
        SIZE_T commLen = strnlen(Task->Comm, LIX_COMM_SIZE);
        memcpy(commBuf, Task->Comm, commLen);
        commBuf[commLen] = '\0';
        if ('\0' != commBuf[0] && 0 == strcmp(commBuf, "systemd"))
        {
            return TRUE;
        }
    }

    if (NULL != Task->ProcName && 0 != Task->ProcNameLength)
    {
        if (IntLixRkStrStartsWithI(Task->ProcName, "/lib/systemd/systemd") ||
            IntLixRkStrStartsWithI(Task->ProcName, "/usr/lib/systemd/systemd"))
        {
            return TRUE;
        }
    }

    return FALSE;
}


//
// 内部辅助: 判断一次 commit_creds 提权是否来自“明显可疑”的调用方。
//
// 当前策略偏保守, 只对如下场景上报:
//  - newCred 为 root, oldCred 非 root (由调用者保证);
//  - CallerRip 位于非核心内核模块中 (KERNEL_DRIVER.Name != "kernel").
//
// 这样可以:
//  - 过滤掉大部分来自 vmlinux 核心代码路径的合法提权 (login/sudo 等);
//  - 保留典型 LKM rootkit (如 Reptile) 从自身模块调用 commit_creds 的场景;
// 代价是: 对“直接在 vmlinux text 内嵌恶意逻辑”的早期 bootkit/patch 无法通过此规则发现,
// 这种更高级的攻击需要单独的完整性/特征库路径来覆盖。
//
static DWORD gLixRkCredUnknownCallerWarnCount = 0;
static DWORD gLixRkCredPredPassLogCount = 0;

static __forceinline const char *
IntLixRkTrustStateToString(
    _In_ LIX_RK_MODIFIER_TRUST_STATE Trust
    )
{
    switch (Trust)
    {
    case lixRkModifierTrustKernel:    return "kernel";
    case lixRkModifierTrustBenign:    return "benign";
    case lixRkModifierTrustMonitored: return "monitored";
    case lixRkModifierTrustSuspect:   return "suspect";
    default:                          return "unknown";
    }
}

static __forceinline BOOLEAN
IntLixRkStrStartsWithI(
    _In_opt_z_ const char *Str,
    _In_opt_z_ const char *Prefix
    )
{
    if (NULL == Str || NULL == Prefix)
    {
        return FALSE;
    }

    while (*Prefix != '\0')
    {
        unsigned char c1 = (unsigned char)*Str;
        unsigned char c2 = (unsigned char)*Prefix;

        if (c1 == '\0')
        {
            return FALSE;
        }

        if (tolower(c1) != tolower(c2))
        {
            return FALSE;
        }

        Str++;
        Prefix++;
    }

    return TRUE;
}

static const char *
IntLixRkMatchExpectedPrivEscContext(
    _In_ const LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return NULL;
    }

    const char *comm = Task->Comm;

    const char *procName = (NULL != Task->ProcName && 0 != Task->ProcNameLength)
                           ? Task->ProcName
                           : NULL;

    const char *base = procName;
    if (NULL != procName)
    {
        const char *p = strrchr(procName, '/');
        if (NULL != p && '\0' != p[1])
        {
            base = p + 1;
        }
    }

    static const char *kExpected[] =
    {
        "sudo",
        "su",
        "pkexec",
        "polkitd",
        "doas",
        "sshd",
        "login",
        "systemd",
        "passwd",
        "chsh",
        "chfn",
        "newgrp",
        "gpasswd",
        NULL
    };

    for (const char **p = kExpected; *p != NULL; ++p)
    {
        if (IntLixRkStrStartsWithI(comm, *p))
        {
            return *p;
        }

        if (NULL != base && IntLixRkStrStartsWithI(base, *p))
        {
            return *p;
        }
    }

    return NULL;
}

static BOOLEAN
IntLixRootkitIsSuspiciousCredCaller(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD CallerRip
    )
{
    UNREFERENCED_PARAMETER(Task);

    if (0 == CallerRip)
    {
        return FALSE;
    }

    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(CallerRip);
    if (NULL == pDrv || NULL == pDrv->Name || 0 == pDrv->NameLength)
    {
        //
        // 未能解析到模块信息:
        //  - 可能是模块已被隐藏/未建模 (对 rootkit 场景来说更值得关注);
        //  - 也可能是在启动早期/模块视图尚未收敛时的正常现象。
        //
        // 这里将其视为“可疑来源”，但仅作为行为告警使用，不改变 guest 语义。
        // 为了避免日志刷屏，只在前几次打印 WARNING 级别的调试信息。
        //
        if (gLixRkCredUnknownCallerWarnCount < 8)
        {
            WARNING("[LIX-RK] commit_creds caller from unknown module (RIP=0x%016llx)\n", CallerRip);
            gLixRkCredUnknownCallerWarnCount++;
        }

        return TRUE;
    }

    const char *drvName = (const char *)pDrv->Name;

    // IntLixDrvCreateKernel 为核心内核创建的 KERNEL_DRIVER 对象 Name 固定为 "kernel"。
    if (0 == strncmp(drvName, "kernel", pDrv->NameLength))
    {
        // 来自 vmlinux 核心, 默认视为正常路径, 不做 rootkit 提权告警。
        return FALSE;
    }

    // 其余所有内核模块 (包括 Reptile 等 LKM) 触发 commit_creds 都视为可疑。
    return TRUE;
}

//
// 极简版 commit_creds 行为记录：
//  - 不解析 cred 字段，不读取 task->cred；
//  - 只判断调用方是否来自非 "kernel" 模块或未知模块；
//  - 可用于在性能敏感场景下保留最小的 rootkit 行为线索。
//
void
IntLixRootkitOnCommitCredsLite(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD CallerRip
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    if (NULL == Task || 0 == Task->Pid || Task->KernelMode)
    {
        return;
    }

    // 记录行为视图计数（轻量级）。
    IntLixRkCommitViewRecordCall(Task);

    KERNEL_DRIVER *pDrv = (0 != CallerRip) ? IntDriverFindByAddress(CallerRip) : NULL;

    BOOLEAN suspicious = FALSE;
    const char *drvName = NULL;

    if (NULL == pDrv || NULL == pDrv->Name || 0 == pDrv->NameLength)
    {
        suspicious = TRUE;   // 未解析到模块，按需求默认可疑
    }
    else
    {
        drvName = (const char *)pDrv->Name;
        suspicious = (0 != strncmp(drvName, "kernel", pDrv->NameLength));
    }

    if (!suspicious)
    {
        return;
    }

    if (gLixRkCredUnknownCallerWarnCount < 8)
    {
        WARNING("[LIX-RK] commit_creds lite: pid=%d rip=0x%016llx module='%s'\n",
                Task->Pid,
                CallerRip,
                drvName ? drvName : "unknown");
        gLixRkCredUnknownCallerWarnCount++;
    }
}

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

    BOOLEAN newValid = FALSE;
    BOOLEAN oldValid = FALSE;
    BOOLEAN oldRoot  = FALSE, newRoot = FALSE;
    LIX_RK_INTERNAL_CRED_VIEW oldView = {0};
    LIX_RK_INTERNAL_CRED_VIEW newView = {0};

    //
    // 使用 CAMI 导出的 struct cred 字段偏移 (LIX_FIELD(Cred, *)) 结合
    // IntKernVirtMemFetchDword 读取 uid/euid/fsuid 等字段, 避免对具体结构
    // 布局做硬编码假设。
    //
    if (0 != OldCredGva)
    {
        DWORD tmp = 0;
        INTSTATUS status;

        status = IntKernVirtMemFetchDword(OldCredGva + LIX_FIELD(Cred, Usage), &tmp);
        if (INT_SUCCESS(status))
        {
            oldView.usage = (int)tmp;
        }

        status = IntKernVirtMemFetchDword(OldCredGva + LIX_FIELD(Cred, Uid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_old;
        oldView.uid = tmp;

        status = IntKernVirtMemFetchDword(OldCredGva + LIX_FIELD(Cred, Euid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_old;
        oldView.euid = tmp;

        status = IntKernVirtMemFetchDword(OldCredGva + LIX_FIELD(Cred, Fsuid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_old;
        oldView.fsuid = tmp;

        status = IntKernVirtMemFetchDword(OldCredGva + LIX_FIELD(Cred, Suid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_old;
        oldView.suid = tmp;

        oldRoot  = (0 == oldView.uid)  ||
                   (0 == oldView.euid) ||
                   (0 == oldView.fsuid) ||
                   (0 == oldView.suid);
        oldValid = TRUE;

_skip_old:
        ;
    }

    if (0 != NewCredGva)
    {
        DWORD tmp = 0;
        INTSTATUS status;

        status = IntKernVirtMemFetchDword(NewCredGva + LIX_FIELD(Cred, Usage), &tmp);
        if (INT_SUCCESS(status))
        {
            newView.usage = (int)tmp;
        }

        status = IntKernVirtMemFetchDword(NewCredGva + LIX_FIELD(Cred, Uid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_new;
        newView.uid = tmp;

        status = IntKernVirtMemFetchDword(NewCredGva + LIX_FIELD(Cred, Euid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_new;
        newView.euid = tmp;

        status = IntKernVirtMemFetchDword(NewCredGva + LIX_FIELD(Cred, Fsuid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_new;
        newView.fsuid = tmp;

        status = IntKernVirtMemFetchDword(NewCredGva + LIX_FIELD(Cred, Suid), &tmp);
        if (!INT_SUCCESS(status)) goto _skip_new;
        newView.suid = tmp;

        newRoot = (0 == newView.uid)  ||
                  (0 == newView.euid) ||
                  (0 == newView.fsuid) ||
                  (0 == newView.suid);

        newValid = TRUE;

_skip_new:
        ;
    }

    // 没有可靠的新凭证视图, 则不进行后续告警 (无论 CV‑3 还是行为告警)。
    if (!newValid)
    {
        return;
    }

    //
    // 更新该 task 的 cred 快照, 作为“合法变化”的基线。后续 CV‑3 DKOM 扫描将以此为
    // 参考, 检测未经过 commit_creds 的静默凭据修改 (token steal)。
    //
    LIX_RK_CRED_SNAPSHOT *snap = IntLixRootkitFindOrAllocCredSnapshot(pTask);
    if (NULL != snap)
    {
        snap->CredGva = NewCredGva;
        snap->Uid     = newView.uid;
        snap->Euid    = newView.euid;
        snap->Fsuid   = newView.fsuid;
        snap->Suid    = newView.suid;
    }

    // newRoot/oldRoot 用于“非 root -> root”提权判定。
    if (!newRoot)
    {
        return;
    }

    //
    // 无法可靠读取 old cred 时, 不做“非 root -> root”的提权告警判定, 以避免误报。
    //
    if (!oldValid)
    {
        return;
    }

    // 已是 root -> root 的 commit_creds 不视为提权，不报警。
    if (oldRoot)
    {
        return;
    }

    //
    // 进程白名单: 某些桌面/会话管理进程在典型部署中风险较低, 可在行为测试阶段
    // 暂时过滤掉, 避免在正常登录/桌面操作下产生大量测试告警。
    //
    if (IntLixRootkitIsWhitelistedTask(pTask))
    {
        return;
    }

    //
    // “简洁版行为谓词”:
    //  - 语义层(sem): 非 root -> root
    //  - 主体层(subj): 调用方模块/信任状态
    //  - 上下文层(ctx): 进程是否属于常见提权链路(sudo/su/login/sshd 等)
    //  - 频率层(freq): 本 task 的 commit_creds 历史调用次数 + stolenTokens 线索
    //  - 组合迹象(sig): modifier 在滑窗内出现过的其它高价值行为类别(例如 SymEnum)
    //  - 输出: PASS/WARN/ALERT (仅 ALERT 会生成 BDINT 事件)
    //
    DWORD   commitCount = 0;
    BOOLEAN hasHistory  = IntLixRkCommitViewGetHistory(pTask, &commitCount);
    BOOLEAN stolen      = pTask->Dpi.StolenTokens ? TRUE : FALSE;

    const char *procName = (NULL != pTask->ProcName && 0 != pTask->ProcNameLength)
                           ? pTask->ProcName
                           : pTask->Comm;

    // 主体层: 归因到 KERNEL_DRIVER，并映射到 modifier/trust。
    KERNEL_DRIVER *pDrv = (0 != CallerRip) ? IntDriverFindByAddress(CallerRip) : NULL;

    const char *modName = (NULL != pDrv && NULL != pDrv->Name) ? (const char *)pDrv->Name : "unknown";

    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    BOOLEAN hasLinks = FALSE;
    (void)IntLixRkBaselineGetModifierInfoForDriver(pDrv, &modId, &trust, &hasLinks);

    DWORD modHighCount = 0;
    QWORD winStartTick = 0;
    QWORD lastEventTick = 0;
    DWORD eventMask = 0;
    (void)IntLixRkTrustQuery(modId, &modHighCount, &winStartTick, &lastEventTick, &eventMask);

    const BOOLEAN sigSymEnum =
        (0 != (eventMask & (1u << (DWORD)lixRkTrustEventSymEnum)));

    // 上下文层: 简易判定“是否属于常见提权链路”
    const char *ctxTag = IntLixRkMatchExpectedPrivEscContext(pTask);
    const BOOLEAN ctxExpected = (NULL != ctxTag);

    // 输出层: PASS/WARN/ALERT
    const char *verdict = "ALERT";
    if (trust == lixRkModifierTrustKernel)
    {
        verdict = ctxExpected ? "PASS" : "WARN";
    }
    else if (trust == lixRkModifierTrustBenign)
    {
        verdict = ctxExpected ? "WARN" : "ALERT";
    }
    else
    {
        verdict = "ALERT";
    }

    // 频率层/组合迹象只影响日志与严重性，不改变 verdict 的大方向。
    DWORD severity = 80;
    switch (trust)
    {
    case lixRkModifierTrustBenign:    severity = 70; break;
    case lixRkModifierTrustMonitored: severity = 80; break;
    case lixRkModifierTrustSuspect:   severity = 90; break;
    case lixRkModifierTrustUnknown:   severity = 90; break;
    case lixRkModifierTrustKernel:    severity = 60; break;
    default:                          severity = 80; break;
    }

    if (!ctxExpected)
    {
        severity += 5;
    }

    if (sigSymEnum)
    {
        severity += 5;
    }

    if (stolen)
    {
        severity += 10;    // 凭据完整性已被破坏 – 风险更高
    }

    if (hasHistory)
    {
        if (commitCount > 3)
        {
            severity += 10;    // 同一 task 多次提权
        }
        else if (commitCount > 1)
        {
            severity += 5;     // 有少量历史调用
        }
    }

    if (severity > 100)
    {
        severity = 100;
    }

    // 输出一条“分层谓词”日志，方便快速验证判断链路；PASS 做轻量节流避免刷屏。
    if (0 == strcmp(verdict, "PASS"))
    {
        if (gLixRkCredPredPassLogCount < 16)
        {
            LOG("[LIX-RK] cred_pred verdict=%s pid=%d proc='%s' sem=nonroot->root "
                "uid:%u->%u euid:%u->%u fsuid:%u->%u suid:%u->%u "
                "subj_mod='%s' mod_id=%llu trust=%s links=%u rip=0x%016llx "
                "ctx_expected=%u ctx_tag='%s' freq(commit_hist=%u stolen=%u) "
                "mod_win_high=%u sig_mask=0x%08x sig_sym=%u bl_ver=%llu\n",
                verdict,
                pTask->Pid,
                procName ? procName : "",
                oldView.uid, newView.uid,
                oldView.euid, newView.euid,
                oldView.fsuid, newView.fsuid,
                oldView.suid, newView.suid,
                modName ? modName : "",
                modId,
                IntLixRkTrustStateToString(trust),
                hasLinks ? 1u : 0u,
                CallerRip,
                ctxExpected ? 1u : 0u,
                ctxTag ? ctxTag : "",
                hasHistory ? commitCount : 0u,
                stolen ? 1u : 0u,
                modHighCount,
                eventMask,
                sigSymEnum ? 1u : 0u,
                IntLixRkBaselineGetVersion());
            gLixRkCredPredPassLogCount++;
        }
    }
    else
    {
        LOG("[LIX-RK] cred_pred verdict=%s pid=%d proc='%s' sem=nonroot->root "
            "uid:%u->%u euid:%u->%u fsuid:%u->%u suid:%u->%u "
            "subj_mod='%s' mod_id=%llu trust=%s links=%u rip=0x%016llx "
            "ctx_expected=%u ctx_tag='%s' freq(commit_hist=%u stolen=%u) "
            "mod_win_high=%u sig_mask=0x%08x sig_sym=%u bl_ver=%llu\n",
            verdict,
            pTask->Pid,
            procName ? procName : "",
            oldView.uid, newView.uid,
            oldView.euid, newView.euid,
            oldView.fsuid, newView.fsuid,
            oldView.suid, newView.suid,
            modName ? modName : "",
            modId,
            IntLixRkTrustStateToString(trust),
            hasLinks ? 1u : 0u,
            CallerRip,
            ctxExpected ? 1u : 0u,
            ctxTag ? ctxTag : "",
            hasHistory ? commitCount : 0u,
            stolen ? 1u : 0u,
            modHighCount,
            eventMask,
            sigSymEnum ? 1u : 0u,
            IntLixRkBaselineGetVersion());
    }

    // 仅对 ALERT 级别生成 BDINT 事件，避免 sudo/login 等正常链路刷屏。
    if (0 != strcmp(verdict, "ALERT"))
    {
        return;
    }

    // 信任统计：对实际告警类提权事件，累加到 modifier 的滑窗中。
    IntLixRkTrustUpdate(modId, lixRkTrustEventCredEscalation);
    // Refresh trust after the update so the emitted event reflects the current trust state.
    (void)IntLixRkBaselineGetModifierInfoForDriver(pDrv, &modId, &trust, &hasLinks);

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    // 填 Header 基本信息
    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    //
    // rootkit 行为事件当前仅用于告警/日志，不对 guest 做阻断；因此 Action 置为 Allowed，
    // 避免上层策略/daemon 将其误解为需要 remediation 的阻断型事件。
    //
    pEvent->Header.Action = introGuestAllowed;
    pEvent->Header.Reason = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;                 // MITRE T1014 Rootkit

    // 补充当前 CPU 上下文, 便于在 daemon 侧查看触发指令与寄存器。
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    if (0 != CallerRip && pEvent->Header.CpuContext.Valid)
    {
        pEvent->Header.CpuContext.Rip = CallerRip;
    }

    // 该事件来源于当前 task，上报时补齐 Header.CurrentProcess，便于 daemon 聚合/展示。
    IntAlertFillLixProcess(pTask, &pEvent->Header.CurrentProcess);

    // 事件语义：异常提权
    pEvent->EventType = rkEventCredEscalation;
    pEvent->Severity  = severity;

    // Safe copy constant strings into fixed-size buffers.
    // NOTE: keep them short enough to avoid truncation.
    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
    strncpy(pEvent->RuleId, "RK-CRED-ESC", sizeof(pEvent->RuleId) - 1);
    strncpy(pEvent->RuleName, "commit_creds_priv_esc", sizeof(pEvent->RuleName) - 1);

    // 受害者：当前进程
    pEvent->Victim.Type = introObjectTypeProcess;
    IntAlertFillLixProcess(pTask, &pEvent->Victim.Process);

    //
    // 行为来源：通过 CallerRip 映射到触发 commit_creds 的内核模块。
    // 对于 ALERT 场景, 调用方通常来自非核心内核模块 (或未知模块)。
    //
    {
        if (NULL != pDrv)
        {
            pEvent->Originator.Type = introObjectTypeKmModule;
            IntAlertFillLixKmModule(pDrv, &pEvent->Originator.Module);
        }
        else
        {
            pEvent->Originator.Type = introObjectTypeInternal;
        }
    }

    // 简单描述，方便在 daemon 侧直接打印。这里附带 CallerRip, 以及 Originator 模块的
    // 名称 (如有) 便于人工分析。
    // Keep the description bounded for -Wformat-truncation: cap printable strings.
    // Keep the description bounded for -Wformat-truncation: cap printable strings and prefer semantic fields.
    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "cred=ALERT pid=%d proc='%.15s' uid:%u->%u euid:%u->%u "
             "rip=0x%016llx mod='%.15s' ctx=%u tag='%.15s' stolen=%u hist=%u sig=0x%08x bl=%llu",
             pTask->Pid,
             procName ? procName : "",
             oldView.uid, newView.uid,
             oldView.euid, newView.euid,
             CallerRip,
             modName ? modName : "",
             ctxExpected ? 1u : 0u,
             ctxTag ? ctxTag : "",
             stolen ? 1u : 0u,
             hasHistory ? commitCount : 0u,
             eventMask,
             IntLixRkBaselineGetVersion());

    //
    // Structured semantic summary:
    // - OldValue packs (uid,euid)
    // - NewValue packs (uid,euid)
    // This allows the daemon-side behavior baseline to build a stable targetKey without parsing Description.
    //
    pEvent->ChangeSummary.OldValue = ((QWORD)oldView.uid & 0xffffffffull) |
                                    (((QWORD)oldView.euid & 0xffffffffull) << 32);
    pEvent->ChangeSummary.NewValue = ((QWORD)newView.uid & 0xffffffffull) |
                                    (((QWORD)newView.euid & 0xffffffffull) << 32);

    // 附带基线/修改者信息，便于 daemon/UI 侧聚合/展示。
    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    strlcpy(pEvent->ModifierName, modName ? modName : "unknown", sizeof(pEvent->ModifierName));

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerDetour);
    pEvent->Evidence.Behavior.Operation        = rkBehaviorCommitCreds;
    pEvent->Evidence.Behavior.CallerRip        = CallerRip;
    pEvent->Evidence.Behavior.CallerModuleBase = (NULL != pDrv) ? pDrv->BaseVa : 0;
    pEvent->Evidence.Behavior.Arg0             = OldCredGva;
    pEvent->Evidence.Behavior.Arg1             = NewCredGva;
    pEvent->Evidence.Behavior.Arg2             = pEvent->ChangeSummary.OldValue; // (uid,euid) packed
    pEvent->Evidence.Behavior.Arg3             = pEvent->ChangeSummary.NewValue; // (uid,euid) packed

    //
    // 对于已经通过所有过滤条件的异常提权, 额外输出一条简要调试日志, 替代之前
    // “每次 commit_creds 调用都打印”的高噪音行为。
    //
    LOG("[LIX-RK] cred escalation: pid=%d proc='%s' callerRip=0x%016llx originModule='%s' "
        "oldCred=0x%016llx newCred=0x%016llx\n",
        pTask->Pid,
        procName ? procName : "",
        CallerRip,
        modName ? modName : "",
        OldCredGva,
        NewCredGva);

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
    static BOOLEAN sCv2ColdRunDone = FALSE;

    //
    // 1) 初始化基线子系统。若失败, 记录错误但仍允许 rootkit 子系统继续初始化,
    //    以便在基线不可用时仍能测试纯行为/视图类检测逻辑。
    //
    status = IntLixRkBaselineInit();
    if (!INT_SUCCESS(status))
    {
        ERROR("[ERROR] IntLixRkBaselineInit failed: 0x%08x\n", status);
        // 不在此返回, 允许部分功能继续工作。
    }
    // 注意: 不再在 RootkitInit 阶段默认开启静态锚点检测；
    //  - daemon 会在 introspection 启动时尝试 `!rk_bl_load`（成功后 baseline 子系统会自动启用静态锚点检查）；
    //  - 或者管理员也可手工 `!rk_bl_enable` 强制启用（例如用于临时调试）。

    gLixRootkitInitialized = TRUE;

    LOG("[LIX-RK] Linux rootkit monitoring subsystem initialized.\n");

    //
    // 1b) CR0.WP monitoring: detect write-protect disable windows.
    // Note: we never block the write, only record an event; daemon policy decides whether to escalate.
    //
    if (NULL == gLixRkCr0Hook)
    {
        status = IntHookCrSetHook(0, 0, IntLixRootkitCr0WriteCallback, NULL, &gLixRkCr0Hook);
        if (!INT_SUCCESS(status))
        {
            WARNING("[WARNING] IntHookCrSetHook(CR0) failed: 0x%08x; CR0.WP monitoring disabled.\n", status);
            gLixRkCr0Hook = NULL;
        }
        else
        {
            LOG("[LIX-RK] CR0.WP monitoring enabled.\n");
        }
    }

    //
    // 2) 在一个“时刻确定”的节点上做一次初始锚点检查, 便于安装代码前缀 EPT WRITE hook
    //    等运行时辅助设施。若:
    //      - gLixRkInitialCheckPending 为真, 或
    //      - 基线已启用 (例如 daemon 已执行 !rk_bl_load / 或管理员手工 !rk_bl_enable),
    //    则立即执行一次 IntLixRkBaselineCheckAnchorsSource。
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
            status = IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourcePeriodic, NULL, NULL);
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

    //
    // 3) 调试阶段暂不调用 IntLixRootkitWarmupProcessCache, 防止在
    //    IntLixGuestInitAgentCompletion 之前提前枚举 tasklist 干扰 PID 1/init
    //    的建模逻辑。后续如需恢复 warm‑up, 在验证 exec/进程建模路径稳定后再启用。
    //
    // IntLixRootkitWarmupProcessCache();

    //
    // 4) 冷启动阶段执行一次 CV‑2 (kernel ghost code) 扫描:
    //    - 构建内核 text+已知模块的 exec 区间视图;
    //    - 在 SystemCr3 下遍历所有可执行内核页, 对“落在任何已知 exec 区间之外”的
    //      页报告 RK-GHOST-VMA-PT 告警。
    //    这样即使在 HVMI 附着前已经存在的匿名/隐藏内核代码页, 也能在冷启动阶段
    //    被 CV‑2 捕获为 ghost code, 而 CV‑4 则专注于有 struct module/KERNEL_DRIVER
    //    的模块隐藏。
    //
    if (!sCv2ColdRunDone)
    {
        status = IntLixRkDetectVmaPtCrossView();
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK] CV-2 cold-start VMA/PT cross-view failed: 0x%08x\n", status);
        }
        else
        {
            LOG("[LIX-RK] CV-2 cold-start VMA/PT cross-view completed.\n");
        }
        sCv2ColdRunDone = TRUE;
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

    if (NULL != gLixRkCr0Hook)
    {
        INTSTATUS status = IntHookCrRemoveHook(gLixRkCr0Hook);
        if (!INT_SUCCESS(status))
        {
            WARNING("[WARNING] IntHookCrRemoveHook(CR0) failed: 0x%08x\n", status);
        }

        gLixRkCr0Hook = NULL;
    }

    // Best-effort: ensure we don't leak a pending CV-7 scan window across uninit.
    if (NULL != gLixRkProcScanViews)
    {
        IntLixRkFreeProcessViews(&gLixRkProcScanViews);
    }
    gLixRkProcScan.Cursor.Next = NULL;
    gLixRkProcScan.WindowDone = FALSE;
    gLixRkProcScan.TriggerFlags = 0;
    gLixRkProcScan.CorrelationId = 0;
    gLixRkProcScan.ScopeValid = FALSE;
    memzero(&gLixRkProcScan.Scope, sizeof(gLixRkProcScan.Scope));

    if (NULL != gLixRkSockScanViews)
    {
        IntLixRkFreeSocketViews(&gLixRkSockScanViews);
    }
    gLixRkSockScanTruthMode = FALSE;
    gLixRkSockScan.Cursor.Next = NULL;
    gLixRkSockScan.WindowDone = FALSE;
    gLixRkSockScan.TriggerFlags = 0;
    gLixRkSockScan.CorrelationId = 0;
    gLixRkSockScan.ScopeValid = FALSE;
    memzero(&gLixRkSockScan.Scope, sizeof(gLixRkSockScan.Scope));

    IntLixRkModulePhysReset();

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

void
IntLixRootkitSetViewsEnabled(
    _In_ BOOLEAN Enabled
    )
{
    gLixRkViewsEnabled = Enabled ? TRUE : FALSE;

    // Best-effort: when disabling, also drop any pending requests so we don't immediately
    // run a forced scan when re-enabled.
    if (!gLixRkViewsEnabled)
    {
        gLixRkProcessCvPendingTriggers     = 0;
        gLixRkModuleCvPendingTriggers      = 0;
        gLixRkSocketCvPendingTriggers      = 0;
        gLixRkKernelGhostCvPendingTriggers = 0;

        if (NULL != gLixRkProcScanViews)
        {
            IntLixRkFreeProcessViews(&gLixRkProcScanViews);
        }

        gLixRkProcScan.Cursor.Next = NULL;
        gLixRkProcScan.WindowDone = FALSE;
        gLixRkProcScan.TriggerFlags = 0;
        gLixRkProcScan.CorrelationId = 0;
        gLixRkProcScan.ScopeValid = FALSE;
        memzero(&gLixRkProcScan.Scope, sizeof(gLixRkProcScan.Scope));
    }
}

void
IntLixRootkitSetMonitorProfileAuto(
    _In_ BOOLEAN Enabled
    )
{
    gLixRkProfileAutoEnabled = Enabled ? TRUE : FALSE;

    if (gLixRkProfileAutoEnabled)
    {
        gLixRkMonitorProfile = IntLixRkSelectAutoProfile();
    }

    if (gLixRkAppliedProfile != gLixRkMonitorProfile)
    {
        IntLixRkApplyMonitorProfile(gLixRkMonitorProfile, TRUE);
    }
}

BOOLEAN
IntLixRootkitIsMonitorProfileAutoEnabled(
    void
    )
{
    return gLixRkProfileAutoEnabled;
}

void
IntLixRootkitSetMonitorProfile(
    _In_ LIX_RK_MONITOR_PROFILE Profile
    )
{
    gLixRkProfileAutoEnabled = FALSE;
    gLixRkMonitorProfile = Profile;

    if (gLixRkAppliedProfile != gLixRkMonitorProfile)
    {
        IntLixRkApplyMonitorProfile(gLixRkMonitorProfile, TRUE);
    }
}

LIX_RK_MONITOR_PROFILE
IntLixRootkitGetMonitorProfile(
    void
    )
{
    return gLixRkMonitorProfile;
}

INTSTATUS
IntLixRootkitGetMonitorProfileStatus(
    _Out_ LIX_RK_MONITOR_PROFILE_STATUS *Status
    )
{
    if (NULL == Status)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    memzero(Status, sizeof(*Status));

    Status->AutoEnabled = gLixRkProfileAutoEnabled;
    Status->Profile = gLixRkMonitorProfile;

    Status->AnchorCheckIntervalSec = gLixRkAnchorCheckIntervalSec;
    Status->CrossViewIntervalSec   = gLixRkCrossViewIntervalSec;
    Status->CvProcIntervalSec      = gLixRkCvProcIntervalSec;
    Status->CvProcfsIntervalSec    = gLixRkCvProcfsIntervalSec;
    Status->CvSocketIntervalSec    = gLixRkCvSocketIntervalSec;
    Status->CvSocketTasksPerBatch  = gLixRkCvSocketTasksPerBatch;
    Status->CvModuleIntervalSec    = gLixRkCvModuleIntervalSec;
    Status->CvLsmIntervalSec       = gLixRkCvLsmIntervalSec;
    Status->CvGhostIntervalSec     = gLixRkCvGhostIntervalSec;
    Status->CvGhostEnabled         = gLixRkCvGhostEnabled;
    Status->InlineExecEnabled      = IntLixRkBaselineIsInlineExecEnabled();

    return INT_STATUS_SUCCESS;
}


BOOLEAN
IntLixRootkitIsViewsEnabled(
    void
    )
{
    return gLixRkViewsEnabled;
}

void
IntLixRootkitSetSocketCvEnabled(
    _In_ BOOLEAN Enabled
    )
{
    gLixRkCvSocketEnabled = Enabled ? TRUE : FALSE;

    if (!gLixRkCvSocketEnabled)
    {
        gLixRkSocketCvPendingTriggers = 0;
        gLixRkSocketCvCorrelationId = 0;
        gLixRkSocketCvScopeValid = FALSE;
        memzero(&gLixRkSocketCvScope, sizeof(gLixRkSocketCvScope));

        if (NULL != gLixRkSockScanViews)
        {
            IntLixRkFreeSocketViews(&gLixRkSockScanViews);
            gLixRkSockScanTruthMode = FALSE;
        }
        gLixRkSockScan.Cursor.Next = NULL;
        gLixRkSockScan.WindowDone = FALSE;
    }
    else
    {
        // When CV-7 is enabled, discard any pending “truth snapshot” requests.
        gLixRkSocketTruthPendingTriggers = 0;
        gLixRkSocketTruthCorrelationId = 0;

        if (NULL != gLixRkSockScanViews)
        {
            IntLixRkFreeSocketViews(&gLixRkSockScanViews);
            gLixRkSockScanTruthMode = FALSE;
        }
        gLixRkSockScan.Cursor.Next = NULL;
        gLixRkSockScan.WindowDone = FALSE;
    }
}

BOOLEAN
IntLixRootkitIsSocketCvEnabled(
    void
    )
{
    return gLixRkCvSocketEnabled;
}


void
IntLixRootkitRequestProcessCrossView(
    _In_ DWORD TriggerFlags
    )
{
    IntLixRootkitRequestProcessCrossViewScoped(NULL, TriggerFlags);
}


void
IntLixRootkitRequestModuleCrossView(
    _In_ DWORD TriggerFlags
    )
{
    IntLixRootkitRequestModuleCrossViewScoped(NULL, TriggerFlags);
}


void
IntLixRootkitRequestSocketCrossView(
    _In_ DWORD TriggerFlags
    )
{
    IntLixRootkitRequestSocketCrossViewScoped(NULL, TriggerFlags);
}

void
IntLixRootkitRequestSocketTruthSnapshot(
    _In_ DWORD TriggerFlags
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    // If CV-7 is enabled, the normal socket cross-view already provides the physical FD set and summary.
    if (gLixRkCvSocketEnabled)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;

    const DWORD newFlags =
        rkTriggerRequested |
        (TriggerFlags & (rkTriggerPeriodic | rkTriggerEptWrite | rkTriggerMsrWrite | rkTriggerDetour | rkTriggerEptExec));
    const BOOLEAN firstRequest = (0 == gLixRkSocketTruthPendingTriggers);

    gLixRkSocketTruthPendingTriggers |= newFlags;

    if (firstRequest || 0 == gLixRkSocketTruthCorrelationId)
    {
        gLixRkSocketTruthCorrelationId = now;
    }

    if (firstRequest)
    {
        LOG("[LIX-RK] Truth request: view=socket_fd flags=0x%08x corr=%llu\n",
            newFlags,
            (unsigned long long)gLixRkSocketTruthCorrelationId);
    }
}


void
IntLixRootkitRequestKernelGhostCrossView(
    _In_ DWORD TriggerFlags
    )
{
    IntLixRootkitRequestKernelGhostCrossViewScoped(NULL, TriggerFlags);
}


void
IntLixRootkitRequestProcessCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;

    // Only process scopes are accepted here; other scope types have dedicated request APIs.
    if (!IntLixRkScopeIsEmpty(Scope) && Scope->Type == lixRkScopeProcess)
    {
        gLixRkProcessCvScope = *Scope;
        gLixRkProcessCvScopeValid = TRUE;
    }
    else
    {
        gLixRkProcessCvScopeValid = FALSE;
        memzero(&gLixRkProcessCvScope, sizeof(gLixRkProcessCvScope));
    }

    const DWORD newFlags =
        rkTriggerRequested |
        (TriggerFlags & (rkTriggerPeriodic | rkTriggerEptWrite | rkTriggerMsrWrite | rkTriggerDetour | rkTriggerEptExec));
    const BOOLEAN firstRequest = (0 == gLixRkProcessCvPendingTriggers);

    gLixRkProcessCvPendingTriggers |= newFlags;

    if (firstRequest || 0 == gLixRkProcessCvCorrelationId)
    {
        gLixRkProcessCvCorrelationId = now;
    }

    if (firstRequest)
    {
        LOG("[LIX-RK] CV request: cv=proc flags=0x%08x corr=%llu scope=%u pid=%u task=0x%016llx\n",
            newFlags,
            (unsigned long long)gLixRkProcessCvCorrelationId,
            gLixRkProcessCvScopeValid ? (unsigned)gLixRkProcessCvScope.Type : 0u,
            gLixRkProcessCvScopeValid ? gLixRkProcessCvScope.Process.Pid : 0u,
            gLixRkProcessCvScopeValid ? gLixRkProcessCvScope.Process.TaskGva : 0ull);
    }
}


void
IntLixRootkitRequestModuleCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;

    if (!IntLixRkScopeIsEmpty(Scope) && Scope->Type == lixRkScopeModule)
    {
        gLixRkModuleCvScope = *Scope;
        gLixRkModuleCvScopeValid = TRUE;
    }
    else
    {
        gLixRkModuleCvScopeValid = FALSE;
        memzero(&gLixRkModuleCvScope, sizeof(gLixRkModuleCvScope));
    }

    const DWORD newFlags =
        rkTriggerRequested |
        (TriggerFlags & (rkTriggerPeriodic | rkTriggerEptWrite | rkTriggerMsrWrite | rkTriggerDetour | rkTriggerEptExec));
    const BOOLEAN firstRequest = (0 == gLixRkModuleCvPendingTriggers);

    gLixRkModuleCvPendingTriggers |= newFlags;

    if (firstRequest || 0 == gLixRkModuleCvCorrelationId)
    {
        gLixRkModuleCvCorrelationId = now;
    }

    if (firstRequest)
    {
        LOG("[LIX-RK] CV request: cv=module flags=0x%08x corr=%llu scope=%u core=0x%016llx gva=0x%016llx\n",
            newFlags,
            (unsigned long long)gLixRkModuleCvCorrelationId,
            gLixRkModuleCvScopeValid ? (unsigned)gLixRkModuleCvScope.Type : 0u,
            gLixRkModuleCvScopeValid ? gLixRkModuleCvScope.Module.CoreBase : 0ull,
            gLixRkModuleCvScopeValid ? gLixRkModuleCvScope.Module.ModuleGva : 0ull);
    }
}


void
IntLixRootkitRequestSocketCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;

    if (!gLixRkCvSocketEnabled)
    {
        // Avoid forcing cross-view ticks from socket-related events if CV-7 is disabled.
        gLixRkSocketCvPendingTriggers = 0;
        gLixRkSocketCvCorrelationId = 0;
        gLixRkSocketCvScopeValid = FALSE;
        memzero(&gLixRkSocketCvScope, sizeof(gLixRkSocketCvScope));
        return;
    }

    if (!IntLixRkScopeIsEmpty(Scope) &&
        (Scope->Type == lixRkScopeSocket || Scope->Type == lixRkScopeProcess))
    {
        gLixRkSocketCvScope = *Scope;
        gLixRkSocketCvScopeValid = TRUE;
    }
    else
    {
        gLixRkSocketCvScopeValid = FALSE;
        memzero(&gLixRkSocketCvScope, sizeof(gLixRkSocketCvScope));
    }

    const DWORD newFlags =
        rkTriggerRequested |
        (TriggerFlags & (rkTriggerPeriodic | rkTriggerEptWrite | rkTriggerMsrWrite | rkTriggerDetour | rkTriggerEptExec));
    const BOOLEAN firstRequest = (0 == gLixRkSocketCvPendingTriggers);

    gLixRkSocketCvPendingTriggers |= newFlags;

    if (firstRequest || 0 == gLixRkSocketCvCorrelationId)
    {
        gLixRkSocketCvCorrelationId = now;
    }

    if (firstRequest)
    {
        QWORD sock = 0;
        DWORD pid = 0;
        QWORD task = 0;

        if (gLixRkSocketCvScopeValid)
        {
            if (gLixRkSocketCvScope.Type == lixRkScopeSocket)
            {
                sock = gLixRkSocketCvScope.Socket.SockGva;
                pid  = gLixRkSocketCvScope.Socket.Pid;
            }
            else if (gLixRkSocketCvScope.Type == lixRkScopeProcess)
            {
                pid  = gLixRkSocketCvScope.Process.Pid;
                task = gLixRkSocketCvScope.Process.TaskGva;
            }
        }

        LOG("[LIX-RK] CV request: cv=socket flags=0x%08x corr=%llu scope=%u sock=0x%016llx pid=%u task=0x%016llx\n",
            newFlags,
            (unsigned long long)gLixRkSocketCvCorrelationId,
            gLixRkSocketCvScopeValid ? (unsigned)gLixRkSocketCvScope.Type : 0u,
            sock,
            pid,
            task);
    }
}


void
IntLixRootkitRequestKernelGhostCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;

    if (!IntLixRkScopeIsEmpty(Scope))
    {
        gLixRkKernelGhostCvScope = *Scope;
        gLixRkKernelGhostCvScopeValid = TRUE;
    }
    else
    {
        gLixRkKernelGhostCvScopeValid = FALSE;
        memzero(&gLixRkKernelGhostCvScope, sizeof(gLixRkKernelGhostCvScope));
    }

    const DWORD newFlags =
        rkTriggerRequested |
        (TriggerFlags & (rkTriggerPeriodic | rkTriggerEptWrite | rkTriggerMsrWrite | rkTriggerDetour | rkTriggerEptExec));
    const BOOLEAN firstRequest = (0 == gLixRkKernelGhostCvPendingTriggers);

    gLixRkKernelGhostCvPendingTriggers |= newFlags;

    if (firstRequest || 0 == gLixRkKernelGhostCvCorrelationId)
    {
        gLixRkKernelGhostCvCorrelationId = now;
    }

    if (firstRequest)
    {
        const QWORD start = (gLixRkKernelGhostCvScopeValid && gLixRkKernelGhostCvScope.Type == lixRkScopeKernelVaRange)
                            ? gLixRkKernelGhostCvScope.KernelVa.Start
                            : 0ull;
        const QWORD end = (gLixRkKernelGhostCvScopeValid && gLixRkKernelGhostCvScope.Type == lixRkScopeKernelVaRange)
                          ? gLixRkKernelGhostCvScope.KernelVa.End
                          : 0ull;

        LOG("[LIX-RK] CV request: cv=ghost flags=0x%08x corr=%llu scope=%u range=[0x%016llx-0x%016llx)\n",
            newFlags,
            (unsigned long long)gLixRkKernelGhostCvCorrelationId,
            gLixRkKernelGhostCvScopeValid ? (unsigned)gLixRkKernelGhostCvScope.Type : 0u,
            start,
            end);
    }
}


void
IntLixRootkitOnCredIntegrityViolation(
    _In_ const LIX_TASK_OBJECT *Task
    )
{
    if (!gLixRootkitInitialized || NULL == Task)
    {
        return;
    }

    //
    // 仅针对用户态进程记录 cred 完整性视图的不一致; 内核线程 / pid0 属于内核内部
    // 管理对象, 在 rootkit 检测视角下噪音较大。
    //
    if (Task->KernelMode || 0 == Task->Pid)
    {
        return;
    }

    //
    // 行为视图对比: 查看该进程在此之前是否曾经执行过 commit_creds。
    //  - hasHistory == FALSE: 完整性视图已报 cred 被篡改, 但行为视图中从未观察到
    //    commit_creds 调用, 更符合“直接 DKOM 修改 struct cred”的攻击模式;
    //  - hasHistory == TRUE: cred 被篡改, 但也存在 commit_creds 调用历史 – 仍然是异常,
    //    但不再强调“无行为支撑”的 cross‑view 差异。
    //
    DWORD   commitCount = 0;
    BOOLEAN hasHistory  = IntLixRkCommitViewGetHistory(Task, &commitCount);

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    //
    // 这里从 rootkit 视角将 lixcred 的完整性告警重新表述为一个 CV‑3 视图不一致：
    //  - 视图 A: 基线/完整性引擎中“该进程 cred 应当保持不变”的期望;
    //  - 视图 B: 实际 struct cred 内容 (hash 已发生变化)。
    //
    // Default: do not block tracing/debug patching in the guest; use trust state to decide escalation.
    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // 补齐 CPU 上下文与当前进程信息，便于 daemon 侧聚合与定位。
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    IntAlertFillLixProcess(Task, &pEvent->Header.CurrentProcess);

    pEvent->EventType = rkEventOther;
    pEvent->Severity  = 55;   // 介于单纯完整性告警与明确提权/ghost code 之间

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    if (!hasHistory)
    {
        // 视图层面的 CV‑3 差异: 状态视图看到 cred 被篡改, 但行为视图中未见任何
        // commit_creds 调用 – 更偏向“静默 DKOM”。
        strncpy(pEvent->RuleId,   "RK-CRED-CV-NOCOMMIT",         sizeof(pEvent->RuleId)   - 1);
        strncpy(pEvent->RuleName, "cred_tamper_without_commit",  sizeof(pEvent->RuleName) - 1);
    }
    else
    {
        // 仍然记录为完整性视图不一致, 同时在 ChangeSummary 中附带已观察到的调用次数。
        strncpy(pEvent->RuleId,   "RK-CRED-INTEGRITY",       sizeof(pEvent->RuleId)   - 1);
        strncpy(pEvent->RuleName, "cred_integrity_mismatch", sizeof(pEvent->RuleName) - 1);
    }

    // 受害者: 当前进程
    pEvent->Victim.Type = introObjectTypeProcess;
    IntAlertFillLixProcess(Task, &pEvent->Victim.Process);

    // 行为来源: 暂无具体模块归因, 作为内部 cross‑view 记录。
    pEvent->Originator.Type = introObjectTypeInternal;

    const char *procName = (NULL != Task->ProcName && 0 != Task->ProcNameLength)
                           ? Task->ProcName
                           : Task->Comm;

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "cred cross-view: integrity engine reports credential tampering for "
             "pid=%u task_gva=0x%016llx name='%s' "
             "(lixcred hash mismatch vs baseline view)",
             Task->Pid,
             Task->Gva,
             procName ? procName : "");

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = hasHistory ? (QWORD)commitCount : 0;

    // 附带基线版本，便于 daemon/UI 侧聚合/展示。
    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    {
        // Best-effort attribution: treat the affected process as the subject (proc:<name> modifier).
        QWORD modId = 0;
        LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
        (void)IntLixRkBaselineGetModifierInfoForTask(Task, &modId, &trust, NULL);

        pEvent->ModifierId    = modId;
        pEvent->ModifierTrust = (DWORD)trust;

        const char *srcName = procName ? procName : "";
        SIZE_T srcLen = strnlen(srcName, LIX_COMM_SIZE);
        if (srcLen > 50)
        {
            srcLen = 50;
        }

        char modName[64];
        snprintf(modName, sizeof(modName), "proc:%.*s", (int)srcLen, srcName);
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassCrossView,
                         rkEvidenceValidCrossView,
                         0);
    pEvent->Evidence.CrossView.CvId        = 9;     // CV-9: credentials consistency (includes integrity view).
    pEvent->Evidence.CrossView.ViewMask    = 0x3;   // A(integrity/baseline) + B(actual cred state)
    pEvent->Evidence.CrossView.ScopeObject = Task->Gva;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/cred_integrity) failed: 0x%08x\n",
                status);
    }
}


// 全局开关：是否启用 rootkit 周期检查（静态锚点 + 各类交叉视图）。
// 调试排查阶段曾暂时将其置为 0；现在恢复为 1，重新启用静态锚点基线检查与
// CV‑1/1B/3/4/7/9 等视图的周期扫描。
#define LIX_RK_PERIODIC_ENABLED                   1u

// 周期检查相关参数。
#define LIX_RK_PERIODIC_ANCHOR_CHECK_INTERVAL_SEC   10u
#define LIX_RK_CROSSVIEW_CHECK_INTERVAL_SEC         60u
#define LIX_RK_CV_PROC_INTERVAL_SEC                 60u
#define LIX_RK_CV_PROCFS_INTERVAL_SEC               120u
#define LIX_RK_CV_SOCKET_INTERVAL_SEC               180u
// CV-2 ghost code 视图扫描间隔：相对较重，默认每 10 分钟跑一次。
#define LIX_RK_CV_GHOST_INTERVAL_SEC                600u
// 视图开关
#define LIX_RK_CV_PROC_ENABLED                      1u    ///< CV-1 进程视图
#define LIX_RK_CV_PROCFS_ENABLED                    1u    ///< CV-1B /proc 视图
#define LIX_RK_CV_CRED_ENABLED                      1u    ///< CV-3 cred 视图
#define LIX_RK_CV_SOCKET_ENABLED                    1u    ///< CV-7 socket 视图
// 模块视图较轻，但为了及时发现加载/隐藏，缩短周期。
#define LIX_RK_CV_MODULE_INTERVAL_SEC               120u
#define LIX_RK_CV_MODULE_ENABLED                    1u    ///< CV-4 模块视图
#define LIX_RK_CV_CRED_TEMPLATE_ENABLED             1u    ///< CV-9 init_cred 模板视图
#define LIX_RK_CV_TASK_FLAGS_ENABLED                1u    ///< 非 CV 交叉视图: task->flags 异常提示
#define LIX_RK_CV_GHOST_ENABLED                     1u    ///< CV-2 kernel ghost code (VMA/PT) 视图
#define LIX_RK_CV_MODULE_WARMUP_SKIP_SEC              0u
#define LIX_RK_CV_SOCKET_TASKS_PER_BATCH            64u
#define LIX_RK_CV_PROC_TASKS_PER_BATCH              256u
#define LIX_RK_CV_CRED_TASKS_PER_BATCH              256u


void
IntLixRootkitPeriodicCheck(
    void
    )
{
    static QWORD sLastAnchorCheckTick     = 0;
    static QWORD sLastCrossViewCheckTick = 0;
    static QWORD sLastCvProcTick         = 0;
    static QWORD sLastCvProcfsTick       = 0;
    static QWORD sLastCvSockTick         = 0;
    static QWORD sLastCvModuleTick       = 0;
    static QWORD sLastCvLsmTick          = 0;
    static QWORD sLastCvGhostTick        = 0;
    static QWORD sCvModuleWarmupEndTick  = 0;

    if (!gLixRootkitInitialized)
    {
        return;
    }

    // 调试阶段：完全关闭周期锚点检查与所有 CV 视图扫描。
    if (!LIX_RK_PERIODIC_ENABLED)
    {
        return;
    }

    // Simplified policy evolution: auto-switch between fixed monitoring profiles based on trust evolution.
    IntLixRkMaybeUpdateAutoProfile();

    // Expire any stale inline EXEC hooks (page-granular) to avoid long-lived VMEXIT storms on hot pages.
    IntLixRkBaselineExpireInlineExecHooks(gGuest.TimerCalls);

    //
    // 1) 静态锚点完整性检查 (T0 vs 当前值)。
    //
    const QWORD intervalTicks =
        (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkAnchorCheckIntervalSec;

    BOOLEAN needAnchorCheck = FALSE;
    INTRO_CPUCTX codeEptCpuCtx;
    memzero(&codeEptCpuCtx, sizeof(codeEptCpuCtx));

    if (IntLixRkBaselineConsumeInitialCheckPending())
    {
        needAnchorCheck = TRUE;
    }

    const BOOLEAN codeEptPending = IntLixRkBaselineConsumeCodeCheckPending(&codeEptCpuCtx);
    if (codeEptPending)
    {
        needAnchorCheck = TRUE;
    }

    if (0 == sLastAnchorCheckTick ||
        (gGuest.TimerCalls - sLastAnchorCheckTick) >= intervalTicks)
    {
        sLastAnchorCheckTick = gGuest.TimerCalls;
        needAnchorCheck = TRUE;
    }

    if (needAnchorCheck)
    {
        LIX_RK_CHECK_SOURCE src = lixRkCheckSourcePeriodic;
        const KERNEL_DRIVER *drvHint = NULL;
        const INTRO_CPUCTX *cpuHint = NULL;

        if (codeEptPending)
        {
            src = lixRkCheckSourceCodeEpt;
            if (codeEptCpuCtx.Valid && 0 != codeEptCpuCtx.Rip)
            {
                drvHint = IntDriverFindByAddress(codeEptCpuCtx.Rip);
                cpuHint = &codeEptCpuCtx;
            }
        }

        IntLixRkBaselineCheckAnchorsSource(src, drvHint, cpuHint);
    }

    //
    // 2) 交叉视图构建 + 简单差集检测。
    //
    const QWORD crossViewIntervalTicks =
        (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkCrossViewIntervalSec;

    // 本周期内的“当前时间”快照，供后续各视图调度使用。
    const QWORD now = gGuest.TimerCalls;

    DWORD processCvTriggers = gLixRkProcessCvPendingTriggers;
    DWORD moduleCvTriggers  = gLixRkModuleCvPendingTriggers;
    DWORD socketCvTriggers  = gLixRkCvSocketEnabled ? gLixRkSocketCvPendingTriggers : 0;
    DWORD socketTruthTriggers = gLixRkSocketTruthPendingTriggers;
    DWORD kernelCvTriggers  = gLixRkKernelGhostCvPendingTriggers;

    const BOOLEAN processCvPending = (0 != processCvTriggers);
    const BOOLEAN moduleCvPending  = (0 != moduleCvTriggers);
    const BOOLEAN socketCvPending  = (0 != socketCvTriggers);
    const BOOLEAN socketTruthPending = (0 != socketTruthTriggers);
    const BOOLEAN kernelCvPending  = (0 != kernelCvTriggers);

    // Snapshot correlation ids for deferred requests (best-effort).
    const QWORD processCvCorr = gLixRkProcessCvCorrelationId;
    const QWORD moduleCvCorr  = gLixRkModuleCvCorrelationId;
    const QWORD socketCvCorr  = gLixRkSocketCvCorrelationId;
    const QWORD socketTruthCorr = gLixRkSocketTruthCorrelationId;
    const QWORD kernelCvCorr  = gLixRkKernelGhostCvCorrelationId;

    // Consume the pending triggers (best-effort). Any new requests will set them again for the next tick.
    gLixRkProcessCvPendingTriggers     = 0;
    gLixRkModuleCvPendingTriggers      = 0;
    gLixRkSocketCvPendingTriggers      = 0;
    gLixRkSocketTruthPendingTriggers   = 0;
    gLixRkKernelGhostCvPendingTriggers = 0;
    gLixRkProcessCvCorrelationId       = 0;
    gLixRkModuleCvCorrelationId        = 0;
    gLixRkSocketCvCorrelationId        = 0;
    gLixRkSocketTruthCorrelationId     = 0;
    gLixRkKernelGhostCvCorrelationId   = 0;

    // Snapshot and clear any scoped requests (best-effort).
    LIX_RK_SCAN_SCOPE procScope;
    BOOLEAN procScopeValid = FALSE;
    memzero(&procScope, sizeof(procScope));
    if (processCvPending && gLixRkProcessCvScopeValid)
    {
        procScope = gLixRkProcessCvScope;
        procScopeValid = TRUE;
    }
    gLixRkProcessCvScopeValid = FALSE;
    memzero(&gLixRkProcessCvScope, sizeof(gLixRkProcessCvScope));

    LIX_RK_SCAN_SCOPE modScope;
    BOOLEAN modScopeValid = FALSE;
    memzero(&modScope, sizeof(modScope));
    if (moduleCvPending && gLixRkModuleCvScopeValid)
    {
        modScope = gLixRkModuleCvScope;
        modScopeValid = TRUE;
    }
    gLixRkModuleCvScopeValid = FALSE;
    memzero(&gLixRkModuleCvScope, sizeof(gLixRkModuleCvScope));

    LIX_RK_SCAN_SCOPE sockScope;
    BOOLEAN sockScopeValid = FALSE;
    memzero(&sockScope, sizeof(sockScope));
    if (socketCvPending && gLixRkSocketCvScopeValid)
    {
        sockScope = gLixRkSocketCvScope;
        sockScopeValid = TRUE;
    }
    gLixRkSocketCvScopeValid = FALSE;
    memzero(&gLixRkSocketCvScope, sizeof(gLixRkSocketCvScope));

    LIX_RK_SCAN_SCOPE ghostScope;
    BOOLEAN ghostScopeValid = FALSE;
    memzero(&ghostScope, sizeof(ghostScope));
    if (kernelCvPending && gLixRkKernelGhostCvScopeValid)
    {
        ghostScope = gLixRkKernelGhostCvScope;
        ghostScopeValid = TRUE;
    }
    gLixRkKernelGhostCvScopeValid = FALSE;
    memzero(&gLixRkKernelGhostCvScope, sizeof(gLixRkKernelGhostCvScope));

    const BOOLEAN procScanActive = (NULL != gLixRkProcScanViews);
    const BOOLEAN credScanActive = (NULL != gLixRkCredScan.Cursor.Next);
    const BOOLEAN credTemplateScanActive = (NULL != gLixRkCredTemplateScan.Cursor.Next);
    const BOOLEAN socketScanActive = (NULL != gLixRkSockScanViews);

    BOOLEAN needCrossView = FALSE;

    //
    // kernelCvPending: only force an immediate ghost scan in Aggressive profile; otherwise treat it as a hint.

    //
    // NOTE:
    //  - processCvPending 由“进程可见性相关”的代码锚点写入触发, 需要尽快做一次 CV‑1/相关视图；
    //  - moduleCvPending  由模块相关锚点/行为视图触发, 需要尽快做一次 CV‑4；
    //  - socketCvPending  由 socket 相关事件触发, 需要尽快做一次 CV‑7；
    //  - kernelCvPending 目前仅被代码锚点设置，但尚无对应的“kernel ghost”扫描接入；如果将其
    //    作为全局 force 条件，会导致启动期频繁跑全套交叉视图，严重影响桌面交互。
    //
    // 因此这里仅将 process/module/socket pending 作为“强制跑一次交叉视图”的来源；
    // kernelCvPending 只做消费清零，真正的 ghost 扫描在后续 CV‑2 单独调度。
    //
    if (procScanActive || credScanActive || credTemplateScanActive || socketScanActive ||
        processCvPending || moduleCvPending || socketCvPending || socketTruthPending)
    {
        needCrossView = TRUE;
    }

    if (!needCrossView &&
        (0 == sLastCrossViewCheckTick ||
         (gGuest.TimerCalls - sLastCrossViewCheckTick) >= crossViewIntervalTicks))
    {
        needCrossView = TRUE;
    }

    if (needCrossView)
    {
        sLastCrossViewCheckTick   = now;
        gLixRkProcessCvPendingTriggers     = 0;
        gLixRkModuleCvPendingTriggers      = 0;
        gLixRkSocketCvPendingTriggers      = 0;
        gLixRkKernelGhostCvPendingTriggers = 0;

        if (gLixRkViewsEnabled)
        {
            const QWORD cvProcTicks =
                (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkCvProcIntervalSec;
            const QWORD cvProcfsTicks =
                (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkCvProcfsIntervalSec;
            const QWORD cvSockTicks =
                (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkCvSocketIntervalSec;
            const QWORD cvModuleTicks =
                (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkCvModuleIntervalSec;
            const QWORD cvLsmTicks =
                (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkCvLsmIntervalSec;
            const LIX_RK_SCAN_SCOPE *modCvScope =
                (modScopeValid && modScope.Type == lixRkScopeModule) ? &modScope : NULL;

            const BOOLEAN forceProcCv    = processCvPending;
            const BOOLEAN forceProcfs    = processCvPending;
            const BOOLEAN forceSockCv    = gLixRkCvSocketEnabled ? socketCvPending : FALSE;
            const BOOLEAN forceModuleCv  = moduleCvPending;

            const BOOLEAN procOrCredScanActive =
                (NULL != gLixRkProcScanViews) ||
                (NULL != gLixRkCredScan.Cursor.Next) ||
                (NULL != gLixRkCredTemplateScan.Cursor.Next);

            if ((LIX_RK_CV_PROC_ENABLED || LIX_RK_CV_CRED_ENABLED) &&
                (procOrCredScanActive ||
                 forceProcCv ||
                 0 == sLastCvProcTick ||
                 (now - sLastCvProcTick) >= cvProcTicks))
            {
                // For paged scans, keep progressing every periodic tick once a window starts.
                // Only refresh the interval timestamp when opening a new window.
                if (!procOrCredScanActive)
                {
                    sLastCvProcTick = now;
                }

                if (LIX_RK_CV_PROC_ENABLED)
                {
                    if (NULL == gLixRkProcScanViews)
                    {
                        gLixRkProcScan.TriggerFlags =
                            rkTriggerPeriodic | (forceProcCv ? processCvTriggers : 0);
                        gLixRkProcScan.CorrelationId = forceProcCv ? processCvCorr : 0;

                        gLixRkProcScan.ScopeValid = (procScopeValid && procScope.Type == lixRkScopeProcess);
                        if (gLixRkProcScan.ScopeValid)
                        {
                            gLixRkProcScan.Scope = procScope;
                        }
                        else
                        {
                            memzero(&gLixRkProcScan.Scope, sizeof(gLixRkProcScan.Scope));
                        }

                        gLixRkProcScan.Cursor.Next = NULL;
                        gLixRkProcScan.WindowDone = FALSE;

                        const LIX_RK_SCAN_SCOPE *procInitScope =
                            (gLixRkProcScan.ScopeValid && gLixRkProcScan.Scope.Type == lixRkScopeProcess)
                                ? &gLixRkProcScan.Scope
                                : NULL;

                        INTSTATUS status = IntLixRkInitProcessViews(&gLixRkProcScanViews, procInitScope);
                        if (!INT_SUCCESS(status) || NULL == gLixRkProcScanViews)
                        {
                            if (NULL != gLixRkProcScanViews)
                            {
                                IntLixRkFreeProcessViews(&gLixRkProcScanViews);
                            }
                            gLixRkProcScan.Cursor.Next = NULL;
                            gLixRkProcScan.WindowDone = FALSE;
                            gLixRkProcScan.TriggerFlags = 0;
                            gLixRkProcScan.CorrelationId = 0;
                            gLixRkProcScan.ScopeValid = FALSE;
                            memzero(&gLixRkProcScan.Scope, sizeof(gLixRkProcScan.Scope));
                        }
                    }
                    else if (forceProcCv)
                    {
                        // Best-effort: merge any new deferred request flags into the ongoing scan.
                        gLixRkProcScan.TriggerFlags |= processCvTriggers;
                        if (0 == gLixRkProcScan.CorrelationId)
                        {
                            gLixRkProcScan.CorrelationId = processCvCorr;
                        }

                        if (!gLixRkProcScan.ScopeValid && procScopeValid && procScope.Type == lixRkScopeProcess)
                        {
                            gLixRkProcScan.Scope = procScope;
                            gLixRkProcScan.ScopeValid = TRUE;
                        }
                    }

                    if (NULL != gLixRkProcScanViews)
                    {
                        const LIX_RK_SCAN_SCOPE *procCvScope =
                            (gLixRkProcScan.ScopeValid && gLixRkProcScan.Scope.Type == lixRkScopeProcess)
                                ? &gLixRkProcScan.Scope
                                : NULL;

                        INTSTATUS status = IntLixRkProcessViewsCollectPhysicalPaged(gLixRkProcScanViews,
                                                                                     LIX_RK_CV_PROC_TASKS_PER_BATCH,
                                                                                     &gLixRkProcScan.Cursor,
                                                                                     &gLixRkProcScan.WindowDone,
                                                                                     procCvScope);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK] CV-1 process scan (paged physical) failed: 0x%08x\n", status);
                            IntLixRkFreeProcessViews(&gLixRkProcScanViews);
                            gLixRkProcScan.Cursor.Next = NULL;
                            gLixRkProcScan.WindowDone = FALSE;
                            gLixRkProcScan.TriggerFlags = 0;
                            gLixRkProcScan.CorrelationId = 0;
                            gLixRkProcScan.ScopeValid = FALSE;
                            memzero(&gLixRkProcScan.Scope, sizeof(gLixRkProcScan.Scope));
                        }
                        else if (gLixRkProcScan.WindowDone)
                        {
                            IntLixRkCvSetCurrentRunContext(1,
                                                           gLixRkProcScan.TriggerFlags,
                                                           gLixRkProcScan.CorrelationId);
                            IntLixRkDetectProcessCrossView(gLixRkProcScanViews);
                            IntLixRkPendingHiddenProcessFlush();
                            IntLixRkPendingCv1DesyncFlush();
                            IntLixRkCvReportSummary(1, "process");

                            IntLixRkFreeProcessViews(&gLixRkProcScanViews);
                            gLixRkProcScan.Cursor.Next = NULL;
                            gLixRkProcScan.WindowDone = FALSE;
                            gLixRkProcScan.TriggerFlags = 0;
                            gLixRkProcScan.CorrelationId = 0;
                            gLixRkProcScan.ScopeValid = FALSE;
                            memzero(&gLixRkProcScan.Scope, sizeof(gLixRkProcScan.Scope));
                        }
                    }
                }

                if (LIX_RK_CV_CRED_ENABLED)
                {
                    // Paged CV-3: set the run context when starting a new full scan.
                    if (NULL == gLixRkCredScan.Cursor.Next)
                    {
                        gLixRkCredScan.TriggerFlags =
                            rkTriggerPeriodic | (forceProcCv ? processCvTriggers : 0);
                        gLixRkCredScan.CorrelationId =
                            forceProcCv ? processCvCorr : 0;

                        IntLixRkCvSetCurrentRunContext(3,
                                                       gLixRkCredScan.TriggerFlags,
                                                       gLixRkCredScan.CorrelationId);
                    }
                    else if (forceProcCv)
                    {
                        gLixRkCredScan.TriggerFlags |= processCvTriggers;
                        if (0 == gLixRkCredScan.CorrelationId)
                        {
                            gLixRkCredScan.CorrelationId = processCvCorr;
                        }
                    }

                    IntLixRkDetectCredCrossViewPaged(LIX_RK_CV_CRED_TASKS_PER_BATCH,
                                                     &gLixRkCredScan.Cursor,
                                                     &gLixRkCredScan.WindowDone);
                }
                IntLixRkProcessPendingAgeout();

                if (LIX_RK_CV_CRED_ENABLED && gLixRkCredScan.WindowDone)
                {
                    IntLixRkPendingCredShareFlush();

                    IntLixRkCvReportSummary(3, "cred");

                    gLixRkCredScan.Cursor.Next = NULL;
                    gLixRkCredScan.WindowDone = FALSE;
                    gLixRkCredScan.TriggerFlags = 0;
                    gLixRkCredScan.CorrelationId = 0;
                }

                // CV-9: init_cred 模板滥用检测（分批）
#if LIX_RK_CV_CRED_TEMPLATE_ENABLED
                {
                    // Paged CV-9: set the run context when starting a new full scan.
                    if (NULL == gLixRkCredTemplateScan.Cursor.Next)
                    {
                        gLixRkCredTemplateScan.TriggerFlags =
                            rkTriggerPeriodic | (forceProcCv ? processCvTriggers : 0);
                        gLixRkCredTemplateScan.CorrelationId =
                            forceProcCv ? processCvCorr : 0;

                        IntLixRkCvSetCurrentRunContext(9,
                                                       gLixRkCredTemplateScan.TriggerFlags,
                                                       gLixRkCredTemplateScan.CorrelationId);
                    }
                    else if (forceProcCv)
                    {
                        gLixRkCredTemplateScan.TriggerFlags |= processCvTriggers;
                        if (0 == gLixRkCredTemplateScan.CorrelationId)
                        {
                            gLixRkCredTemplateScan.CorrelationId = processCvCorr;
                        }
                    }

                    BOOLEAN cv9Done = FALSE;
                    (void)IntLixRkDetectCredTemplateAbusePaged(LIX_RK_CV_CRED_TASKS_PER_BATCH,
                                                              &gLixRkCredTemplateScan.Cursor,
                                                              &cv9Done);
                    if (cv9Done)
                    {
                        IntLixRkCvReportSummary(9, "cred_template");

                        gLixRkCredTemplateScan.Cursor.Next = NULL;
                        gLixRkCredTemplateScan.WindowDone = FALSE;
                        gLixRkCredTemplateScan.TriggerFlags = 0;
                        gLixRkCredTemplateScan.CorrelationId = 0;
                    }
                }
#endif

#if LIX_RK_CV_TASK_FLAGS_ENABLED
                (void)IntLixRkDetectSuspiciousTaskFlags();
#endif
            }

            if (LIX_RK_CV_PROCFS_ENABLED &&
                (forceProcfs ||
                 0 == sLastCvProcfsTick ||
                 (now - sLastCvProcfsTick) >= cvProcfsTicks))
            {
                sLastCvProcfsTick = now;
                const DWORD procfsFlags = rkTriggerPeriodic | (forceProcfs ? processCvTriggers : 0);
                const QWORD procfsCorr  = forceProcfs ? processCvCorr : 0;
                IntLixRkCvSetCurrentRunContext(5, procfsFlags, procfsCorr);

                const LIX_RK_SCAN_SCOPE *procfsScope =
                    (procScopeValid && procScope.Type == lixRkScopeProcess) ? &procScope : NULL;
                INTSTATUS status = IntLixRkDetectTasklistVsProcfsScoped(procfsScope);
                if (INT_SUCCESS(status))
                {
                    IntLixRkCvReportSummary(5, "procfs");
                }
            }

            //
            // CV-7: socket cross-view (paged physical FD collection).
            //
            const BOOLEAN sockScanActive = (NULL != gLixRkSockScanViews && !gLixRkSockScanTruthMode);
            if (LIX_RK_CV_SOCKET_ENABLED &&
                gLixRkCvSocketEnabled &&
                (sockScanActive ||
                 forceSockCv ||
                 0 == sLastCvSockTick ||
                 (now - sLastCvSockTick) >= cvSockTicks))
            {
                // Start a new window when no scan is active.
                if (!sockScanActive)
                {
                    sLastCvSockTick = now;

                    gLixRkSockScanTruthMode = FALSE;

                    gLixRkSockScan.TriggerFlags =
                        rkTriggerPeriodic | (forceSockCv ? socketCvTriggers : 0);
                    gLixRkSockScan.CorrelationId =
                        forceSockCv ? socketCvCorr : now;

                    gLixRkSockScan.ScopeValid =
                        (sockScopeValid &&
                         (sockScope.Type == lixRkScopeSocket || sockScope.Type == lixRkScopeProcess));
                    if (gLixRkSockScan.ScopeValid)
                    {
                        gLixRkSockScan.Scope = sockScope;
                    }
                    else
                    {
                        memzero(&gLixRkSockScan.Scope, sizeof(gLixRkSockScan.Scope));
                    }

                    gLixRkSockScan.Cursor.Next = NULL;

                    INTSTATUS status = IntLixRkInitSocketViews(&gLixRkSockScanViews, TRUE);
                    if (!INT_SUCCESS(status) || NULL == gLixRkSockScanViews)
                    {
                        if (NULL != gLixRkSockScanViews)
                        {
                            IntLixRkFreeSocketViews(&gLixRkSockScanViews);
                        }
                        gLixRkSockScanTruthMode = FALSE;
                        gLixRkSockScan.TriggerFlags = 0;
                        gLixRkSockScan.CorrelationId = 0;
                        gLixRkSockScan.ScopeValid = FALSE;
                        memzero(&gLixRkSockScan.Scope, sizeof(gLixRkSockScan.Scope));
                        gLixRkSockScan.Cursor.Next = NULL;
                        goto socket_cv_done;
                    }
                }
                else if (forceSockCv)
                {
                    // Best-effort: merge any new deferred request flags into the ongoing scan.
                    gLixRkSockScan.TriggerFlags |= socketCvTriggers;
                    // Keep the window correlation id stable; it is already initialized at scan start.

                    if (!gLixRkSockScan.ScopeValid &&
                        sockScopeValid &&
                        (sockScope.Type == lixRkScopeSocket || sockScope.Type == lixRkScopeProcess))
                    {
                        gLixRkSockScan.Scope = sockScope;
                        gLixRkSockScan.ScopeValid = TRUE;
                    }
                }

                const LIX_RK_SCAN_SCOPE *scanScope =
                    (gLixRkSockScan.ScopeValid &&
                     (gLixRkSockScan.Scope.Type == lixRkScopeSocket || gLixRkSockScan.Scope.Type == lixRkScopeProcess))
                    ? &gLixRkSockScan.Scope
                    : NULL;

                BOOLEAN sockDone = FALSE;
                INTSTATUS status = IntLixRkSocketViewsCollectPhysicalPaged(gLixRkSockScanViews,
                                                                          gLixRkCvSocketTasksPerBatch,
                                                                          &gLixRkSockScan.Cursor,
                                                                          &sockDone,
                                                                          scanScope);
                if (!INT_SUCCESS(status))
                {
                    WARNING("[LIX-RK] CV-7 socket scan (paged physical) failed: 0x%08x\n", status);
                    if (NULL != gLixRkSockScanViews)
                    {
                        IntLixRkFreeSocketViews(&gLixRkSockScanViews);
                    }
                    gLixRkSockScanTruthMode = FALSE;
                    gLixRkSockScan.Cursor.Next = NULL;
                    gLixRkSockScan.TriggerFlags = 0;
                    gLixRkSockScan.CorrelationId = 0;
                    gLixRkSockScan.ScopeValid = FALSE;
                    memzero(&gLixRkSockScan.Scope, sizeof(gLixRkSockScan.Scope));
                    goto socket_cv_done;
                }

                if (sockDone)
                {
                    IntLixRkCvSetCurrentRunContext(7,
                                                   gLixRkSockScan.TriggerFlags,
                                                   gLixRkSockScan.CorrelationId);
                    IntLixRkDetectSocketCrossView(gLixRkSockScanViews);
                    IntLixRkFreeSocketViews(&gLixRkSockScanViews);
                    IntLixRkPendingHiddenSocketFlush();
                    IntLixRkCvReportSummary(7, "socket");

                    gLixRkSockScanTruthMode = FALSE;
                    gLixRkSockScan.Cursor.Next = NULL;
                    gLixRkSockScan.TriggerFlags = 0;
                    gLixRkSockScan.CorrelationId = 0;
                    gLixRkSockScan.ScopeValid = FALSE;
                    memzero(&gLixRkSockScan.Scope, sizeof(gLixRkSockScan.Scope));
                }
            }
socket_cv_done:
            ;

            //
            // P0-3: If CV-7 is disabled, still allow a best-effort physical FD-based socket truth snapshot
            // when requested (typically after /proc integrity alerts).
            //
            if (LIX_RK_CV_SOCKET_ENABLED &&
                !gLixRkCvSocketEnabled)
            {
                const BOOLEAN truthScanActive = (NULL != gLixRkSockScanViews && gLixRkSockScanTruthMode);
                if (socketTruthPending || truthScanActive)
                {
                    if (!truthScanActive)
                    {
                        sLastCvSockTick = now;

                        gLixRkSockScanTruthMode = TRUE;
                        gLixRkSockScan.TriggerFlags = rkTriggerPeriodic | socketTruthTriggers;
                        gLixRkSockScan.CorrelationId = (0 != socketTruthCorr) ? socketTruthCorr : now;
                        gLixRkSockScan.ScopeValid = FALSE;
                        memzero(&gLixRkSockScan.Scope, sizeof(gLixRkSockScan.Scope));

                        gLixRkSockScan.Cursor.Next = NULL;

                        INTSTATUS status = IntLixRkInitSocketViews(&gLixRkSockScanViews, FALSE);
                        if (!INT_SUCCESS(status) || NULL == gLixRkSockScanViews)
                        {
                            if (NULL != gLixRkSockScanViews)
                            {
                                IntLixRkFreeSocketViews(&gLixRkSockScanViews);
                            }
                            gLixRkSockScanTruthMode = FALSE;
                            gLixRkSockScan.TriggerFlags = 0;
                            gLixRkSockScan.CorrelationId = 0;
                            gLixRkSockScan.Cursor.Next = NULL;
                            goto socket_truth_done;
                        }
                    }

                    BOOLEAN truthDone = FALSE;
                    INTSTATUS status = IntLixRkSocketViewsCollectPhysicalPaged(gLixRkSockScanViews,
                                                                              gLixRkCvSocketTasksPerBatch,
                                                                              &gLixRkSockScan.Cursor,
                                                                              &truthDone,
                                                                              NULL);
                    if (!INT_SUCCESS(status))
                    {
                        WARNING("[LIX-RK] socket truth scan (paged physical) failed: 0x%08x\n", status);
                        if (NULL != gLixRkSockScanViews)
                        {
                            IntLixRkFreeSocketViews(&gLixRkSockScanViews);
                        }
                        gLixRkSockScanTruthMode = FALSE;
                        gLixRkSockScan.Cursor.Next = NULL;
                        gLixRkSockScan.TriggerFlags = 0;
                        gLixRkSockScan.CorrelationId = 0;
                        goto socket_truth_done;
                    }

                    if (truthDone)
                    {
                        IntLixRkCvSetCurrentRunContext(7,
                                                       gLixRkSockScan.TriggerFlags,
                                                       gLixRkSockScan.CorrelationId);
                        (void)IntLixRkReportSocketTruthSnapshot(gLixRkSockScanViews);
                        IntLixRkFreeSocketViews(&gLixRkSockScanViews);
                        IntLixRkCvReportSummary(7, "socket_truth");

                        gLixRkSockScanTruthMode = FALSE;
                        gLixRkSockScan.Cursor.Next = NULL;
                        gLixRkSockScan.TriggerFlags = 0;
                        gLixRkSockScan.CorrelationId = 0;
                    }
                }
            }
socket_truth_done:
            ;

            if (LIX_RK_CV_MODULE_ENABLED &&
                (forceModuleCv ||
                 0 == sLastCvModuleTick ||
                 (now - sLastCvModuleTick) >= cvModuleTicks))
            {
                //
                // CV-4 warmup: 在 HVMI 启动的最初阶段，modules 链表/gKernelDrivers 视图可能尚未收敛。
                // 直接做模块差集会产生大量误报，同时也会在桌面启动阶段引入额外负载。
                //
                if (0 == sCvModuleWarmupEndTick)
                {
                    sCvModuleWarmupEndTick =
                        now + (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_CV_MODULE_WARMUP_SKIP_SEC;
                }

                if (now < sCvModuleWarmupEndTick)
                {
                    // warmup 期间不构建模块视图；不更新 sLastCvModuleTick，以便 warmup 结束后立即进入首次 CV-4。
                    goto module_cv_done;
                }

                sLastCvModuleTick = now;

                // 模块数量通常较小，暂不分页；若后续发现瓶颈可改用增量遍历。
                LIX_RK_MODULE_VIEWS *modViews = NULL;
                INTSTATUS status = IntLixRkBuildModuleViews(&modViews, modCvScope);
                if (INT_SUCCESS(status) && NULL != modViews)
                {
                    const DWORD modFlags = rkTriggerPeriodic | (forceModuleCv ? moduleCvTriggers : 0);
                    const QWORD modCorr  = forceModuleCv ? moduleCvCorr : 0;
                    IntLixRkCvSetCurrentRunContext(4, modFlags, modCorr);

                    IntLixRkDetectModuleCrossView(modViews);
                    IntLixRkFreeModuleViews(&modViews);

                    IntLixRkCvReportSummary(4, "module");
                }
                else if (NULL != modViews)
                {
                    IntLixRkFreeModuleViews(&modViews);
                }
            }
module_cv_done:
            ;

            //
            // CV‑10: LSM hooks. This is a relatively heavy scan; run it on its own cadence,
            // and also allow module-triggered events to force a scan for faster evidence gathering.
            //
            if (moduleCvPending ||
                0 == sLastCvLsmTick ||
                (now - sLastCvLsmTick) >= cvLsmTicks)
            {
                sLastCvLsmTick = now;
                const DWORD lsmFlags = rkTriggerPeriodic | (moduleCvPending ? moduleCvTriggers : 0);
                const QWORD lsmCorr  = moduleCvPending ? moduleCvCorr : 0;
                IntLixRkCvSetCurrentRunContext(10, lsmFlags, lsmCorr);
                (void)IntLixRkDetectLsmHooks();
                IntLixRkCvReportSummary(10, "lsm");
            }
        }
    }

    //
    // 3) CV-2: 内核 ghost code (VMA/PT) 视图 – 相对开销较大, 单独按较长间隔调度。
    //
    if (LIX_RK_CV_GHOST_ENABLED && gLixRkCvGhostEnabled)
    {
        const QWORD cvGhostTicks =
            (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkCvGhostIntervalSec;

        const BOOLEAN scopedGhost =
            kernelCvPending &&
            ghostScopeValid &&
            !IntLixRkScopeIsEmpty(&ghostScope) &&
            ghostScope.Type == lixRkScopeKernelVaRange;

        const BOOLEAN forceGhost =
            (!scopedGhost && kernelCvPending && gLixRkMonitorProfile == lixRkProfileAggressive) ? TRUE : FALSE;

        if (scopedGhost)
        {
            // Scoped ghost scan is cheap enough to run even outside Aggressive profile.
            const DWORD ghostFlags = rkTriggerPeriodic | kernelCvTriggers;
            const QWORD ghostCorr  = kernelCvCorr;
            IntLixRkCvSetCurrentRunContext(2, ghostFlags, ghostCorr);
            (void)IntLixRkDetectVmaPtCrossViewScoped(&ghostScope);
            IntLixRkCvReportSummary(2, "ghost");
        }
        else if (forceGhost || 0 == sLastCvGhostTick || (now - sLastCvGhostTick) >= cvGhostTicks)
        {
            sLastCvGhostTick = now;
            const DWORD ghostFlags = rkTriggerPeriodic | (forceGhost ? kernelCvTriggers : 0);
            const QWORD ghostCorr  = forceGhost ? kernelCvCorr : 0;
            IntLixRkCvSetCurrentRunContext(2, ghostFlags, ghostCorr);
            (void)IntLixRkDetectVmaPtCrossView();
            IntLixRkCvReportSummary(2, "ghost");
        }
    }

    // 信任状态机升级检查。
    IntLixRkTrustPeriodicTick();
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

    //
    // 仅在满足“非 root -> root”且调用方位于可疑内核模块中的情况下上报测试事件。
    // 具体过滤逻辑见 IntLixRootkitReportCommitCredsTestEvent / IntLixRootkitIsSuspiciousCredCaller。
    //
    IntLixRootkitReportCommitCredsTestEvent(TaskGva,
                                            OldCredGva,
                                            NewCredGva,
                                            CallerRip);

    //
    // 无论本次 commit_creds 是否被视为“可疑提权”, 都将其记录进 CV‑3 的行为视图中。
    // 这样在后续 cred 完整性被破坏时, 可以依据“是否曾观察到 commit_creds 调用”
    // 来区分“有行为支撑的变化”和“静默 DKOM”。
    //
    const LIX_TASK_OBJECT *pTask = IntLixTaskFindByGva(TaskGva);
    if (NULL != pTask)
    {
        IntLixRkCommitViewRecordCall(pTask);
    }
}


void
IntLixRootkitOnKsymLookup(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD NameGva,
    _In_ QWORD CallerRip
    )
///
/// @brief 行为不变量示例: 监控对 kallsyms_lookup_name 的“敏感符号枚举”。
///
/// 语义 (简化版):
///  - 只关心来自非 "kernel" 模块的调用；
///  - 只关心查找少量“敏感符号”（sys_call_table / commit_creds / prepare_kernel_cred 等）；
///  - 每次命中时发送一条 rkEventOther / "RK-SYM-ENUM" 事件，后续可在 daemon 侧按模块、
///    时间窗口做进一步聚合/评分。
///
{
    if (!gLixRootkitInitialized || 0 == NameGva)
    {
        return;
    }

    if (!IS_KERNEL_POINTER_LIX(NameGva))
    {
        // 名字应当位于内核 .rodata；如果不是内核指针，直接忽略以防 guest 崩溃。
        return;
    }

    //
    // 解析调用者模块; 若无法定位或来自 vmlinux 核心 ("kernel")，则忽略。
    //
    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(CallerRip);
    if (NULL == pDrv || NULL == pDrv->Name || 0 == pDrv->NameLength)
    {
        return;
    }

    const char *drvName = (const char *)pDrv->Name;
    if (0 == strncmp(drvName, "kernel", pDrv->NameLength))
    {
        // 核心内核本身频繁调用 kallsyms_lookup_name 属于正常行为。
        return;
    }

    //
    // 从 guest .rodata 中读取符号名（最多 63 字节），使用内核 CR3。
    //
    CHAR  nameBuf[64] = {0};
    INTSTATUS status = IntVirtMemRead(NameGva,
                                      sizeof(nameBuf) - 1,
                                      gGuest.Mm.SystemCr3,
                                      nameBuf,
                                      NULL);
    if (!INT_SUCCESS(status))
    {
        return;
    }

    nameBuf[sizeof(nameBuf) - 1] = '\0';

    if ('\0' == nameBuf[0])
    {
        return;
    }

    //
    // 仅对少量高价值符号进行匹配，避免对普通符号查找产生噪音；同时为不同符号分配不同的
    // “基础敏感度权重”。
    //
    DWORD baseWeight = 0;

    if (0 == strcmp(nameBuf, "sys_call_table"))
    {
        baseWeight = 40;
    }
    else if (0 == strcmp(nameBuf, "commit_creds") ||
             0 == strcmp(nameBuf, "prepare_kernel_cred"))
    {
        baseWeight = 30;
    }
    else if (0 == strcmp(nameBuf, "security_hook_heads"))
    {
        baseWeight = 25;
    }
    else
    {
        // 非敏感符号，直接忽略。
        return;
    }

    //
    // 将“敏感符号枚举”作为组合迹象写入信任统计，供后续行为谓词/视图告警做关联。
    //
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    (void)IntLixRkBaselineGetModifierInfoForDriver(pDrv, &modId, &trust, NULL);
    IntLixRkTrustUpdate(modId, lixRkTrustEventSymEnum);
    (void)IntLixRkBaselineGetModifierInfoForDriver(pDrv, &modId, &trust, NULL);

    //
    // 多维打分:
    //  - baseWeight: 符号敏感度;
    //  - freqScore : 当前窗口内同一模块调用敏感符号的次数, 反映频率;
    //  - modScore  : 模块可疑度 (所有 LKM 先给一个固定权重, 未来可叠加其它视图)。
    //
    DWORD freqScore = 0;
    DWORD modScore  = 20;
    if (trust == lixRkModifierTrustKernel)
    {
        modScore = 0;
    }
    else if (trust == lixRkModifierTrustBenign)
    {
        modScore = 10;
    }

    LIX_RK_KSYM_VIEW_ENTRY *entry = IntLixRkKsymViewGetEntry(pDrv);
    if (NULL != entry)
    {
        const QWORD now = gGuest.TimerCalls;

        entry->LastTick = now;
        entry->TotalSensitive++;

        const QWORD windowTicks =
            (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_KSYM_WINDOW_SEC;

        if (0 == entry->WindowStartTick ||
            (now - entry->WindowStartTick) > windowTicks)
        {
            entry->WindowStartTick = now;
            entry->WindowSensitive = 0;
        }

        entry->WindowSensitive++;

        // 简单频率打分: 在窗口内每多一次敏感查询 +10 分，上限 30。
        if (entry->WindowSensitive > 1)
        {
            DWORD over = entry->WindowSensitive - 1;
            if (over > 3)
            {
                over = 3;
            }

            freqScore = over * 10;
        }
    }

    DWORD riskScore = baseWeight + freqScore + modScore;
    if (riskScore > 100)
    {
        riskScore = 100;
    }

    //
    // 若风险评分较高 (>= 80)，请求一次交叉视图 (CV‑4 等)，在下一轮定时器中对模块
    // 及内核布局做更全面的检查，而不是在 detour 热路径中直接做重型扫描。
    //
    if (riskScore >= 80)
    {
        LIX_RK_SCAN_SCOPE modScope;
        memzero(&modScope, sizeof(modScope));

        modScope.Version    = LIX_RK_SCAN_SCOPE_VERSION;
        modScope.Type       = lixRkScopeModule;
        modScope.ModifierId = modId;

        modScope.Module.ModuleGva = pDrv->ObjectGva;
        modScope.Module.CoreBase  = pDrv->Lix.CoreLayout.Base;
        modScope.Module.CoreSize  = (DWORD)pDrv->Lix.CoreLayout.Size;
        strlcpy(modScope.Module.Name, drvName, sizeof(modScope.Module.Name));

        IntLixRootkitRequestModuleCrossViewScoped(&modScope, rkTriggerDetour);
    }

    //
    // 构造 Rootkit 行为事件，供 daemon 侧进一步基于“频率/来源模块”做统计或信任演化。
    //
    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    // Default: do not block tracing/debug patching in the guest; use trust state to decide escalation.
    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // 补齐当前 CPU 上下文与当前进程信息，供 daemon 侧行为聚合稳定提取 callsite/process。
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    if (0 != CallerRip && pEvent->Header.CpuContext.Valid)
    {
        pEvent->Header.CpuContext.Rip = CallerRip;
    }
    if (NULL != Task)
    {
        IntAlertFillLixProcess(Task, &pEvent->Header.CurrentProcess);
    }
    else
    {
        IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);
    }

    pEvent->EventType = rkEventOther;
    pEvent->Severity  = riskScore;   // 将多维打分结果直接映射到 Severity

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
    strlcpy(pEvent->RuleId,   "RK-SYM-ENUM",                sizeof(pEvent->RuleId));
    // 结构化 target: 对 RK-SYM-ENUM，将敏感符号名写入 RuleName，避免 daemon 侧依赖 Description 解析。
    strlcpy(pEvent->RuleName, nameBuf,                      sizeof(pEvent->RuleName));

    // Victim: 暂时视为内部对象，具体敏感符号名放在 Description 中。
    pEvent->Victim.Type = introObjectTypeInternal;

    // Originator: 触发 kallsyms_lookup_name 的内核模块。
    pEvent->Originator.Type = introObjectTypeKmModule;
    IntAlertFillLixKmModule(pDrv, &pEvent->Originator.Module);

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "kallsyms_lookup_name sensitive symbol '%s' by module='%s' "
             "(pid=%u, task_gva=0x%016llx, callerRip=0x%016llx, "
             "baseWeight=%u freqScore=%u modScore=%u risk=%u, cv4_trigger=%u)",
             nameBuf,
             drvName ? drvName : "",
             (NULL != Task) ? Task->Pid : 0u,
             (NULL != Task) ? Task->Gva : 0ull,
             CallerRip,
             baseWeight,
             freqScore,
             modScore,
             riskScore,
             (riskScore >= 80) ? 1u : 0u);

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = 0;

    // 附带基线/修改者信息，便于 daemon/UI 侧聚合/展示。
    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    strlcpy(pEvent->ModifierName, drvName ? drvName : "unknown", sizeof(pEvent->ModifierName));

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerDetour);
    pEvent->Evidence.Behavior.Operation        = rkBehaviorKsymLookup;
    pEvent->Evidence.Behavior.CallerRip        = CallerRip;
    pEvent->Evidence.Behavior.CallerModuleBase = (NULL != pDrv) ? pDrv->BaseVa : 0;
    pEvent->Evidence.Behavior.Arg0             = NameGva;
    pEvent->Evidence.Behavior.Arg1             = (QWORD)riskScore;

    status = IntNotifyIntroEvent(introEventRootkitViolation,
                                 pEvent,
                                 sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/ksym_lookup) failed: 0x%08x\n",
                status);
    }
}


//
// CV‑8: Netfilter nf_register_net_hook / nf_unregister_net_hook 行为视图。
//
// 语义:
//  - 通过 detour 捕获所有 Netfilter hook 注册/注销行为;
//  - 对来自非核心内核模块 ("kernel" 之外的 KERNEL_DRIVER) 的操作生成
//    rkEventSuspiciousHook 告警, RuleId 分别为:
//        * "RK-NF-REGISTER"   – 注册新 hook;
//        * "RK-NF-UNREGISTER" – 注销已有 hook;
//  - 事件中记录:
//        * Originator.Module  – 触发操作的内核模块;
//        * Victim             – 暂标记为 internal, 具体链条信息在后续版本中按需扩展;
//        * Description        – 包含 net/ops 指针、callerRip、pid/进程名等上下文;
//  - 对于核心内核 ("kernel") 发起的操作默认不告警, 仅依靠 Netfilter 静态锚点
//    (nf_hooks_needed + 各链 nf_hook_entries hash) 监控其配置完整性。
//
static void
IntLixRootkitReportNfHookEvent(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD NetGva,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip,
    _In_ BOOLEAN IsRegister
    )
{
    const char *ruleId   = IsRegister ? "RK-NF-REGISTER"   : "RK-NF-UNREGISTER";
    const char *ruleName = IsRegister ? "nf_register_net_hook"
                                      : "nf_unregister_net_hook";

    KERNEL_DRIVER *pDrv = NULL;
    const char    *drvName = NULL;

    if (0 != CallerRip)
    {
        pDrv = IntDriverFindByAddress(CallerRip);
    }

    //
    // 默认过滤掉来自核心内核本体的操作, 只关注第三方/动态模块。
    //
    if (NULL != pDrv && NULL != pDrv->Name && 0 != pDrv->NameLength)
    {
        drvName = (const char *)pDrv->Name;

        if (0 == strncmp(drvName, "kernel", pDrv->NameLength))
        {
            return;
        }
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    // Default: do not block tracing/debug patching in the guest; use trust state to decide escalation.
    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // 补齐当前 CPU 上下文与当前进程信息，便于 daemon 侧聚合与定位。
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    if (0 != CallerRip && pEvent->Header.CpuContext.Valid)
    {
        // For detour events, the detour RIP points inside the in-guest detour page.
        // Use the original caller return address as the effective "callsite".
        pEvent->Header.CpuContext.Rip = CallerRip;
    }
    if (NULL != Task)
    {
        IntAlertFillLixProcess(Task, &pEvent->Header.CurrentProcess);
    }
    else
    {
        IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);
    }

    pEvent->EventType = rkEventSuspiciousHook;
    pEvent->Severity  = 70;    // 低于静态锚点被篡改, 高于一般行为事件

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   ruleId,   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, ruleName, sizeof(pEvent->RuleName) - 1);

    // 受害者: 暂视为内部/netfilter 子系统。
    pEvent->Victim.Type = introObjectTypeInternal;

    // 行为来源: 注册/注销 hook 的内核模块 (若可解析)。
    if (NULL != pDrv)
    {
        pEvent->Originator.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(pDrv, &pEvent->Originator.Module);
    }
    else
    {
        pEvent->Originator.Type = introObjectTypeInternal;
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "netfilter %s: module='%s' pid=%u task_gva=0x%016llx "
             "net=0x%016llx ops=0x%016llx callerRip=0x%016llx",
             IsRegister ? "register_net_hook" : "unregister_net_hook",
             drvName ? drvName : "",
             (NULL != Task) ? Task->Pid : 0u,
             (NULL != Task) ? Task->Gva : 0ull,
             NetGva,
             OpsGva,
             CallerRip);

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = OpsGva;

    // 附带基线/修改者信息，便于 daemon/UI 侧聚合/展示。
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    (void)IntLixRkBaselineGetModifierInfoForDriver(pDrv, &modId, &trust, NULL);

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    strlcpy(pEvent->ModifierName, drvName ? drvName : "unknown", sizeof(pEvent->ModifierName));

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerDetour);
    pEvent->Evidence.Behavior.Operation        = IsRegister ? rkBehaviorNfRegisterHook : rkBehaviorNfUnregisterHook;
    pEvent->Evidence.Behavior.CallerRip        = CallerRip;
    pEvent->Evidence.Behavior.CallerModuleBase = (NULL != pDrv) ? pDrv->BaseVa : 0;
    pEvent->Evidence.Behavior.Arg0             = NetGva;
    pEvent->Evidence.Behavior.Arg1             = OpsGva;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/nf_hook) failed: 0x%08x\n",
                status);
    }

    //
    // 对于 hook 注册行为, 额外请求一次模块交叉视图 (CV‑4), 以便在下一轮定时器中
    // 复查模块可见性等状态。
    //
    if (IsRegister)
    {
        if (NULL != pDrv && pDrv != gGuest.KernelDriver)
        {
            LIX_RK_SCAN_SCOPE modScope;
            memzero(&modScope, sizeof(modScope));

            modScope.Version    = LIX_RK_SCAN_SCOPE_VERSION;
            modScope.Type       = lixRkScopeModule;
            modScope.ModifierId = modId;

            modScope.Module.ModuleGva = pDrv->ObjectGva;
            modScope.Module.CoreBase  = pDrv->Lix.CoreLayout.Base;
            modScope.Module.CoreSize  = (DWORD)pDrv->Lix.CoreLayout.Size;
            if (drvName != NULL)
            {
                strlcpy(modScope.Module.Name, drvName, sizeof(modScope.Module.Name));
            }

            IntLixRootkitRequestModuleCrossViewScoped(&modScope, rkTriggerDetour);
        }
        else
        {
            IntLixRootkitRequestModuleCrossView(rkTriggerDetour);
        }
    }
}


void
IntLixRootkitOnNfRegisterHook(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD NetGva,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    IntLixRootkitReportNfHookEvent(Task, NetGva, OpsGva, CallerRip, TRUE);
}


void
IntLixRootkitOnNfUnregisterHook(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD NetGva,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    IntLixRootkitReportNfHookEvent(Task, NetGva, OpsGva, CallerRip, FALSE);
}


//
// CV‑12 (简化版): 调试/追踪 patch 行为视图。
//
// 语义:
//  - 通过 text_poke/ftrace_write detour 捕获对模块文本的 patch 行为;
//  - 对来自非核心内核模块 ("kernel" 之外的 KERNEL_DRIVER) 的 patch 生成
//    rkEventSuspiciousHook 告警, RuleId="RK-TRACE-PATCH";
//  - 当前仅记录一次性行为事件, 不进行复杂 cross‑view 比较; 是否将其视为
//    高风险取决于上层策略/信任演化。
//

typedef struct _LIX_RK_SEEN_TRACE_PATCH
{
    QWORD   PatchGva;
    QWORD   LastReportTick;
    BOOLEAN Valid;
} LIX_RK_SEEN_TRACE_PATCH;

#define LIX_RK_MAX_SEEN_TRACE_PATCHES     256u
#define LIX_RK_TRACE_PATCH_THROTTLE_SEC   60u

static LIX_RK_SEEN_TRACE_PATCH gLixRkSeenTracePatches[LIX_RK_MAX_SEEN_TRACE_PATCHES];

static BOOLEAN
IntLixRootkitShouldReportTracePatchThrottled(
    _In_ QWORD PatchGva
    )
{
    if (0 == PatchGva)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_SEEN_TRACE_PATCHES; i++)
    {
        LIX_RK_SEEN_TRACE_PATCH *pSeen = &gLixRkSeenTracePatches[i];

        if (!pSeen->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (pSeen->PatchGva == PatchGva)
        {
            if (now - pSeen->LastReportTick < (QWORD)LIX_RK_TRACE_PATCH_THROTTLE_SEC)
            {
                return FALSE;
            }

            pSeen->LastReportTick = now;
            return TRUE;
        }

        if (pSeen->LastReportTick < oldestTick)
        {
            oldestTick  = pSeen->LastReportTick;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_SEEN_TRACE_PATCH *pNew = &gLixRkSeenTracePatches[idx];

    pNew->Valid          = TRUE;
    pNew->PatchGva       = PatchGva;
    pNew->LastReportTick = now;

    return TRUE;
}


void
IntLixRootkitOnTracePatch(
    _In_ const KERNEL_DRIVER *Drv,
    _In_opt_ const KERNEL_DRIVER *OriginatorDrv,
    _In_ QWORD PatchGva,
    _In_ WORD PatchLength,
    _In_ QWORD CallerRip,
    _In_ BOOLEAN IsFtrace
    )
{
    if (!gLixRootkitInitialized || NULL == Drv || 0 == PatchGva || 0 == PatchLength)
    {
        return;
    }

    //
    // 默认过滤掉来自 vmlinux 本体 ("kernel") 的 patch, 避免因核心调试设施或
    // ftrace 自身更新导致高噪音; 针对这类变化我们仍依赖 CV‑2/CV‑5 等静态锚点/
    // ghost code 检查。
    //
    const char *drvName = (NULL != Drv->Name && 0 != Drv->NameLength)
                          ? (const char *)Drv->Name
                          : NULL;

    const char *origName = (NULL != OriginatorDrv && NULL != OriginatorDrv->Name && 0 != OriginatorDrv->NameLength)
                           ? (const char *)OriginatorDrv->Name
                           : NULL;

    //
    // 噪音控制:
    //  - 若是核心内核自身对核心内核文本进行 patch，通常属于 ftrace/tracefs 等合法内部行为；
    //    为避免在启用 tracing 时产生海量事件，默认忽略这一类自修改。
    //  - 若是第三方模块对核心内核文本打 patch，则仍然上报（高风险）。
    //
    if (NULL != drvName && 0 == strncmp(drvName, "kernel", Drv->NameLength))
    {
        if (NULL == OriginatorDrv ||
            (NULL != origName && 0 == strncmp(origName, "kernel", OriginatorDrv->NameLength)))
        {
            return;
        }
    }

    if (!IntLixRootkitShouldReportTracePatchThrottled(PatchGva))
    {
        return;
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    // Default: do not block tracing/debug patching in the guest; use trust state to decide escalation.
    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // 补齐 CPU 上下文与当前进程信息，便于 daemon 侧聚合与定位。
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    if (0 != CallerRip && pEvent->Header.CpuContext.Valid)
    {
        // For detour events, the detour RIP points inside the in-guest detour page.
        // Use the original caller return address as the effective "callsite".
        pEvent->Header.CpuContext.Rip = CallerRip;
    }
    IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);

    pEvent->EventType = rkEventSuspiciousHook;
    pEvent->Severity  = 60;   // 比 LSM/Netfilter hook 略低, 属于“可疑调试/追踪”级别

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-TRACE-PATCH",          sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "trace_debug_text_patch", sizeof(pEvent->RuleName) - 1);

    // Victim: 视为被 patch 的模块文本。
    pEvent->Victim.Type = introObjectTypeKmModule;
    IntAlertFillLixKmModule(Drv, &pEvent->Victim.Module);

    // Originator: 触发 patch 的主体（尽力从 CallerRip 映射到模块）。
    if (NULL != OriginatorDrv)
    {
        pEvent->Originator.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(OriginatorDrv, &pEvent->Originator.Module);
    }
    else
    {
        pEvent->Originator.Type = introObjectTypeInternal;
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CV-12 trace/patch: victim_module='%s' origin_module='%s' addr=0x%016llx len=%u kind=%s callerRip=0x%016llx",
             drvName ? drvName : "",
             origName ? origName : "",
             PatchGva,
             (unsigned)PatchLength,
             IsFtrace ? "ftrace" : "text_poke",
             CallerRip);

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = PatchGva;

    // 附带基线/修改者信息（将“发起 patch 的主体”视作 modifier）。
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    (void)IntLixRkBaselineGetModifierInfoForDriver(OriginatorDrv, &modId, &trust, NULL);

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    strlcpy(pEvent->ModifierName, origName ? origName : "unknown", sizeof(pEvent->ModifierName));

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerDetour);
    pEvent->Evidence.Behavior.Operation        = rkBehaviorTracePatch;
    pEvent->Evidence.Behavior.CallerRip        = CallerRip;
    pEvent->Evidence.Behavior.CallerModuleBase = (NULL != OriginatorDrv) ? OriginatorDrv->BaseVa : 0;
    pEvent->Evidence.Behavior.Arg0             = PatchGva;
    pEvent->Evidence.Behavior.Arg1             = (QWORD)PatchLength;
    pEvent->Evidence.Behavior.Arg2             = IsFtrace ? 1ull : 0ull;
    pEvent->Evidence.Behavior.Arg3             = (NULL != Drv) ? Drv->BaseVa : 0;

    // Trust-gated enforcement:
    //  - Monitored/Benign: allow (log for audit + behavior baseline aggregation).
    //  - Suspect: deny to prevent persistent kernel text patching by untrusted modifiers.
    if (trust == lixRkModifierTrustSuspect)
    {
        pEvent->Header.Action = introGuestNotAllowed;
    }

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/trace_patch) failed: 0x%08x\n",
                status);
    }
}

//
// Tracing registration behavior view (strong identification, low frequency).
//
// Semantics:
//  - Capture ftrace/kprobe registration/unregistration APIs;
//  - Attribute the action to the originator module (via CallerRip);
//  - Always record an EVENT_ROOTKIT_VIOLATION, while daemon policy decides
//    whether to emit WARNING (non-benign) or downgrade output (benign).
//
static void
IntLixRootkitReportTraceRegistrationEvent(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ const char *RuleId,
    _In_ const char *RuleName,
    _In_ const char *OpName,
    _In_ QWORD ObjectGva,
    _In_ QWORD CallerRip
    )
{
    if (!gLixRootkitInitialized || NULL == RuleId || NULL == RuleName || NULL == OpName || 0 == ObjectGva)
    {
        return;
    }

    KERNEL_DRIVER *pDrv = NULL;
    const char *drvName = NULL;

    if (0 != CallerRip)
    {
        pDrv = IntDriverFindByAddress(CallerRip);
    }

    if (NULL != pDrv && NULL != pDrv->Name && 0 != pDrv->NameLength)
    {
        drvName = (const char *)pDrv->Name;
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    // Default: do not block tracing registration APIs; let trust/policy decide escalation.
    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // CPU context + current process.
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    if (0 != CallerRip && pEvent->Header.CpuContext.Valid)
    {
        // For detour events, the detour RIP points inside the in-guest detour page.
        // Use the original caller return address as the effective "callsite".
        pEvent->Header.CpuContext.Rip = CallerRip;
    }

    if (NULL != Task)
    {
        IntAlertFillLixProcess(Task, &pEvent->Header.CurrentProcess);
    }
    else
    {
        IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);
    }

    pEvent->EventType = rkEventSuspiciousHook;
    pEvent->Severity  = 60;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
    strncpy(pEvent->RuleId,   RuleId,   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, RuleName, sizeof(pEvent->RuleName) - 1);

    // Victim: tracing subsystem (internal).
    pEvent->Victim.Type = introObjectTypeInternal;

    // Originator: the module performing the registration (if resolved).
    if (NULL != pDrv)
    {
        pEvent->Originator.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(pDrv, &pEvent->Originator.Module);
    }
    else
    {
        pEvent->Originator.Type = introObjectTypeInternal;
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "trace %s: module='%s' pid=%u task_gva=0x%016llx obj=0x%016llx callerRip=0x%016llx",
             OpName,
             drvName ? drvName : "",
             (NULL != Task) ? Task->Pid : 0u,
             (NULL != Task) ? Task->Gva : 0ull,
             ObjectGva,
             CallerRip);

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = ObjectGva;

    // Baseline/modifier info:
    //  - Prefer task attribution for tracefs/debugfs initiated operations (user-driven).
    //  - Fallback to module attribution when Task is unavailable.
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    if (NULL != Task)
    {
        (void)IntLixRkBaselineGetModifierInfoForTask(Task, &modId, &trust, NULL);
    }
    else
    {
        (void)IntLixRkBaselineGetModifierInfoForDriver(pDrv, &modId, &trust, NULL);
    }

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    if (NULL != Task)
    {
        char modName[64];
        const char *srcName = NULL;
        SIZE_T srcLen = 0;

        if (NULL != Task->ProcName && 0 != Task->ProcNameLength)
        {
            srcName = Task->ProcName;
            srcLen = Task->ProcNameLength;
        }
        else
        {
            srcName = Task->Comm;
            srcLen = strnlen(Task->Comm, LIX_COMM_SIZE);
        }

        // Truncate for display; the stable modifier id is tracked separately via ModifierId.
        if (srcLen > 50)
        {
            srcLen = 50;
        }

        snprintf(modName, sizeof(modName), "proc:%.*s", (int)srcLen, (NULL != srcName) ? srcName : "");
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }
    else
    {
        strlcpy(pEvent->ModifierName, drvName ? drvName : "unknown", sizeof(pEvent->ModifierName));
    }

    ROOTKIT_BEHAVIOR_OP traceOp = rkBehaviorUnknown;
    if (NULL != RuleId)
    {
        traceOp = (NULL != strstr(RuleId, "UNREGISTER")) ? rkBehaviorTraceUnregister : rkBehaviorTraceRegister;
    }

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerDetour);
    pEvent->Evidence.Behavior.Operation        = (DWORD)traceOp;
    pEvent->Evidence.Behavior.CallerRip        = CallerRip;
    pEvent->Evidence.Behavior.CallerModuleBase = (NULL != pDrv) ? pDrv->BaseVa : 0;
    pEvent->Evidence.Behavior.Arg0             = ObjectGva;

    // Trust-gated enforcement: only block suspicious modifiers.
    if (trust == lixRkModifierTrustSuspect)
    {
        pEvent->Header.Action = introGuestNotAllowed;
    }

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/trace_reg) failed: 0x%08x\n",
                status);
    }
}


void
IntLixRootkitOnFtraceRegisterFunction(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    )
{
    IntLixRootkitReportTraceRegistrationEvent(Task,
                                              "RK-FTRACE-REGISTER",
                                              "register_ftrace_function",
                                              "ftrace_register_function",
                                              OpsGva,
                                              CallerRip);
}


void
IntLixRootkitOnFtraceUnregisterFunction(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    )
{
    IntLixRootkitReportTraceRegistrationEvent(Task,
                                              "RK-FTRACE-UNREGISTER",
                                              "unregister_ftrace_function",
                                              "ftrace_unregister_function",
                                              OpsGva,
                                              CallerRip);
}


void
IntLixRootkitOnKprobeRegister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KprobeGva,
    _In_ QWORD CallerRip
    )
{
    IntLixRootkitReportTraceRegistrationEvent(Task,
                                              "RK-KPROBE-REGISTER",
                                              "register_kprobe",
                                              "kprobe_register",
                                              KprobeGva,
                                              CallerRip);
}


void
IntLixRootkitOnKprobeUnregister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KprobeGva,
    _In_ QWORD CallerRip
    )
{
    IntLixRootkitReportTraceRegistrationEvent(Task,
                                              "RK-KPROBE-UNREGISTER",
                                              "unregister_kprobe",
                                              "kprobe_unregister",
                                              KprobeGva,
                                              CallerRip);
}


void
IntLixRootkitOnKretprobeRegister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KretprobeGva,
    _In_ QWORD CallerRip
    )
{
    IntLixRootkitReportTraceRegistrationEvent(Task,
                                              "RK-KRETPROBE-REGISTER",
                                              "register_kretprobe",
                                              "kretprobe_register",
                                              KretprobeGva,
                                              CallerRip);
}


void
IntLixRootkitOnKretprobeUnregister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KretprobeGva,
    _In_ QWORD CallerRip
    )
{
    IntLixRootkitReportTraceRegistrationEvent(Task,
                                              "RK-KRETPROBE-UNREGISTER",
                                              "unregister_kretprobe",
                                              "kretprobe_unregister",
                                              KretprobeGva,
                                              CallerRip);
}


//
// CV‑11: eBPF 行为视图 (有限监控版)。
//
// 语义:
//  - 通过 sys_bpf/__x64_sys_bpf detour 捕获敏感 BPF 命令 (prog_load/attach/raw_tp/link_create);
//  - 按进程维度维护一个简单的频率视图, 在短时间窗口内高频加载/挂载 eBPF 时提高风险评分;
//  - 当前实现不解析 union bpf_attr, 不构建完整 eBPF 视图, 仅作为行为信号供上层决策。
//

// 仅列出少量关键 BPF_CMD, 数值来自 Linux uapi/linux/bpf.h。
enum
{
    LIX_BPF_CMD_MAP_CREATE          = 0,
    LIX_BPF_CMD_PROG_LOAD           = 5,
    LIX_BPF_CMD_PROG_ATTACH         = 8,
    LIX_BPF_CMD_RAW_TRACEPOINT_OPEN = 19,
    LIX_BPF_CMD_LINK_CREATE         = 27,
};


void
IntLixRootkitOnBpfSyscall(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ DWORD Cmd,
    _In_ QWORD AttrGva,
    _In_ QWORD CallerRip
    )
{
    UNREFERENCED_PARAMETER(AttrGva);
    UNREFERENCED_PARAMETER(CallerRip);

    if (!gLixRootkitInitialized)
    {
        return;
    }

    // 仅关注用户态进程发起的 BPF 系统调用; 内核线程不会通过 sys_bpf 走到这里。
    if (NULL == Task || Task->KernelMode || 0 == Task->Pid)
    {
        return;
    }

    //
    // 仅对少量敏感命令做监控, 避免对常见 map 操作产生噪音。
    //
    DWORD baseWeight = 0;

    switch (Cmd)
    {
    case LIX_BPF_CMD_PROG_LOAD:
        baseWeight = 40;  // 加载新 eBPF 程序
        break;
    case LIX_BPF_CMD_PROG_ATTACH:
    case LIX_BPF_CMD_RAW_TRACEPOINT_OPEN:
    case LIX_BPF_CMD_LINK_CREATE:
        baseWeight = 30;  // 将程序挂到内核钩子/tracepoint 上
        break;
    default:
        // 非敏感命令, 直接忽略。
        return;
    }

    //
    // 频率视图: 记录同一进程在一个短时间窗口内发起敏感 BPF 命令的次数。
    //
    DWORD freqScore = 0;

    LIX_RK_BPF_VIEW_ENTRY *entry = IntLixRkBpfViewGetEntry(Task);
    const QWORD now = gGuest.TimerCalls;

    if (NULL != entry)
    {
        entry->LastTick = now;
        entry->TotalSensitive++;

        const QWORD windowTicks =
            (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_BPF_WINDOW_SEC;

        if (0 == entry->WindowStartTick ||
            (now - entry->WindowStartTick) > windowTicks)
        {
            entry->WindowStartTick = now;
            entry->WindowSensitive = 0;
        }

        entry->WindowSensitive++;

        // 在窗口内每多一次敏感命令 +10 分, 上限 30。
        if (entry->WindowSensitive > 1)
        {
            DWORD over = entry->WindowSensitive - 1;
            if (over > 3)
            {
                over = 3;
            }

            freqScore = over * 10;
        }
    }

    DWORD riskScore = baseWeight + freqScore;
    if (riskScore > 100)
    {
        riskScore = 100;
    }

    // 简单阈值: 低于 40 的事件不产生告警, 仅用于视图统计。
    if (riskScore < 40) return;

    // PID 1 的 systemd 在启动阶段/运行中可能会合法使用 eBPF (cgroup-bpf 等)。默认仅做统计不告警，
    // 避免在 VM reboot/服务重启时刷屏。更细粒度的 allow/deny 应由行为基线策略层完成。
    if (IntLixRkIsSystemdPid1(Task))
    {
        static DWORD gLixRkBpfSystemdSuppressLogCount = 0;
        if (gLixRkBpfSystemdSuppressLogCount < 8)
        {
            const char *procName = (NULL != Task->ProcName && 0 != Task->ProcNameLength)
                                   ? Task->ProcName
                                   : Task->Comm;

            LOG("[LIX-RK] CV-11 suppress: systemd pid=1 bpf cmd=%u proc='%s' risk=%u (base=%u freq=%u)\n",
                (unsigned)Cmd,
                procName ? procName : "",
                riskScore,
                baseWeight,
                freqScore);

            gLixRkBpfSystemdSuppressLogCount++;
        }

        return;
    }

    // 节流: 同一 PID 在短时间内重复触发敏感 BPF 命令时只上报一次，避免日志刷屏。
    if (NULL != entry)
    {
        const QWORD throttleTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_BPF_ALERT_THROTTLE_SEC;
        if (0 != entry->LastAlertTick &&
            (now - entry->LastAlertTick) < throttleTicks)
        {
            entry->LastAlertCmd = Cmd;
            return;
        }

        entry->LastAlertTick = now;
        entry->LastAlertCmd  = Cmd;
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    // Default: do not block BPF usage in the guest; use trust state to decide escalation.
    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // 补齐 CPU 上下文与当前进程信息，便于 daemon 侧行为聚合稳定提取 callsite/process。
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);
    if (0 != CallerRip && pEvent->Header.CpuContext.Valid)
    {
        // For detour events, the detour RIP points inside the in-guest detour page.
        // Use the original caller return address as the effective "callsite".
        pEvent->Header.CpuContext.Rip = CallerRip;
    }
    IntAlertFillLixProcess(Task, &pEvent->Header.CurrentProcess);

    pEvent->EventType = rkEventOther;
    pEvent->Severity  = riskScore;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-BPF-SYSCALL",          sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "suspicious_bpf_syscall",  sizeof(pEvent->RuleName) - 1);

    // Victim: 内核/eBPF 子系统 (internal)。
    pEvent->Victim.Type = introObjectTypeInternal;

    // Originator: 发起 BPF 调用的进程。
    pEvent->Originator.Type = introObjectTypeProcess;
    IntAlertFillLixProcess(Task, &pEvent->Originator.Process);

    const char *procName = (NULL != Task->ProcName && 0 != Task->ProcNameLength)
                           ? Task->ProcName
                           : Task->Comm;

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CV-11 bpf syscall: cmd=%u pid=%u proc='%s' risk=%u "
             "(base=%u freq=%u)",
             (unsigned)Cmd,
             Task->Pid,
             procName ? procName : "",
             riskScore,
             baseWeight,
             freqScore);

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = Cmd;

    // 附带基线/修改者信息：对 BPF 这类“进程驱动”的行为事件，将触发进程作为 modifier，
    // 使 daemon 侧行为基线/soft-score 与 introcore 信任状态机可以稳定按主体演化。
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    (void)IntLixRkBaselineGetModifierInfoForTask(Task, &modId, &trust, NULL);

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;

    // ModifierName: use a stable "proc:<name>" label (aligned with other user-driven behavior events).
    {
        const char *srcName = NULL;
        SIZE_T srcLen = 0;

        if (NULL != Task->ProcName && 0 != Task->ProcNameLength)
        {
            srcName = Task->ProcName;
            srcLen = Task->ProcNameLength;
        }
        else
        {
            srcName = Task->Comm;
            srcLen = strnlen(Task->Comm, LIX_COMM_SIZE);
        }

        if (srcLen > 50)
        {
            srcLen = 50;
        }

        char modName[64];
        snprintf(modName, sizeof(modName), "proc:%.*s", (int)srcLen, (NULL != srcName) ? srcName : "");
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerDetour);
    pEvent->Evidence.Behavior.Operation        = rkBehaviorBpfSyscall;
    pEvent->Evidence.Behavior.CallerRip        = CallerRip;
    pEvent->Evidence.Behavior.CallerModuleBase = 0;
    pEvent->Evidence.Behavior.Arg0             = Cmd;
    pEvent->Evidence.Behavior.Arg1             = (QWORD)riskScore;

    // Trust-gated enforcement: only block suspicious modifiers.
    if (trust == lixRkModifierTrustSuspect)
    {
        pEvent->Header.Action = introGuestNotAllowed;
    }

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/bpf_syscall) failed: 0x%08x\n",
                status);
    }

    UNREFERENCED_PARAMETER(AttrGva);
}


void
IntLixRootkitOnGetdents64(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD Fd,
    _In_ QWORD DirentGva,
    _In_ DWORD Count
    )
{
    if (!gLixRootkitInitialized)
    {
        return;
    }

    if (NULL == Task || 0 == DirentGva || 0 == Count)
    {
        return;
    }

    // 先利用 (task, fd) 缓存判定是否为 /proc 目录。
    BOOLEAN isProc = FALSE;
    if (!IntLixRootkitProcFdCacheLookup(Task, Fd, &isProc))
    {
        QWORD file = 0;
        INTSTATUS status = IntLixRootkitResolveFileFromFd(Task, Fd, &file);
        if (INT_SUCCESS(status) && IS_KERNEL_POINTER_LIX(file))
        {
            char *path = NULL;
            status = IntLixFileGetPath(file, &path, NULL);
            if (INT_SUCCESS(status) && NULL != path)
            {
                // 仅关注 /proc 目录。
                if (0 == strcmp(path, "/proc") || 0 == strcmp(path, "/proc/"))
                {
                    isProc = TRUE;
                }
            }
        }

        IntLixRootkitProcFdCacheStore(Task, Fd, isProc);
    }

    if (!isProc)
    {
        return;
    }

    // 解析 dirent64 列表, 构建真实 /proc PID 视图。
    IntLixRootkitParseDirent64Buffer(Task, DirentGva, Count);
}


BOOLEAN
IntLixRkRealProcViewSnapshot(
    _Outptr_ const LIX_RK_PROCFS_VIEW **View,
    _Out_opt_ QWORD *LastRefreshTick
    )
{
    if (NULL != View)
    {
        *View = NULL;
    }

    if (NULL != LastRefreshTick)
    {
        *LastRefreshTick = 0;
    }

    if (!gLixRkRealProcView.Valid || 0 == gLixRkRealProcView.Count)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;
    const QWORD staleTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_REAL_PROC_STALE_SEC;
    if (now - gLixRkRealProcView.LastRefreshTick > staleTicks)
    {
        return FALSE;
    }

    static LIX_RK_PROCFS_VIEW snapshot = { 0 };
    snapshot.Count = gLixRkRealProcView.Count;
    snapshot.Pids  = gLixRkRealProcView.Pids;

    if (NULL != View)
    {
        *View = &snapshot;
    }

    if (NULL != LastRefreshTick)
    {
        *LastRefreshTick = gLixRkRealProcView.LastRefreshTick;
    }

    return TRUE;
}
