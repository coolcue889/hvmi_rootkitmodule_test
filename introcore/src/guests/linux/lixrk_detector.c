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
#include "kernvm.h"
#include "lixguest.h"
#include "lixprocess.h"
#include "lixcred.h"
#include "lixksym.h"
#include "lixrootkit.h"
#include "lixrk_baseline.h"
#include "lixrk_evidence.h"
#include "intronet.h"
#include "pgtable.h"
#include "drivers.h"

//
// 为了避免在 hidden_process / hidden_module 检测上刷屏, 这里引入一个简单的节流机制:
//  - 对于同一个隐藏进程 (按 TaskGva+Pid 识别), 最多每 N 秒上报一次;
//  - 对于同一个隐藏模块 (按 CoreBase+Name 识别), 最多每 N 秒上报一次。
// 这样可以保证:
//  - 初次发现时立即有告警;
//  - 对长时间存在、但未进一步变化的隐藏对象, 仅以较低频率重复提醒一次。
//

#define LIX_RK_HIDDEN_PROC_THROTTLE_SEC      0u   // 关闭节流，批次完成即报
#define LIX_RK_HIDDEN_MOD_THROTTLE_SEC       0u   // 暂停节流，便于测试隐藏模块告警

#define LIX_RK_CAMI_MISSING_DWORD            0xFFFFFFFFu

//
// P0-1/P0-2: per-CV run context used to fill unified evidence fields.
// The scheduler (lixrootkit.c) sets TriggerFlags/CorrelationId for each CV run,
// while detectors populate counts/diffs/degrade reasons in Summary.
//
#define LIX_RK_MAX_CV_ID  32u

typedef struct _LIX_RK_CV_CONTEXT
{
    DWORD                      TriggerFlags;
    QWORD                      CorrelationId;
    ROOTKIT_CROSSVIEW_EVIDENCE  Summary;
    BOOLEAN                    SummaryValid;
} LIX_RK_CV_CONTEXT;

static LIX_RK_CV_CONTEXT gLixRkCvCtx[LIX_RK_MAX_CV_ID];

void
IntLixRkCvSetCurrentRunContext(
    _In_ DWORD CvId,
    _In_ DWORD TriggerFlags,
    _In_ QWORD CorrelationId
    )
{
    if (CvId >= LIX_RK_MAX_CV_ID)
    {
        return;
    }

    LIX_RK_CV_CONTEXT *ctx = &gLixRkCvCtx[CvId];
    ctx->TriggerFlags  = TriggerFlags;
    ctx->CorrelationId = CorrelationId;
    memzero(&ctx->Summary, sizeof(ctx->Summary));
    ctx->Summary.CvId = CvId;
    ctx->SummaryValid = FALSE;
}

static __inline const LIX_RK_CV_CONTEXT *
IntLixRkCvGetCtx(
    _In_ DWORD CvId
    )
{
    if (CvId >= LIX_RK_MAX_CV_ID)
    {
        return NULL;
    }

    return &gLixRkCvCtx[CvId];
}

static __inline LIX_RK_CV_CONTEXT *
IntLixRkCvGetCtxMutable(
    _In_ DWORD CvId
    )
{
    if (CvId >= LIX_RK_MAX_CV_ID)
    {
        return NULL;
    }

    return &gLixRkCvCtx[CvId];
}

static void
IntLixRkEvidenceInitCrossViewFromCtx(
    _Inout_ EVENT_ROOTKIT_VIOLATION *Event,
    _In_ DWORD CvId,
    _In_ DWORD ViewMask,
    _In_ QWORD ScopeObject
    )
{
    const LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtx(CvId);

    DWORD triggerFlags = rkTriggerPeriodic;
    QWORD corrId = gGuest.TimerCalls;

    ROOTKIT_CROSSVIEW_EVIDENCE evidence;
    memzero(&evidence, sizeof(evidence));
    evidence.CvId = CvId;
    evidence.ViewMask = ViewMask;

    if (NULL != ctx)
    {
        triggerFlags = ctx->TriggerFlags;
        if (0 != ctx->CorrelationId)
        {
            corrId = ctx->CorrelationId;
        }

        evidence = ctx->Summary;
        evidence.CvId = CvId;
        evidence.ViewMask = ViewMask;
    }

    IntLixRkEvidenceInit(Event,
                         rkEvidenceClassCrossView,
                         rkEvidenceValidCrossView,
                         triggerFlags);

    // Keep GuestTick as the timestamp, but allow grouping across multiple events.
    Event->Evidence.CorrelationId = corrId;

    Event->Evidence.CrossView = evidence;
    Event->Evidence.CrossView.ScopeObject = ScopeObject;
}

static void
IntLixRkCvSummarySet(
    _In_ DWORD CvId,
    _In_ DWORD ViewMask,
    _In_ DWORD ViewCountA,
    _In_ DWORD ViewCountB,
    _In_ DWORD ViewCountC,
    _In_ DWORD DiffCountBA,
    _In_ DWORD DiffCountAB,
    _In_ DWORD SuppressedCount,
    _In_ DWORD DegradeReason
    )
{
    LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(CvId);
    if (NULL == ctx)
    {
        return;
    }

    ctx->Summary.CvId            = CvId;
    ctx->Summary.ViewMask        = ViewMask;
    ctx->Summary.ViewCountA      = ViewCountA;
    ctx->Summary.ViewCountB      = ViewCountB;
    ctx->Summary.ViewCountC      = ViewCountC;
    ctx->Summary.DiffCountBA     = DiffCountBA;
    ctx->Summary.DiffCountAB     = DiffCountAB;
    ctx->Summary.SuppressedCount = SuppressedCount;
    ctx->Summary.DegradeReason   = DegradeReason;

    ctx->SummaryValid = TRUE;
}

static void
IntLixRkCvSummaryAddSuppressed(
    _In_ DWORD CvId,
    _In_ DWORD Count
    )
{
    LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(CvId);
    if (NULL == ctx || 0 == Count)
    {
        return;
    }

    ctx->Summary.SuppressedCount += Count;
    ctx->SummaryValid = TRUE;
}

static void
IntLixRkCvSummaryOrDegrade(
    _In_ DWORD CvId,
    _In_ DWORD DegradeMask
    )
{
    LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(CvId);
    if (NULL == ctx || 0 == DegradeMask)
    {
        return;
    }

    ctx->Summary.DegradeReason |= DegradeMask;
    ctx->SummaryValid = TRUE;
}

static void
IntLixRkReportCvSummaryEvent(
    _In_ DWORD CvId,
    _In_opt_z_ const CHAR *CvName
    )
{
    const LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtx(CvId);
    if (NULL == ctx)
    {
        return;
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventOther;
    pEvent->Severity  = 10;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId, "RK-CV-SUMMARY", sizeof(pEvent->RuleId) - 1);
    if (NULL != CvName && '\0' != CvName[0])
    {
        snprintf(pEvent->RuleName, sizeof(pEvent->RuleName), "cv%u_%s_summary", CvId, CvName);
    }
    else
    {
        snprintf(pEvent->RuleName, sizeof(pEvent->RuleName), "cv%u_summary", CvId);
    }

    pEvent->Victim.Type = introObjectTypeInternal;
    pEvent->Originator.Type = introObjectTypeInternal;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassCrossView,
                         rkEvidenceValidCrossView,
                         ctx->TriggerFlags);
    if (0 != ctx->CorrelationId)
    {
        pEvent->Evidence.CorrelationId = ctx->CorrelationId;
    }

    pEvent->Evidence.CrossView = ctx->Summary;

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CV-%u summary: views(mask=0x%x) A=%u B=%u C=%u diffBA=%u diffAB=%u suppressed=%u degrade=0x%08x trigger=0x%08x",
             CvId,
             ctx->Summary.ViewMask,
             ctx->Summary.ViewCountA,
             ctx->Summary.ViewCountB,
             ctx->Summary.ViewCountC,
             ctx->Summary.DiffCountBA,
             ctx->Summary.DiffCountAB,
             ctx->Summary.SuppressedCount,
             ctx->Summary.DegradeReason,
             ctx->TriggerFlags);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/cv_summary) failed: 0x%08x\n",
                status);
    }
}

void
IntLixRkCvReportSummary(
    _In_ DWORD CvId,
    _In_opt_z_ const CHAR *CvName
    )
{
    IntLixRkReportCvSummaryEvent(CvId, CvName);
}

typedef struct _LIX_RK_SEEN_HIDDEN_PROC
{
    QWORD   TaskGva;
    DWORD   Pid;
    QWORD   LastReportTick;   // gGuest.TimerCalls
    BOOLEAN Valid;
} LIX_RK_SEEN_HIDDEN_PROC;

typedef struct _LIX_RK_SEEN_HIDDEN_MOD
{
    QWORD   CoreBase;
    CHAR    Name[LIX_MODULE_NAME_LEN];
    QWORD   LastReportTick;   // gGuest.TimerCalls
    BOOLEAN Valid;
} LIX_RK_SEEN_HIDDEN_MOD;

#define LIX_RK_MAX_SEEN_HIDDEN_PROCS   128u
#define LIX_RK_MAX_SEEN_HIDDEN_MODS    64u

typedef struct _LIX_RK_CRED_PENDING_PAYLOAD LIX_RK_CRED_PENDING_PAYLOAD;

static LIX_RK_SEEN_HIDDEN_PROC gLixRkSeenHiddenProcs[LIX_RK_MAX_SEEN_HIDDEN_PROCS];
static LIX_RK_SEEN_HIDDEN_MOD  gLixRkSeenHiddenMods[LIX_RK_MAX_SEEN_HIDDEN_MODS];
static void IntLixRkReportHiddenProcess(_In_ const LIX_RK_PROCESS_ENTRY *Entry);
static void IntLixRkReportHiddenSocket(_In_ const LIX_RK_SOCKET_ENTRY *Entry);
static void IntLixRkReportHiddenModule(_In_ const LIX_RK_MODULE_ENTRY *Entry);
static void IntLixRkReportModuleLogicalOnly(_In_ const LIX_RK_MODULE_ENTRY *Entry);
static void IntLixRkReportCredShare(_In_ const LIX_RK_CRED_PENDING_PAYLOAD *Payload);
static void IntLixRkReportProcessLogicalOnly(_In_ const LIX_RK_PROCESS_ENTRY *Entry);
static BOOLEAN IntLixRkShouldReportHiddenProcessThrottled(_In_ const LIX_RK_PROCESS_ENTRY *Entry);
static BOOLEAN IntLixRkShouldReportHiddenModuleThrottled(_In_ const LIX_RK_MODULE_ENTRY *Entry);
static BOOLEAN IntLixRkShouldReportCredShareThrottled(_In_ QWORD CredGva);

//
// 分批/多轮确认: 仅在连续缺失多轮后才上报, 降低分片扫描的漏报/误报风险。
//
#define LIX_RK_MAX_PENDING_HIDDEN_PROCS   256u
#define LIX_RK_HIDDEN_PROC_CONFIRM_MISSES 2u     // 连续缺失次数阈值
#define LIX_RK_PENDING_EXPIRY_SEC         600u   // 未达阈值的过期时间
// CV‑4 hidden_module pending: 连续缺失确认，抑制启动/收敛阶段的误报风暴。
// 模块视图扫描间隔默认 120s（见 lixrootkit.c），因此:
//  - Expiry 需 >120s 才能跨轮累积；
//  - 同时应 <240s 以近似实现“中间一轮命中则视为非连续缺失”。
#define LIX_RK_MAX_PENDING_HIDDEN_MODS    256u
#define LIX_RK_HIDDEN_MOD_CONFIRM_MISSES  1u
#define LIX_RK_HIDDEN_MOD_PENDING_EXP_SEC 200u
// CV‑3 pending: 跨批次累积“高权限 cred 被多进程共享”的候选。
#define LIX_RK_CV3_PENDING_CONFIRM_MISSES 2u
#define LIX_RK_CV3_PENDING_EXP_SEC        600u

// CV‑3 cred 共享 pending 表容量，使用与单轮缓存相同的规模。
#define LIX_RK_MAX_PENDING_CRED_SHARES    256u

//
// CV‑1 视图健康度阈值。
//
// 在 introspection 刚启动的阶段, Introcore 内部的 gLixTasks 列表通常尚未完全
// 覆盖所有进程 (只能通过后续的 fork/exec/退出等事件慢慢收敛), 而 tasklist 视图
// (init_task.tasks) 在第一次扫描时往往已经比较完整。如果此时直接对
// A \ (B ∪ C) 做差集, 会得到大量 "在 tasklist 中存在, 但在 Introcore PID 视图中缺失"
// 的条目, 本质上是“覆盖率还没收敛”, 而不是 rootkit DKOM。
//
// 为了在这类“暖机期”避免误报风暴, 我们通过一个简单的健康检查来决定是否启用
// CV‑1 的视图不同步告警 (RK-PROC-CV1-DESYNC):
//  - 仅在 LogicalCount 足够大时才进行检查, 小样本阶段不做额外限制;
//  - PhysicalCount 需要满足最小绝对值要求, 且与 LogicalCount 的比值不能太低
//    (例如 Physical 至少覆盖 Logical 的 25% 左右), 否则认为视图尚未收敛,
//    暂时跳过 A \ (B ∪ C) 这一规则。
//
// 这样可以在不牺牲长期检测能力的前提下, 避免刚 attach 上去就对所有进程打一轮
// CV‑1 DESYNC 告警。
//

#define LIX_RK_CV1_MIN_LOGICAL_FOR_DESYNC        32u    ///< 逻辑视图少于该数量时, 不强制视图健康检查
#define LIX_RK_CV1_MIN_PHYSICAL_FOR_DESYNC       32u    ///< 启用 DESYNC 前, 物理视图至少要包含这么多进程
#define LIX_RK_CV1_MIN_PHYS_LOG_RATIO_NUM         3u    ///< 物理视图 / 逻辑视图 的最小比值 (分子)
#define LIX_RK_CV1_MIN_PHYS_LOG_RATIO_DEN         4u    ///< 物理视图 / 逻辑视图 的最小比值 (分母) – 至少约 75%
#define LIX_RK_CV1_MAX_ALERTS_PER_ROUND          32u    ///< 每轮 CV-1 差集最多上报的告警数，硬上限
#define LIX_RK_CV7_MAX_ALERTS_PER_ROUND          32u    ///< 每轮 CV-7 差集最多上报的告警数，硬上限

#define LIX_RK_CV1_PENDING_MAX                   256u   ///< CV-1 A\B 缺失 pending 缓存容量
#define LIX_RK_CV1_PENDING_MISSES                  2u   ///< 同一 task 连续缺失达到该次数才告警
// 由于 CV‑1 进程视图扫描间隔为 60s，若出现“中间一轮命中”，两次缺失的时间间隔通常 >=120s。
// 将 pending 过期时间设置为 <120s，可在不引入显式 round id 的情况下近似实现“连续缺失”确认。
#define LIX_RK_CV1_PENDING_EXP_SEC               110u   ///< CV‑1 DESYNC pending 过期时间 (秒)

typedef struct _LIX_RK_EXEC_REGION
{
    QWORD Start;      ///< 起始 GVA (页对齐)
    QWORD End;        ///< 结束 GVA (页对齐, 半开区间)
} LIX_RK_EXEC_REGION;

#define LIX_RK_MAX_EXEC_REGIONS                 1024u
#define LIX_RK_GHOST_MAX_KERNEL_ALERTS_PER_ROUND 8u

//
// Linux module mapping space (x86_64) – used by CV‑2 to focus on module/anon‑exec areas.
// Keep a local copy to avoid pulling internal headers.
//
#ifndef LIX_MODULE_MAP_START
#define LIX_MODULE_MAP_START    0xffffffffa0000000ULL
#define LIX_MODULE_MAP_END      0xfffffffffeffffffULL
#endif

//
// CV‑2 reporting policy:
//  - keep a hard alert cap per round (avoid log storms);
//  - de-duplicate reports by coarse VA buckets so early noisy areas don't starve later ones
//    (important for catching pre-attach hidden modules allocated later in module space).
//
#define LIX_RK_GHOST_BUCKET_SIZE_BYTES  (16ULL * 1024ULL * 1024ULL)  // 16MB

static LIX_RK_EXEC_REGION gLixRkExecRegions[LIX_RK_MAX_EXEC_REGIONS];
static DWORD              gLixRkExecRegionCount;
static DWORD              gLixRkGhostKernelAlertsThisRound;
static DWORD              gLixRkGhostKernelSuppressedThisRound;
static QWORD              gLixRkGhostKernelReportedBuckets[LIX_RK_GHOST_MAX_KERNEL_ALERTS_PER_ROUND];
static QWORD              gLixRkGhostScopedModifierId;

typedef struct _LIX_RK_MOD_LOOKUP_CTX
{
    QWORD                       Id;
    LIX_RK_MODIFIER_TRUST_STATE Trust;
    CHAR                        Name[32];
    BOOLEAN                     Found;
} LIX_RK_MOD_LOOKUP_CTX;

static INTSTATUS
IntLixRkEnumModifierLookupCb(
    _In_ const LIX_RK_MODIFIER *Modifier,
    _In_opt_ void *Context
    )
{
    if (NULL == Modifier || NULL == Context)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    LIX_RK_MOD_LOOKUP_CTX *ctx = (LIX_RK_MOD_LOOKUP_CTX *)Context;
    if (Modifier->Id == ctx->Id)
    {
        ctx->Found = TRUE;
        ctx->Trust = Modifier->TrustState;
        strlcpy(ctx->Name, Modifier->Name, sizeof(ctx->Name));
    }

    return INT_STATUS_SUCCESS;
}
//
// CV‑3: 针对凭据/安全上下文的 cross‑view 事件, 为避免对同一 credGva 反复上报,
//       使用一个简单的节流缓存 (按 cred GVA 维度)。
//
typedef struct _LIX_RK_SEEN_CRED_SHARE
{
    QWORD   CredGva;
    QWORD   LastReportTick;   // gGuest.TimerCalls
    BOOLEAN Valid;
} LIX_RK_SEEN_CRED_SHARE;

//
// CV‑7: Socket 视图排序用的比较函数 (按 SockGva 升序)。
//
static void IntLixRkPendingReportHiddenProcessCb(const void *Payload, DWORD PayloadSize);
static void IntLixRkPendingReportHiddenSocketCb(const void *Payload, DWORD PayloadSize);
static void IntLixRkPendingReportHiddenModuleCb(const void *Payload, DWORD PayloadSize);

static int
IntLixRkSocketEntryCmpByGva(
    const void *A,
    const void *B
    )
{
    const LIX_RK_SOCKET_ENTRY *ea = (const LIX_RK_SOCKET_ENTRY *)A;
    const LIX_RK_SOCKET_ENTRY *eb = (const LIX_RK_SOCKET_ENTRY *)B;

    if (ea->SockGva < eb->SockGva)
    {
        return -1;
    }

    if (ea->SockGva > eb->SockGva)
    {
        return 1;
    }

    return 0;
}

#define LIX_RK_MAX_SEEN_CRED_SHARES        64u
// Throttle CV-3/CV-9 cred alerts to reduce log spam in benign workloads (fork-heavy root services, etc.).
// This is keyed by cred GVA, so distinct creds can still trigger independently.
#define LIX_RK_CRED_SHARE_THROTTLE_SEC     300u   // 5 minutes

static LIX_RK_SEEN_CRED_SHARE gLixRkSeenCredShares[LIX_RK_MAX_SEEN_CRED_SHARES];

//
// CV‑7: Socket DKOM – 为避免对同一 sockGva 反复上报, 使用一个简单的节流缓存。
//
typedef struct _LIX_RK_SEEN_HIDDEN_SOCK
{
    QWORD   SockGva;
    QWORD   KeyB;
    QWORD   LastReportTick;   // gGuest.TimerCalls
    BOOLEAN Valid;
} LIX_RK_SEEN_HIDDEN_SOCK;

#define LIX_RK_MAX_SEEN_HIDDEN_SOCKS     1024u
#define LIX_RK_HIDDEN_SOCK_THROTTLE_SEC    0u   // 关闭节流，批次完成即报

static LIX_RK_SEEN_HIDDEN_SOCK gLixRkSeenHiddenSocks[LIX_RK_MAX_SEEN_HIDDEN_SOCKS];

static __inline QWORD
IntLixRkSocketMakeStableKeyB(
    _In_ const LIX_RK_SOCKET_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return 0;
    }

    // Best-effort 5-tuple fingerprint (IPv4-only in the current view struct).
    if (0 != Entry->LocalIp4 || 0 != Entry->RemoteIp4 || 0 != Entry->LocalPort || 0 != Entry->RemotePort)
    {
        const QWORD ips = ((QWORD)Entry->LocalIp4 << 32) | (QWORD)Entry->RemoteIp4;
        const QWORD ports = ((QWORD)Entry->LocalPort << 48) | ((QWORD)Entry->RemotePort << 32);
        const QWORD meta = ((QWORD)Entry->AddressFamily << 24) | ((QWORD)Entry->State << 16);

        return ips ^ ports ^ meta;
    }

    return 0;
}

#define LIX_RK_MAX_PENDING_HIDDEN_SOCKS    512u
#define LIX_RK_HIDDEN_SOCK_CONFIRM_MISSES  2u
#define LIX_RK_HIDDEN_SOCK_PENDING_EXP_SEC 600u

//
// 通用 pending 缺失缓存: 支持按 keyA/keyB 识别对象, 连续缺失次数达到阈值后调用上报回调。
//
typedef struct _LIX_RK_PENDING_GENERIC
{
    BOOLEAN Valid;
    QWORD   KeyA;
    QWORD   KeyB;
    QWORD   LastMissTick;
    DWORD   MissCount;
    DWORD   PayloadSize;
    BYTE    Payload[128];   ///< 存储用于上报的精简副本，避免持有视图指针
} LIX_RK_PENDING_GENERIC;

typedef void (*PFUNC_LixRkPendingReport)(
    _In_reads_bytes_(PayloadSize) const void *Payload,
    _In_ DWORD PayloadSize
    );

static void
IntLixRkPendingUpdateGeneric(
    _Inout_updates_(MaxCount) LIX_RK_PENDING_GENERIC *Table,
    _In_ DWORD MaxCount,
    _In_ QWORD KeyA,
    _In_ QWORD KeyB,
    _In_reads_bytes_(PayloadSize) const void *Payload,
    _In_ DWORD PayloadSize,
    _In_ DWORD ConfirmMisses,
    _In_ DWORD ExpirySec,
    _In_ PFUNC_LixRkPendingReport ReportCb
    )
{
    if (NULL == Table || 0 == MaxCount || NULL == Payload || 0 == PayloadSize)
    {
        return;
    }

    if (PayloadSize > sizeof(Table[0].Payload))
    {
        PayloadSize = sizeof(Table[0].Payload);
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick = (QWORD)-1;

    for (DWORD i = 0; i < MaxCount; i++)
    {
        LIX_RK_PENDING_GENERIC *p = &Table[i];

        if (!p->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (now - p->LastMissTick > (QWORD)ExpirySec)
        {
            p->Valid = FALSE;
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (p->KeyA == KeyA && p->KeyB == KeyB)
        {
            p->MissCount++;
            p->LastMissTick = now;

            if (p->MissCount >= ConfirmMisses)
            {
                p->Valid = FALSE;
                if (NULL != ReportCb)
                {
                    ReportCb(p->Payload, p->PayloadSize);
                }
            }
            return;
        }

        if (p->LastMissTick < oldestTick)
        {
            oldestTick  = p->LastMissTick;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_PENDING_GENERIC *pNew = &Table[idx];

    pNew->Valid        = TRUE;
    pNew->KeyA         = KeyA;
    pNew->KeyB         = KeyB;
    pNew->MissCount    = 1;
    pNew->LastMissTick = now;
    pNew->PayloadSize  = PayloadSize;
    memzero(pNew->Payload, sizeof(pNew->Payload));
    memcpy(pNew->Payload, Payload, PayloadSize);
}

static void
IntLixRkPendingFlushGeneric(
    _Inout_updates_(MaxCount) LIX_RK_PENDING_GENERIC *Table,
    _In_ DWORD MaxCount,
    _In_ DWORD ConfirmMisses,
    _In_ DWORD ExpirySec,
    _In_ PFUNC_LixRkPendingReport ReportCb
    )
{
    if (NULL == Table || 0 == MaxCount)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;

    for (DWORD i = 0; i < MaxCount; i++)
    {
        LIX_RK_PENDING_GENERIC *p = &Table[i];
        if (!p->Valid)
        {
            continue;
        }

        if (now - p->LastMissTick > (QWORD)ExpirySec)
        {
            p->Valid = FALSE;
            continue;
        }

        if (p->MissCount >= ConfirmMisses)
        {
            if (NULL != ReportCb)
            {
                ReportCb(p->Payload, p->PayloadSize);
            }
            p->Valid = FALSE;
        }
    }
}

static void
IntLixRkPendingResetGeneric(
    _Inout_updates_(MaxCount) LIX_RK_PENDING_GENERIC *Table,
    _In_ DWORD MaxCount
    )
{
    if (NULL == Table || 0 == MaxCount)
    {
        return;
    }

    for (DWORD i = 0; i < MaxCount; i++)
    {
        Table[i].Valid = FALSE;
        Table[i].MissCount = 0;
        Table[i].LastMissTick = 0;
        Table[i].KeyA = Table[i].KeyB = 0;
    }
}

static void
IntLixRkPendingClearGeneric(
    _Inout_updates_(MaxCount) LIX_RK_PENDING_GENERIC *Table,
    _In_ DWORD MaxCount,
    _In_ QWORD KeyA,
    _In_ QWORD KeyB
    )
{
    if (NULL == Table || 0 == MaxCount)
    {
        return;
    }

    for (DWORD i = 0; i < MaxCount; i++)
    {
        LIX_RK_PENDING_GENERIC *p = &Table[i];
        if (!p->Valid)
        {
            continue;
        }

        if (p->KeyA == KeyA && p->KeyB == KeyB)
        {
            p->Valid = FALSE;
            return;
        }
    }
}

// 进程/Socket/Cred 的 pending 表（通用结构），用于跨轮累积缺失/共享。
static LIX_RK_PENDING_GENERIC gLixRkPendingHiddenProcs[LIX_RK_MAX_PENDING_HIDDEN_PROCS];
static LIX_RK_PENDING_GENERIC gLixRkPendingHiddenSocks[LIX_RK_MAX_PENDING_HIDDEN_SOCKS];
static LIX_RK_PENDING_GENERIC gLixRkPendingHiddenMods[LIX_RK_MAX_PENDING_HIDDEN_MODS];
static LIX_RK_PENDING_GENERIC gLixRkPendingCredShares[LIX_RK_MAX_PENDING_CRED_SHARES];

typedef struct _LIX_RK_PROC_PENDING_PAYLOAD
{
    LIX_RK_PROCESS_ENTRY Entry;
} LIX_RK_PROC_PENDING_PAYLOAD;

typedef struct _LIX_RK_SOCK_PENDING_PAYLOAD
{
    LIX_RK_SOCKET_ENTRY Entry;
} LIX_RK_SOCK_PENDING_PAYLOAD;

typedef struct _LIX_RK_MOD_PENDING_PAYLOAD
{
    LIX_RK_MODULE_ENTRY Entry;
} LIX_RK_MOD_PENDING_PAYLOAD;

typedef struct _LIX_RK_CRED_PENDING_PAYLOAD
{
    QWORD CredGva;
    DWORD FirstPid;
    QWORD FirstTaskGva;
    DWORD SecondPid;
    QWORD SecondTaskGva;
    BOOLEAN RootCred;
} LIX_RK_CRED_PENDING_PAYLOAD;

static void
IntLixRkPendingReportHiddenProcessCb(
    _In_reads_bytes_(PayloadSize) const void *Payload,
    _In_ DWORD PayloadSize
    )
{
    if (NULL == Payload || PayloadSize < sizeof(LIX_RK_PROC_PENDING_PAYLOAD))
    {
        return;
    }

    const LIX_RK_PROC_PENDING_PAYLOAD *p = (const LIX_RK_PROC_PENDING_PAYLOAD *)Payload;
    const LIX_RK_PROCESS_ENTRY *e = &p->Entry;

    if (!IntLixRkShouldReportHiddenProcessThrottled(e))
    {
        IntLixRkCvSummaryAddSuppressed(1, 1);
        return;
    }

    IntLixRkReportHiddenProcess(e);
}

static void
IntLixRkPendingReportHiddenSocketCb(
    _In_reads_bytes_(PayloadSize) const void *Payload,
    _In_ DWORD PayloadSize
    )
{
    if (NULL == Payload || PayloadSize < sizeof(LIX_RK_SOCK_PENDING_PAYLOAD))
    {
        return;
    }

    const LIX_RK_SOCK_PENDING_PAYLOAD *p = (const LIX_RK_SOCK_PENDING_PAYLOAD *)Payload;
    const LIX_RK_SOCKET_ENTRY *e = &p->Entry;

    IntLixRkReportHiddenSocket(e);
}

static void
IntLixRkPendingReportHiddenModuleCb(
    _In_reads_bytes_(PayloadSize) const void *Payload,
    _In_ DWORD PayloadSize
    )
{
    if (NULL == Payload || PayloadSize < sizeof(LIX_RK_MOD_PENDING_PAYLOAD))
    {
        return;
    }

    const LIX_RK_MOD_PENDING_PAYLOAD *p = (const LIX_RK_MOD_PENDING_PAYLOAD *)Payload;
    const LIX_RK_MODULE_ENTRY *e = &p->Entry;

    if (!IntLixRkShouldReportHiddenModuleThrottled(e))
    {
        IntLixRkCvSummaryAddSuppressed(4, 1);
        return;
    }

    LOG("[LIX-RK][CV4] report hidden module: core=0x%016llx gva=0x%016llx name='%.32s'\n",
        e->CoreBase, e->ModuleGva, e->Name);
    IntLixRkReportHiddenModule(e);
}

static void
IntLixRkPendingReportCredShareCb(
    _In_reads_bytes_(PayloadSize) const void *Payload,
    _In_ DWORD PayloadSize
    )
{
    if (NULL == Payload || PayloadSize < sizeof(LIX_RK_CRED_PENDING_PAYLOAD))
    {
        return;
    }

    const LIX_RK_CRED_PENDING_PAYLOAD *p = (const LIX_RK_CRED_PENDING_PAYLOAD *)Payload;

    IntLixRkReportCredShare(p);
}

//
// CV‑1 DESYNC pending: A \ (B ∪ C) – tasklist 中存在但 Introcore PID/runqueue 视图缺失。
//
static LIX_RK_PENDING_GENERIC gLixRkPendingCv1Desync[LIX_RK_CV1_PENDING_MAX];

static void
IntLixRkPendingReportCv1DesyncCb(
    _In_reads_bytes_(PayloadSize) const void *Payload,
    _In_ DWORD PayloadSize
    )
{
    if (NULL == Payload || PayloadSize < sizeof(LIX_RK_PROC_PENDING_PAYLOAD))
    {
        return;
    }

    const LIX_RK_PROC_PENDING_PAYLOAD *p = (const LIX_RK_PROC_PENDING_PAYLOAD *)Payload;
    IntLixRkReportProcessLogicalOnly(&p->Entry);
}

static void
IntLixRkCv1DesyncPendingUpdate(
    _In_ const LIX_RK_PROCESS_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return;
    }

    LIX_RK_PROC_PENDING_PAYLOAD payload;
    memzero(&payload, sizeof(payload));
    payload.Entry = *Entry;

    IntLixRkPendingUpdateGeneric(gLixRkPendingCv1Desync,
                                 LIX_RK_CV1_PENDING_MAX,
                                 Entry->TaskGva,
                                 Entry->Pid,
                                 &payload,
                                 (DWORD)sizeof(payload),
                                 LIX_RK_CV1_PENDING_MISSES,
                                 LIX_RK_CV1_PENDING_EXP_SEC,
                                 IntLixRkPendingReportCv1DesyncCb);
}

//
// CV‑10: LSM hook 视图 – 为避免对同一 hook 重复刷屏, 引入简单的节流缓存:
//  - 以 (HookFn, HeadIndex) 作为键, 每 LIX_RK_LSM_HOOK_THROTTLE_SEC 秒最多上报一次。
//
typedef struct _LIX_RK_SEEN_LSM_HOOK
{
    QWORD   HookFn;        // 回调函数地址
    DWORD   HeadIndex;     // 所属 security_hook_heads 字段索引
    QWORD   LastReportTick;
    BOOLEAN Valid;
} LIX_RK_SEEN_LSM_HOOK;

#define LIX_RK_MAX_SEEN_LSM_HOOKS       256u
#define LIX_RK_LSM_HOOK_THROTTLE_SEC      0u

static LIX_RK_SEEN_LSM_HOOK gLixRkSeenLsmHooks[LIX_RK_MAX_SEEN_LSM_HOOKS];

//
// CV‑1 flags: 针对 task_struct->flags 中的“可疑位”做轻量提醒。这里不直接参与
// hidden process 判定, 仅作为一个低严重度的提示, 帮助发现类似 PF_INVISIBLE 这类
// 非常规标志位被使用的场景。
//

typedef struct _LIX_RK_SEEN_SUSPICIOUS_FLAGS
{
    QWORD   TaskGva;
    DWORD   Pid;
    QWORD   LastReportTick;
    BOOLEAN Valid;
} LIX_RK_SEEN_SUSPICIOUS_FLAGS;

#define LIX_RK_MAX_SEEN_SUSPICIOUS_FLAGS   128u
#define LIX_RK_FLAGS_THROTTLE_SEC            0u   // 关闭节流，批次完成即报

static LIX_RK_SEEN_SUSPICIOUS_FLAGS gLixRkSeenFlags[LIX_RK_MAX_SEEN_SUSPICIOUS_FLAGS];

static BOOLEAN
IntLixRkShouldReportFlagsThrottled(
    _In_ const LIX_TASK_OBJECT *Task
    );

static BOOLEAN
IntLixRkShouldReportHiddenProcessThrottled(
    _In_ const LIX_RK_PROCESS_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_SEEN_HIDDEN_PROCS; i++)
    {
        LIX_RK_SEEN_HIDDEN_PROC *pSeen = &gLixRkSeenHiddenProcs[i];

        if (!pSeen->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (pSeen->TaskGva == Entry->TaskGva && pSeen->Pid == Entry->Pid)
        {
            // 已经有记录: 若距离上次上报不足节流间隔, 则跳过本次告警。
#if LIX_RK_HIDDEN_PROC_THROTTLE_SEC > 0
            if ((now - pSeen->LastReportTick) < (QWORD)LIX_RK_HIDDEN_PROC_THROTTLE_SEC)
            {
                return FALSE;
            }
#endif

            pSeen->LastReportTick = now;
            return TRUE;
        }

        if (pSeen->LastReportTick < oldestTick)
        {
            oldestTick = pSeen->LastReportTick;
            oldestIndex = i;
        }
    }

    // 尚无记录: 选择一个空槽, 或回收最早的条目。
    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_SEEN_HIDDEN_PROC *pNew = &gLixRkSeenHiddenProcs[idx];

    pNew->Valid          = TRUE;
    pNew->TaskGva        = Entry->TaskGva;
    pNew->Pid            = Entry->Pid;
    pNew->LastReportTick = now;

    return TRUE;
}

static void
IntLixRkHiddenProcessPendingUpdate(
    _In_ const LIX_RK_PROCESS_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return;
    }

    // 仅复制必要字段，避免持有原视图指针。
    struct
    {
        LIX_RK_PROCESS_ENTRY Entry;
    } payload;

    memzero(&payload, sizeof(payload));
    payload.Entry = *Entry;

    IntLixRkPendingUpdateGeneric(gLixRkPendingHiddenProcs,
                                 LIX_RK_MAX_PENDING_HIDDEN_PROCS,
                                 Entry->TaskGva,
                                 Entry->Pid,
                                 &payload,
                                 (DWORD)sizeof(payload),
                                 LIX_RK_HIDDEN_PROC_CONFIRM_MISSES,
                                 LIX_RK_PENDING_EXPIRY_SEC,
                                 IntLixRkPendingReportHiddenProcessCb);
}

static void
IntLixRkHiddenModulePendingUpdate(
    _In_ const LIX_RK_MODULE_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return;
    }

    // 仅复制必要字段，避免持有原视图指针。
    LIX_RK_MOD_PENDING_PAYLOAD payload;
    memzero(&payload, sizeof(payload));
    payload.Entry = *Entry;

    // 使用 (CoreBase, ModuleGva) 作为 key；对正常模块，ModuleGva 通常非 0。
    IntLixRkPendingUpdateGeneric(gLixRkPendingHiddenMods,
                                 LIX_RK_MAX_PENDING_HIDDEN_MODS,
                                 Entry->CoreBase,
                                 Entry->ModuleGva,
                                 &payload,
                                 (DWORD)sizeof(payload),
                                 LIX_RK_HIDDEN_MOD_CONFIRM_MISSES,
                                 LIX_RK_HIDDEN_MOD_PENDING_EXP_SEC,
                                 IntLixRkPendingReportHiddenModuleCb);
}

static BOOLEAN
IntLixRkShouldReportHiddenModuleThrottled(
    _In_ const LIX_RK_MODULE_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_SEEN_HIDDEN_MODS; i++)
    {
        LIX_RK_SEEN_HIDDEN_MOD *pSeen = &gLixRkSeenHiddenMods[i];

        if (!pSeen->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (pSeen->CoreBase == Entry->CoreBase &&
            0 == strncmp(pSeen->Name, Entry->Name, sizeof(pSeen->Name)))
        {
#if LIX_RK_HIDDEN_MOD_THROTTLE_SEC > 0
            if ((now - pSeen->LastReportTick) < (QWORD)LIX_RK_HIDDEN_MOD_THROTTLE_SEC)
            {
                return FALSE;
            }
#endif

            pSeen->LastReportTick = now;
            return TRUE;
        }

        if (pSeen->LastReportTick < oldestTick)
        {
            oldestTick = pSeen->LastReportTick;
            oldestIndex = i;
        }
    }

    DWORD idx = (DWORD)-1 != freeIndex ? freeIndex : oldestIndex;
    LIX_RK_SEEN_HIDDEN_MOD *pNew = &gLixRkSeenHiddenMods[idx];

    pNew->Valid          = TRUE;
    pNew->CoreBase       = Entry->CoreBase;
    memzero(pNew->Name, sizeof(pNew->Name));
    // 确保不会触发 -Wstringop-truncation 警告: 先计算安全长度, 再 memcpy。
    size_t srcLen = strnlen(Entry->Name, sizeof(Entry->Name));
    if (srcLen >= sizeof(pNew->Name))
    {
        srcLen = sizeof(pNew->Name) - 1;
    }
    if (srcLen > 0)
    {
        memcpy(pNew->Name, Entry->Name, srcLen);
        pNew->Name[srcLen] = '\0';
    }
    pNew->LastReportTick = now;

    return TRUE;
}

//
// CV‑3 throttling helper: avoid spamming the same credGva repeatedly.
//

static void
IntLixRkReportHiddenProcess(
    _In_ const LIX_RK_PROCESS_ENTRY *Entry
    )
{
    LIX_TASK_OBJECT *task;
    const char *procName = NULL;

    if (NULL == Entry)
    {
        return;
    }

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
            // 进一步过滤明显不可能成为“隐藏用户态进程”的条目:
            //  - CR3 为 0 且 KernelMode == 0 的 task 通常是生命周期中间态/已退出的残留,
            //    没有有效的用户态地址空间, 在正常系统上大量存在, 但并不代表 DKOM 隐藏。
            //
            if (!Entry->KernelMode && 0 == Entry->Cr3)
            {
                return;
            }

    //
    // 尝试解析对应的 LIX_TASK_OBJECT, 根据进程名做一层工程性的白名单过滤, 降低在
    // 干净系统上的噪音。同时, 将解析出的 comm 作为后续告警描述中的进程名, 便于
    // 直接在 daemon 日志中定位被隐藏的具体进程。
    //
    // 注意: 这是一个“当前原型阶段”的降噪 + 可视化增强措施——高级对手完全可以伪装
    // 成这些名字以逃避这一条规则; 真正的 rootkit 仍会在其它检测面 (代码锚点、cred
    // 提权、模块视图等) 露出迹象。
    //
    task = IntLixTaskFindByGva(Entry->TaskGva);
    if (NULL != task)
    {
        procName = task->Comm[0] != '\0' ? task->Comm : NULL;

        //
        // 一些在 Ubuntu 桌面/服务器上频繁出现、且不太可能被直接用作持久隐藏进程
        // 的系统服务/维护程序: systemd, fwupd, dpkg 等。
        //
        if (NULL != procName)
        {
            if (0 == strncmp(procName, "systemd", 7) ||
                0 == strncmp(procName, "fwupd",   5) ||
                0 == strncmp(procName, "dpkg",    4))
            {
                return;
            }
        }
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

    //
    // Best-effort attribution: treat the hidden task as the suspicious subject (process-driven modifier).
    //
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    if (NULL != task)
    {
        (void)IntLixRkBaselineGetModifierInfoForTask(task, &modId, &trust, NULL);
        IntLixRkTrustUpdate(modId, lixRkTrustEventHiddenObject);
        // Refresh trust after the update so the emitted event reflects the current state.
        (void)IntLixRkBaselineGetModifierInfoForTask(task, &modId, &trust, NULL);
    }

    //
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

    //
    // 对仅来源于“生命周期视图”的用户态进程, 若进程名属于常见桌面短生命周期线程,
    // 将其降级为低危告警 (仍然上报, 便于审计, 避免直接漏报伪装者)。
    //
    BOOLEAN likelyBenign = FALSE;
    if (!Entry->KernelMode && 0 == (Entry->Source & 0x02) && NULL != procName)
    {
        const char *benignComms[] = {
            "nautilus",
            "gmain",
            "pool",
            "dconf worker",
            "anacron",
            "xdelta3",
        };

        for (size_t i = 0; i < ARRAYSIZE(benignComms); i++)
        {
            const char *b = benignComms[i];
            size_t blen = strlen(b);
            if (0 == strncmp(procName, b, blen))
            {
                likelyBenign = TRUE;
                break;
            }
        }

        if (likelyBenign)
        {
            pEvent->Severity = 30; // 信息级/低危
        }
    }

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-PROC-HIDE",   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "hidden_process", sizeof(pEvent->RuleName) - 1);

    pEvent->Victim.Type     = introObjectTypeProcess;
    pEvent->Originator.Type = introObjectTypeInternal;

    //
    // 若成功解析到 LIX_TASK_OBJECT, 一并填充 Victim.Process 结构, 方便将来在
    // JSON / UI 视图中直接看到进程名/路径等信息。
    //
    if (NULL != task)
    {
        IntAlertFillLixProcess(task, &pEvent->Victim.Process);
    }
    else
    {
        // 最小结构化字段: 至少填充 pid/cr3, 便于 daemon 侧聚合时不依赖 Description。
        pEvent->Victim.Process.Valid = TRUE;
        pEvent->Victim.Process.Pid   = Entry->Pid;
        pEvent->Victim.Process.Cr3   = Entry->Cr3;
    }

    const char *srcStr = "unknown";
    switch (Entry->Source & 0x03)
    {
        case 0x01: srcStr = "life"; break;            // 仅生命周期视图
        case 0x02: srcStr = "rq";   break;            // 仅 runqueue 近似视图
        case 0x03: srcStr = "life|rq"; break;         // 同时出现在两者中
        default:   srcStr = "unknown"; break;
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CV-1 hidden process candidate: pid=%u tgid=%u comm='%s' "
             "task_gva=0x%016llx cr3=0x%016llx kernel=%u src=%s",
             Entry->Pid, Entry->Tgid,
             (NULL != procName) ? procName : "?",
             Entry->TaskGva, Entry->Cr3,
             Entry->KernelMode ? 1u : 0u, srcStr);

    if (likelyBenign)
    {
        strncat(pEvent->Description, " benign_hint=1", sizeof(pEvent->Description) - strlen(pEvent->Description) - 1);
    }

    // 结构化补充: TaskGva/Cr3 作为辅助定位字段。
    pEvent->ChangeSummary.OldValue = Entry->TaskGva;
    pEvent->ChangeSummary.NewValue = Entry->Cr3;

    // 基线版本(若可用)。
    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    if (NULL != task)
    {
        const char *srcName = NULL;
        SIZE_T srcLen = 0;

        if (NULL != task->ProcName && 0 != task->ProcNameLength)
        {
            srcName = task->ProcName;
            srcLen = task->ProcNameLength;
        }
        else
        {
            srcName = task->Comm;
            srcLen = strnlen(task->Comm, LIX_COMM_SIZE);
        }

        if (srcLen > 50)
        {
            srcLen = 50;
        }

        char modName[64];
        snprintf(modName, sizeof(modName), "proc:%.*s", (int)srcLen, (NULL != srcName) ? srcName : "");
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }
    else
    {
        strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 1, 0x7, Entry->TaskGva);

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
IntLixRkPendingHiddenProcessAgeout(
    void
    )
{
    IntLixRkPendingFlushGeneric(gLixRkPendingHiddenProcs,
                                LIX_RK_MAX_PENDING_HIDDEN_PROCS,
                                LIX_RK_HIDDEN_PROC_CONFIRM_MISSES,
                                LIX_RK_PENDING_EXPIRY_SEC,
                                IntLixRkPendingReportHiddenProcessCb);
}

static void
IntLixRkPendingCredShareAgeout(
    void
    )
{
    IntLixRkPendingFlushGeneric(gLixRkPendingCredShares,
                                LIX_RK_MAX_PENDING_CRED_SHARES,
                                LIX_RK_CV3_PENDING_CONFIRM_MISSES,
                                LIX_RK_CV3_PENDING_EXP_SEC,
                                IntLixRkPendingReportCredShareCb);
}

INTSTATUS
IntLixRkProcessPendingAgeout(
    void
    )
{
    IntLixRkPendingHiddenProcessAgeout();
    IntLixRkPendingCredShareAgeout();
    IntLixRkPendingFlushGeneric(gLixRkPendingCv1Desync,
                                LIX_RK_CV1_PENDING_MAX,
                                LIX_RK_CV1_PENDING_MISSES,
                                LIX_RK_CV1_PENDING_EXP_SEC,
                                IntLixRkPendingReportCv1DesyncCb);
    return INT_STATUS_SUCCESS;
}
void
IntLixRkPendingHiddenProcessFlush(
    void
    )
{
    IntLixRkPendingFlushGeneric(gLixRkPendingHiddenProcs,
                                LIX_RK_MAX_PENDING_HIDDEN_PROCS,
                                LIX_RK_HIDDEN_PROC_CONFIRM_MISSES,
                                LIX_RK_PENDING_EXPIRY_SEC,
                                IntLixRkPendingReportHiddenProcessCb);
}

void
IntLixRkPendingCredShareFlush(
    void
    )
{
    IntLixRkPendingFlushGeneric(gLixRkPendingCredShares,
                                LIX_RK_MAX_PENDING_CRED_SHARES,
                                LIX_RK_CV3_PENDING_CONFIRM_MISSES,
                                LIX_RK_CV3_PENDING_EXP_SEC,
                                IntLixRkPendingReportCredShareCb);
}

void
IntLixRkPendingCv1DesyncFlush(
    void
    )
{
    IntLixRkPendingFlushGeneric(gLixRkPendingCv1Desync,
                                LIX_RK_CV1_PENDING_MAX,
                                LIX_RK_CV1_PENDING_MISSES,
                                LIX_RK_CV1_PENDING_EXP_SEC,
                                IntLixRkPendingReportCv1DesyncCb);
}

static void
IntLixRkHiddenSocketPendingUpdate(
    _In_ const LIX_RK_SOCKET_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return;
    }

    LIX_RK_SOCK_PENDING_PAYLOAD payload;
    memzero(&payload, sizeof(payload));
    payload.Entry = *Entry;

    const QWORD keyB = IntLixRkSocketMakeStableKeyB(Entry);

    IntLixRkPendingUpdateGeneric(gLixRkPendingHiddenSocks,
                                 LIX_RK_MAX_PENDING_HIDDEN_SOCKS,
                                 Entry->SockGva,
                                 keyB,
                                 &payload,
                                 (DWORD)sizeof(payload),
                                 LIX_RK_HIDDEN_SOCK_CONFIRM_MISSES,
                                 LIX_RK_HIDDEN_SOCK_PENDING_EXP_SEC,
                                 IntLixRkPendingReportHiddenSocketCb);
}

void
IntLixRkPendingHiddenSocketFlush(
    void
    )
{
    IntLixRkPendingFlushGeneric(gLixRkPendingHiddenSocks,
                                LIX_RK_MAX_PENDING_HIDDEN_SOCKS,
                                LIX_RK_HIDDEN_SOCK_CONFIRM_MISSES,
                                LIX_RK_HIDDEN_SOCK_PENDING_EXP_SEC,
                                IntLixRkPendingReportHiddenSocketCb);
}


static void
IntLixRkReportHiddenModule(
    _In_ const LIX_RK_MODULE_ENTRY *Entry
    )
{
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;

    // 若能解析到该隐藏模块对应的 KERNEL_DRIVER, 则将其作为可疑主体(modifier)。
    KERNEL_DRIVER *drv = (NULL != Entry) ? IntDriverFindByAddress(Entry->CoreBase) : NULL;
    (void)IntLixRkBaselineGetModifierInfoForDriver(drv, &modId, &trust, NULL);

    IntLixRkTrustUpdate(modId, lixRkTrustEventHiddenObject);
    // Refresh trust after the update so the emitted event reflects the current state.
    (void)IntLixRkBaselineGetModifierInfoForDriver(drv, &modId, &trust, NULL);

    //
    // 节流: 对同一个 hidden module (按 CoreBase+Name) 最多每
    // LIX_RK_HIDDEN_MOD_THROTTLE_SEC 秒上报一次。
    //
    if (!IntLixRkShouldReportHiddenModuleThrottled(Entry))
    {
        IntLixRkCvSummaryAddSuppressed(4, 1);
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

    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    //
    // CV‑4: 模块存在性交叉视图
    //  - 视图 A: guest 'modules' 链表中的 struct module 条目 (LIX_RK_MODULE_VIEWS::Logical)；
    //  - 视图 C: introcore 内部 KERNEL_DRIVER 列表 / module_core 视图
    //            (LIX_RK_MODULE_VIEWS::Physical)；
    //  - 差集 C \ A: 在我们看到的 module_core/KERNEL_DRIVER 视图中存在、但 guest
    //    modules 链表中缺失的模块, 视为“隐藏模块候选”。
    //
    pEvent->EventType = rkEventHiddenModule;
    pEvent->Severity  = 80;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-MOD-HIDE",   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "hidden_module", sizeof(pEvent->RuleName) - 1);

    pEvent->Victim.Type     = introObjectTypeKmModule;
    pEvent->Originator.Type = introObjectTypeInternal;

    // 尽可能结构化填充模块信息, 便于 daemon/UI 侧直接展示模块名/基址/大小。
    if (NULL != drv)
    {
        IntAlertFillLixKmModule(drv, &pEvent->Victim.Module);
    }

    //
    // NOTE: 使用相对较小的名称截断长度, 保证在启用 _FORTIFY_SOURCE 时 snprintf
    // 在最坏情况下也不会接近 256 字节上限, 以消除编译器的 format-truncation 告警。
    //
    if (Entry->KobjName[0] != '\0')
    {
        snprintf(pEvent->Description, sizeof(pEvent->Description),
                 "CV-4 module cross-view: hidden module candidate present in physical/sysfs view (CV-4 views B/C), "
                 "but missing from guest 'modules' list (CV-4 view A): core_base=0x%016llx core_size=0x%x "
                 "name='%.32s' kobj='%.32s' parent='%.32s'",
                 Entry->CoreBase, Entry->CoreSize, Entry->Name,
                 Entry->KobjName, Entry->KobjParent);
    }
    else
    {
        snprintf(pEvent->Description, sizeof(pEvent->Description),
                 "CV-4 module cross-view: hidden module candidate present in physical/sysfs view (CV-4 views B/C), "
                 "but missing from guest 'modules' list (CV-4 view A): core_base=0x%016llx core_size=0x%x name='%.32s'",
                 Entry->CoreBase, Entry->CoreSize, Entry->Name);
    }

    // 结构化补充: core_base/module_gva 作为聚合 key 的候选字段。
    pEvent->ChangeSummary.OldValue = Entry->ModuleGva;
    pEvent->ChangeSummary.NewValue = Entry->CoreBase;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    if (NULL != drv && NULL != drv->Name)
    {
        strlcpy(pEvent->ModifierName, (const char *)drv->Name, sizeof(pEvent->ModifierName));
    }
    else
    {
        strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 4, 0x7, Entry->CoreBase);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/hidden_module) failed: 0x%08x\n",
                status);
    }
}

static void
IntLixRkReportModuleLogicalOnly(
    _In_ const LIX_RK_MODULE_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return;
    }

    //
    // Re-use the hidden-module throttle key (core base + name) to avoid spamming.
    //
    if (!IntLixRkShouldReportHiddenModuleThrottled(Entry))
    {
        IntLixRkCvSummaryAddSuppressed(4, 1);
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

    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    // Module CV desync is weaker than an explicit hidden-module diff.
    pEvent->EventType = rkEventOther;
    pEvent->Severity  = 60;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-MOD-CV4-DESYNC",       sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "module_crossview_desync", sizeof(pEvent->RuleName) - 1);

    pEvent->Victim.Type     = introObjectTypeKmModule;
    pEvent->Originator.Type = introObjectTypeInternal;

    KERNEL_DRIVER *drv = IntDriverFindByAddress(Entry->CoreBase);
    if (NULL != drv)
    {
        IntAlertFillLixKmModule(drv, &pEvent->Victim.Module);
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "module present in guest 'modules' list (CV-4 view A), but missing from physical/sysfs views "
             "(CV-4 views B/C): core_base=0x%016llx core_size=0x%x name='%.32s'",
             Entry->CoreBase, Entry->CoreSize, Entry->Name);

    pEvent->ChangeSummary.OldValue = Entry->ModuleGva;
    pEvent->ChangeSummary.NewValue = Entry->CoreBase;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 4, 0x7, Entry->CoreBase);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/mod_cv4_desync) failed: 0x%08x\n",
                status);
    }
}

static __inline BOOLEAN
IntLixRkModuleEntryMatch(
    _In_ const LIX_RK_MODULE_ENTRY *A,
    _In_ const LIX_RK_MODULE_ENTRY *B
    )
{
    if (NULL == A || NULL == B)
    {
        return FALSE;
    }

    if (0 != A->ModuleGva && 0 != B->ModuleGva && A->ModuleGva == B->ModuleGva)
    {
        return TRUE;
    }

    if (0 != A->CoreBase && 0 != B->CoreBase && A->CoreBase == B->CoreBase)
    {
        return TRUE;
    }

    return FALSE;
}

static __inline BOOLEAN
IntLixRkModuleEntryInArray(
    _In_reads_(Count) const LIX_RK_MODULE_ENTRY *Array,
    _In_ DWORD Count,
    _In_ const LIX_RK_MODULE_ENTRY *Entry
    )
{
    if (NULL == Array || 0 == Count || NULL == Entry)
    {
        return FALSE;
    }

    for (DWORD i = 0; i < Count; i++)
    {
        if (IntLixRkModuleEntryMatch(&Array[i], Entry))
        {
            return TRUE;
        }
    }

    return FALSE;
}

static __inline BOOLEAN
IntLixRkModuleGvaInReportedList(
    _In_reads_(Count) const QWORD *List,
    _In_ DWORD Count,
    _In_ QWORD ModuleGva
    )
{
    if (0 == ModuleGva)
    {
        return FALSE;
    }

    for (DWORD i = 0; i < Count; i++)
    {
        if (List[i] == ModuleGva)
        {
            return TRUE;
        }
    }

    return FALSE;
}


static void
IntLixRkReportGhostCode(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD Va,
    _In_ const VA_TRANSLATION *Tr,
    _In_ QWORD RangeStart,
    _In_ QWORD RangeEnd,
    _In_ QWORD RangeFlags
    )
{
    if (NULL == Tr)
    {
        return;
    }

    const QWORD modId = gLixRkGhostScopedModifierId;
    if (0 != modId)
    {
        IntLixRkTrustUpdate(modId, lixRkTrustEventGhostCode);
    }

    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    CHAR modName[32] = {0};

    if (0 != modId)
    {
        LIX_RK_MOD_LOOKUP_CTX ctx;
        memzero(&ctx, sizeof(ctx));
        ctx.Id = modId;
        ctx.Trust = lixRkModifierTrustUnknown;
        ctx.Found = FALSE;

        (void)IntLixRkBaselineEnumModifiers(IntLixRkEnumModifierLookupCb, &ctx);

        if (ctx.Found)
        {
            trust = ctx.Trust;
            strlcpy(modName, ctx.Name, sizeof(modName));
        }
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

    //
    // 使用 rkEventGhostCode 表示“布局视图 vs 页表视图不一致的幽灵代码候选”。
    //
    pEvent->EventType = rkEventGhostCode;
    pEvent->Severity  = 85;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-GHOST-VMA-PT",             sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "ghost_code_vma_pt_mismatch",  sizeof(pEvent->RuleName) - 1);

    pEvent->Originator.Type = introObjectTypeInternal;

    if (NULL != Task)
    {
        // 用户态/进程场景 – 当前实现暂未启用, 保留以便将来扩展。
        pEvent->Victim.Type = introObjectTypeProcess;
        IntAlertFillLixProcess(Task, &pEvent->Victim.Process);

        CHAR vmaPerm[4] = { 0 };
        vmaPerm[0] = (RangeFlags & VM_EXEC)  ? 'x' : '-';
        vmaPerm[1] = (RangeFlags & VM_WRITE) ? 'w' : '-';
        vmaPerm[2] = (RangeFlags & VM_READ)  ? 'r' : '-';

        snprintf(pEvent->Description, sizeof(pEvent->Description),
                 "VMA/PT mismatch: user page executable in page tables while VMA not VM_EXEC "
                 "(ghost code candidate). pid=%u task_gva=0x%016llx va=0x%016llx "
                 "vma=[0x%016llx-0x%016llx] vma_perm=%c%c%c pt_exec=%u pt_user=%u",
                 Task->Pid, Task->Gva, Va, RangeStart, RangeEnd,
                 vmaPerm[0], vmaPerm[1], vmaPerm[2],
                 Tr->IsExecutable ? 1u : 0u,
                 Tr->IsUser ? 1u : 0u);
    }
    else
    {
        // 内核态场景 – “内核布局 (text+modules) vs 页表” 的 ghost code。
        pEvent->Victim.Type = introObjectTypeInternal;

        snprintf(pEvent->Description, sizeof(pEvent->Description),
                 "kernel ghost code candidate: executable kernel page outside known "
                 "kernel text/module regions: va=[0x%016llx-0x%016llx) phys=0x%016llx size=0x%llx",
                 RangeStart, RangeEnd, Tr->PhysicalAddress & PHYS_PAGE_MASK, Tr->PageSize);
    }

    pEvent->ChangeSummary.OldValue = 0;
    pEvent->ChangeSummary.NewValue = 0;
    // 结构化补充: 记录发现的可疑范围(可作为 targetKey), 避免 daemon 解析 Description。
    pEvent->ChangeSummary.OldValue = RangeStart;
    pEvent->ChangeSummary.NewValue = RangeEnd;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    if ('\0' != modName[0])
    {
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }
    else
    {
        strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 2, 0x3, Va);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/ghost_code) failed: 0x%08x\n",
                status);
    }
}


static void
IntLixRkReportProcessLogicalOnly(
    _In_ const LIX_RK_PROCESS_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return;
    }

    //
    // 利用与隐藏进程相同的节流逻辑, 避免同一 TaskGva/PID 在短时间内重复上报
    // “视图不同步”事件。
    //
    if (!IntLixRkShouldReportHiddenProcessThrottled(Entry))
    {
        IntLixRkCvSummaryAddSuppressed(1, 1);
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

    //
    // 这里使用 rkEventOther, 在 RuleId / Description 中明确说明是“CV‑1 视图不同步”。
    //
    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventOther;
    pEvent->Severity  = 60;    // 风险低于明确的隐藏进程, 但仍值得关注。

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-PROC-CV1-DESYNC",   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "process_crossview_desync", sizeof(pEvent->RuleName) - 1);

    pEvent->Victim.Type = introObjectTypeProcess;

    // 尽可能将 TaskGva 解析成完整的进程信息，避免后续 UI/聚合依赖 Description。
    LIX_TASK_OBJECT *task = IntLixTaskFindByGva(Entry->TaskGva);
    if (NULL != task)
    {
        IntAlertFillLixProcess(task, &pEvent->Victim.Process);
    }
    else
    {
        pEvent->Victim.Process.Valid = TRUE;
        pEvent->Victim.Process.Cr3   = Entry->Cr3;
        pEvent->Victim.Process.Pid   = Entry->Pid;
    }

    pEvent->Originator.Type = introObjectTypeInternal;

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "process present in guest tasklist (CV-1 view A), "
             "but missing from Introcore PID/runqueue views (CV-1 views B/C): "
             "pid=%u tgid=%u task_gva=0x%016llx",
             Entry->Pid, Entry->Tgid, Entry->TaskGva);

    pEvent->ChangeSummary.OldValue = Entry->TaskGva;
    pEvent->ChangeSummary.NewValue = Entry->Cr3;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    {
        // Best-effort attribution: treat the affected process as the subject (proc:<name> modifier).
        QWORD modId = 0;
        LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
        (void)IntLixRkBaselineGetModifierInfoForTask(task, &modId, &trust, NULL);

        pEvent->ModifierId    = modId;
        pEvent->ModifierTrust = (DWORD)trust;

        if (NULL != task)
        {
            char modName[64];
            snprintf(modName, sizeof(modName), "proc:%s", task->Comm);
            strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
        }
        else
        {
            strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
        }
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 1, 0x7, Entry->TaskGva);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/cv1_desync) failed: 0x%08x\n",
                status);
    }
}


static BOOLEAN
IntLixRkShouldReportCredShareThrottled(
    _In_ QWORD CredGva
    )
{
    if (0 == CredGva)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_SEEN_CRED_SHARES; i++)
    {
        LIX_RK_SEEN_CRED_SHARE *pSeen = &gLixRkSeenCredShares[i];

        if (!pSeen->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (pSeen->CredGva == CredGva)
        {
#if LIX_RK_CRED_SHARE_THROTTLE_SEC > 0
            if ((now - pSeen->LastReportTick) < (QWORD)LIX_RK_CRED_SHARE_THROTTLE_SEC)
            {
                return FALSE;
            }
#endif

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
    LIX_RK_SEEN_CRED_SHARE *pNew = &gLixRkSeenCredShares[idx];

    pNew->Valid          = TRUE;
    pNew->CredGva        = CredGva;
    pNew->LastReportTick = now;

    return TRUE;
}

static BOOLEAN
IntLixRkShouldReportLsmHookThrottled(
    _In_ QWORD HookFn,
    _In_ DWORD HeadIndex
    )
{
    if (0 == HookFn)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_SEEN_LSM_HOOKS; i++)
    {
        LIX_RK_SEEN_LSM_HOOK *pSeen = &gLixRkSeenLsmHooks[i];

        if (!pSeen->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (pSeen->HookFn == HookFn && pSeen->HeadIndex == HeadIndex)
        {
#if LIX_RK_LSM_HOOK_THROTTLE_SEC > 0
            if ((now - pSeen->LastReportTick) < (QWORD)LIX_RK_LSM_HOOK_THROTTLE_SEC)
            {
                return FALSE;
            }
#endif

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
    LIX_RK_SEEN_LSM_HOOK *pNew = &gLixRkSeenLsmHooks[idx];

    pNew->Valid          = TRUE;
    pNew->HookFn         = HookFn;
    pNew->HeadIndex      = HeadIndex;
    pNew->LastReportTick = now;

    return TRUE;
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

    //
    // CV‑1: 进程可见性交叉视图
    //  - 视图 A: 真实 tasklist (init_task -> tasks), 对应 Views->Logical;
    //  - 视图 B: Introcore 生命周期/PID 视图 (gLixTasks), 对应 Physical 中 Source&0x01;
    //  - 视图 C: per‑CPU 当前运行任务 (runqueue 近似视图), 对应 Physical 中 Source&0x02。
    //
    // 检测规则:
    //  1) (B ∪ C) \ A  => candidate hidden process (在我们的 PID/调度视图中存在,
    //                     但内核 tasklist 中缺失) – 使用 rkEventHiddenProcess;
    //  2) A \ (B ∪ C)  => cross‑view desync (tasklist 中存在, 但 Introcore 未跟踪),
    //                     说明 PID 视角没有覆盖到所有 task – 使用 rkEventOther。
    //

    const DWORD logicalCount  = Views->LogicalCount;
    const DWORD physicalCount = Views->PhysicalCount;
    DWORD hiddenAlertsThisRound = 0, desyncAlertsThisRound = 0;

    DWORD viewCountB = 0;    // Source bit0
    DWORD viewCountC = 0;    // Source bit1

    DWORD hiddenCandidates = 0;
    DWORD desyncCandidates = 0;
    DWORD suppressedCount  = 0;
    DWORD degradeReason    = 0;

    // 规则 1: (B ∪ C) \ A – candidate hidden process。
    // 为减少短生命周期任务/扫描竞态导致的误报, 这里也走 pending: 连续缺失多轮才上报。
    for (DWORD i = 0; i < physicalCount; i++)
    {
        const LIX_RK_PROCESS_ENTRY *pPhys = &Views->Physical[i];
        BOOLEAN found = FALSE;

        if (0 != (pPhys->Source & 0x01))
        {
            viewCountB++;
        }
        if (0 != (pPhys->Source & 0x02))
        {
            viewCountC++;
        }

        for (DWORD j = 0; j < logicalCount; j++)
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
            hiddenCandidates++;

            if (hiddenAlertsThisRound < LIX_RK_CV1_MAX_ALERTS_PER_ROUND)
            {
                IntLixRkHiddenProcessPendingUpdate(pPhys);
                hiddenAlertsThisRound++;
            }
            else
            {
                suppressedCount++;
            }
        }
    }

    //
    // 在 introspection 暖机期, 逻辑视图通常已经比较完整, 而物理视图 (gLixTasks+rq)
    // 仍然严重低估了真实进程数。如果在这种阶段直接对 A \ (B ∪ C) 做差集, 会得到
    // 大量 "仅存在于 tasklist 视图" 的条目, 本质上是“覆盖率不够”, 而非 DKOM 迹象。
    //
    // 为了避免刚 attach 时刷屏, 这里加入一个简单的视图健康检查, 仅在:
    //  - logicalCount 足够大, 且
    //  - physicalCount 达到一定绝对值, 且
    //  - physicalCount / logicalCount 不低于设定阈值
    // 时才启用 CV‑1 DESYNC 告警。
    //
    // 更严格的覆盖率门槛：仅对“线程组 leader (pid==tgid)”做健康度评估与 DESYNC 检测，
    // 避免因线程建模差异导致刷屏。
    DWORD logicalLeaders = 0;
    DWORD physicalLeaders = 0;

    for (DWORD j = 0; j < logicalCount; j++)
    {
        const LIX_RK_PROCESS_ENTRY *pLog = &Views->Logical[j];
        if (0 != pLog->Pid && pLog->Pid == pLog->Tgid)
        {
            logicalLeaders++;
        }
    }

    for (DWORD i = 0; i < physicalCount; i++)
    {
        const LIX_RK_PROCESS_ENTRY *pPhys = &Views->Physical[i];
        if (0 != pPhys->Pid && pPhys->Pid == pPhys->Tgid)
        {
            physicalLeaders++;
        }
    }

    BOOLEAN enableDesyncRule = TRUE;

    if (logicalLeaders >= LIX_RK_CV1_MIN_LOGICAL_FOR_DESYNC)
    {
        if (physicalLeaders < LIX_RK_CV1_MIN_PHYSICAL_FOR_DESYNC ||
            (QWORD)physicalLeaders * LIX_RK_CV1_MIN_PHYS_LOG_RATIO_DEN <
            (QWORD)logicalLeaders  * LIX_RK_CV1_MIN_PHYS_LOG_RATIO_NUM)
        {
            enableDesyncRule = FALSE;
        }
    }

    if (!enableDesyncRule)
    {
        //
        // 暂不触发 "CV‑1 视图不同步" 告警, 等待后续周期中 gLixTasks 视图进一步收敛。
        //
        degradeReason |= rkCvDegradePartialPhysical;

        IntLixRkCvSummarySet(1,
                              0x7,
                              logicalCount,
                              viewCountB,
                              viewCountC,
                              hiddenCandidates,
                              0,
                              suppressedCount,
                              degradeReason);

        return INT_STATUS_SUCCESS;
    }

    // 规则 2: Logical \ Physical – tasklist 中存在, 但在我们的 PID/调度视图中缺失 (加硬上限)。
    for (DWORD j = 0; j < logicalCount; j++)
    {
        const LIX_RK_PROCESS_ENTRY *pLog = &Views->Logical[j];

        // 仅对线程组 leader 做 DESYNC 规则 (pid==tgid)。线程在 /proc/<pid> 目录下可见性不同，
        // 并不适合作为 CV‑1 的健康度/差集依据。
        if (0 == pLog->Pid || pLog->Pid != pLog->Tgid)
        {
            continue;
        }

        BOOLEAN found = FALSE;

        for (DWORD i = 0; i < physicalCount; i++)
        {
            const LIX_RK_PROCESS_ENTRY *pPhys = &Views->Physical[i];

            if (pPhys->TaskGva == pLog->TaskGva)
            {
                found = TRUE;
                break;
            }
        }

        if (!found)
        {
            desyncCandidates++;

            if (desyncAlertsThisRound < LIX_RK_CV1_MAX_ALERTS_PER_ROUND)
            {
                // 连续缺失确认：先进入 pending，只有连续缺失多轮才上报。
                IntLixRkCv1DesyncPendingUpdate(pLog);
                desyncAlertsThisRound++;
            }
            else
            {
                suppressedCount++;
            }
        }
    }

    IntLixRkCvSummarySet(1,
                          0x7,
                          logicalCount,
                          viewCountB,
                          viewCountC,
                          hiddenCandidates,
                          desyncCandidates,
                          suppressedCount,
                          degradeReason);

    return INT_STATUS_SUCCESS;
}

//
// CV‑1b: tasklist vs “理想 /proc 视图”。
//
// 当前阶段, "理想 /proc 视图" 由 IntLixRkBuildProcfsView 构建, 直接基于 init_task
// -> tasks 链表中具有非空 mm 的用户态进程 (Pid>0 && Mm!=NULL)。这等价于“在未被用户
// 态 hook 干扰的情况下, /proc 下应当出现的 PID 列表”。在未来引入基于 getdents/filldir
// detour 的“真实 /proc 视图”后, 可以在不改变接口的前提下替换实现。
//
// 语义:
//  - 视图 A: tasklist 中的用户态进程 (IntLixRkBuildProcessViews::Logical, KernelMode==FALSE);
//  - 视图 B: 理想 /proc 视图中的 PID 集合 (IntLixRkBuildProcfsView);
//  - 差集 A \ B: 在内核 tasklist 中存在, 但“理想 /proc 视图”中缺失的 PID, 视为
//    “/proc 可见性异常候选”。当前实现更偏向验证视图构建流程本身, 因为 A/B 均源自
//    tasklist；在接入真实 /proc 视图后, 该差集将用于捕获 Diamorphine 一类通过
//    getdents 过滤 /proc 的隐藏行为。
//
INTSTATUS
IntLixRkDetectTasklistVsProcfs(
    void
    )
{
    return IntLixRkDetectTasklistVsProcfsScoped(NULL);
}


INTSTATUS
IntLixRkDetectTasklistVsProcfsScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    INTSTATUS status;

    const LIX_RK_PROCFS_VIEW *realView = NULL;
    QWORD realViewTick = 0;
    const BOOLEAN hasRealView = IntLixRkRealProcViewSnapshot(&realView, &realViewTick);

    LIX_RK_PROCESS_VIEWS *procViews = NULL;
    status = IntLixRkBuildProcessViews(&procViews, Scope);
    if (!INT_SUCCESS(status) || NULL == procViews)
    {
        return status;
    }

    LIX_RK_PROCFS_VIEW *procfsIdeal = NULL;
    const LIX_RK_PROCFS_VIEW *procfsView = realView;

    if (!hasRealView)
    {
        status = IntLixRkBuildProcfsView(&procfsIdeal, Scope);
        if (!INT_SUCCESS(status) || NULL == procfsIdeal)
        {
            IntLixRkFreeProcessViews(&procViews);
            return status;
        }

        procfsView = procfsIdeal;
    }

    DWORD viewCountA = 0;
    DWORD viewCountB = (NULL != procfsView) ? procfsView->Count : 0;
    DWORD diffCountAB = 0;
    DWORD diffCountBA = 0;
    DWORD degradeReason = 0;

    if (!hasRealView)
    {
        // Without a “real /proc” snapshot, we can only provide a degraded best-effort view.
        degradeReason |= rkCvDegradePartialPhysical;
    }

    //
    // 为了降低 O(N^2) 查找开销, 如果后续视图规模增大可以改为排序+双指针或 hash。
    // 在当前 LIX_PROCESSES_MAX_COUNT 上限下, 简单双层循环足够。
    //
    for (DWORD j = 0; j < procViews->LogicalCount; j++)
    {
        const LIX_RK_PROCESS_ENTRY *pLog = &procViews->Logical[j];

        // 仅关注用户态进程; 内核线程 (KernelMode==TRUE) 不应出现在 /proc PID 列表中。
        if (pLog->KernelMode || 0 == pLog->Pid)
        {
            continue;
        }

        viewCountA++;

        BOOLEAN found = FALSE;
        for (DWORD i = 0; i < procfsView->Count; i++)
        {
            if (procfsView->Pids[i] == pLog->Pid)
            {
                found = TRUE;
                break;
            }
        }

        if (!found)
        {
            diffCountAB++;
        }
    }

    // Also count B \ A: entries visible in /proc that don't map to a tasklist PID (best-effort).
    if (NULL != procfsView && procfsView->Count != 0)
    {
        for (DWORD i = 0; i < procfsView->Count; i++)
        {
            const DWORD pid = procfsView->Pids[i];
            BOOLEAN found = FALSE;

            for (DWORD j = 0; j < procViews->LogicalCount; j++)
            {
                const LIX_RK_PROCESS_ENTRY *pLog = &procViews->Logical[j];
                if (pLog->KernelMode || 0 == pLog->Pid)
                {
                    continue;
                }

                if (pLog->Pid == pid)
                {
                    found = TRUE;
                    break;
                }
            }

            if (!found)
            {
                diffCountBA++;
            }
        }
    }

    IntLixRkCvSummarySet(5,
                          0x3,
                          viewCountA,
                          viewCountB,
                          0,
                          diffCountBA,
                          diffCountAB,
                          0,
                          degradeReason);

    IntLixRkFreeProcfsView(&procfsIdeal);
    IntLixRkFreeProcessViews(&procViews);

    return INT_STATUS_SUCCESS;
}

//
// CV‑10: LSM hook 视图 – 枚举 security_hook_heads 中所有 hook, 对来自非 kernel
// 模块的回调函数生成行为事件 (rkEventSuspiciousHook)。
//

static void
IntLixRkReportLsmHook(
    _In_opt_ KERNEL_DRIVER *Drv,
    _In_ QWORD HookFn,
    _In_ DWORD HeadIndex,
    _In_opt_z_ const CHAR *LsmName
    )
{
    //
    // 目前仅关注来自非核心内核模块的 LSM hook; 对 vmlinux 自身的 hook 默认为
    // 基线/预期行为, 由 LSM 锚点 (security_hook_heads hash) 负责监控。
    //
    if (NULL == Drv || Drv == gGuest.KernelDriver)
    {
        return;
    }

    if (!IntLixRkShouldReportLsmHookThrottled(HookFn, HeadIndex))
    {
        IntLixRkCvSummaryAddSuppressed(10, 1);
        return;
    }

    const char *drvName = (NULL != Drv->Name && 0 != Drv->NameLength)
                          ? (const char *)Drv->Name
                          : "";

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

    pEvent->EventType = rkEventSuspiciousHook;
    pEvent->Severity  = 75;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-LSM-HOOK",        sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "lsm_hook_registration", sizeof(pEvent->RuleName) - 1);

    // 受害者: 视为 LSM 子系统内部。
    pEvent->Victim.Type = introObjectTypeInternal;

    // 行为来源: 注册 LSM hook 的内核模块。
    pEvent->Originator.Type = introObjectTypeKmModule;
    IntAlertFillLixKmModule(Drv, &pEvent->Originator.Module);

    const char *lsm = (NULL != LsmName) ? LsmName : "";

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CV-10 LSM hook: module='%s' hook_fn=0x%016llx head_index=%u lsm='%s'",
             drvName,
             HookFn,
             (unsigned)HeadIndex,
             lsm);

    // 结构化补充: 用 OldValue 携带 head_index, NewValue 携带 hook_fn。
    pEvent->ChangeSummary.OldValue = (QWORD)HeadIndex;
    pEvent->ChangeSummary.NewValue = HookFn;

    // 结构化附带基线/修改者信息, 便于 daemon 侧按模块聚合。
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    (void)IntLixRkBaselineGetModifierInfoForDriver(Drv, &modId, &trust, NULL);

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    if (NULL != Drv && NULL != Drv->Name)
    {
        strlcpy(pEvent->ModifierName, (const char *)Drv->Name, sizeof(pEvent->ModifierName));
    }
    else
    {
        strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 10, 0x3, HookFn);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/lsm_hook) failed: 0x%08x\n",
                status);
    }
}


INTSTATUS
IntLixRkDetectLsmHooks(
    void
    )
{
    //
    // 仅在 Linux x64 guest 且 CAMI 提供所需偏移时启用 CV‑10。
    //
    DWORD totalHooks = 0;
    DWORD suspiciousHooks = 0;
    DWORD degradeReason = 0;

    if (!gGuest.GuestInitialized || gGuest.OSType != introGuestLinux || !gGuest.Guest64)
    {
        degradeReason |= rkCvDegradeNotSupported;
        IntLixRkCvSummarySet(10, 0x3, 0, 0, 0, 0, 0, 0, degradeReason);
        return INT_STATUS_SUCCESS;
    }

    DWORD sizeHeads      = LIX_FIELD(Ungrouped, SecurityHookHeadsSize);
    DWORD listHeadSize   = LIX_FIELD(Ungrouped, ListHeadSize);
    DWORD offListNext    = LIX_FIELD(Ungrouped, ListHeadNextOffset);
    DWORD offShListList  = LIX_FIELD(Ungrouped, SecurityHookListListOffset);
    DWORD offShListHook  = LIX_FIELD(Ungrouped, SecurityHookListHookOffset);
    DWORD offShListLsm   = LIX_FIELD(Ungrouped, SecurityHookListLsmOffset);

    if (0 == sizeHeads || 0 == listHeadSize ||
        LIX_RK_CAMI_MISSING_DWORD == offListNext || LIX_RK_CAMI_MISSING_DWORD == offShListList ||
        0 == offShListHook)
    {
        // CAMI 未导出必要元数据 – 降级为仅 hash 锚点。
        degradeReason |= rkCvDegradeMissingOffsets;
        IntLixRkCvSummarySet(10, 0x3, 0, 0, 0, 0, 0, 0, degradeReason);
        return INT_STATUS_SUCCESS;
    }

    QWORD headsGva = IntKsymFindByName("security_hook_heads", NULL);
    if (0 == headsGva || !IS_KERNEL_POINTER_LIX(headsGva))
    {
        degradeReason |= rkCvDegradeMissingSymbols;
        IntLixRkCvSummarySet(10, 0x3, 0, 0, 0, 0, 0, 0, degradeReason);
        return INT_STATUS_SUCCESS;
    }

    // 理论上 security_hook_heads 仅由若干 struct list_head 构成。
    DWORD headCount = sizeHeads / listHeadSize;
    const DWORD maxHeads = 256u;
    if (headCount > maxHeads)
    {
        headCount = maxHeads;
    }

    const DWORD maxNodesPerHead = 1024u;

    // Initialize summary before emitting any per-hook events.
    {
        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(10);
        const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
        const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;

        IntLixRkCvSummarySet(10, 0x3, 0, 0, 0, 0, 0, suppressed, priorDegrade | degradeReason);
    }

    for (DWORD idxHead = 0; idxHead < headCount; idxHead++)
    {
        QWORD headGva = headsGva + (QWORD)idxHead * (QWORD)listHeadSize;
        if (!IS_KERNEL_POINTER_LIX(headGva))
        {
            continue;
        }

        QWORD firstNode = 0;
        INTSTATUS status = IntKernVirtMemFetchQword(headGva + offListNext, &firstNode);
        if (!INT_SUCCESS(status) || 0 == firstNode || firstNode == headGva)
        {
            continue;
        }

        QWORD node = firstNode;
        DWORD visited = 0;

        while (0 != node && node != headGva && visited < maxNodesPerHead)
        {
            if (!IS_KERNEL_POINTER_LIX(node))
            {
                break;
            }

            // node 指向 struct security_hook_list.list 成员。
            QWORD shListGva = node - (QWORD)offShListList;

            QWORD hookFn = 0;
            status = IntKernVirtMemFetchQword(shListGva + offShListHook, &hookFn);
            if (!INT_SUCCESS(status) || 0 == hookFn)
            {
                // 即使当前节点解析失败, 仍尝试遍历后续节点。
            }
            else
            {
                // 尝试解析所属 module。
                KERNEL_DRIVER *pDrv = IntDriverFindByAddress(hookFn);

                CHAR lsmName[32] = {0};
                if (0 != offShListLsm)
                {
                    QWORD lsmGva = 0;
                    if (INT_SUCCESS(IntKernVirtMemFetchQword(shListGva + offShListLsm, &lsmGva)) &&
                        IS_KERNEL_POINTER_LIX(lsmGva))
                    {
                        (void)IntKernVirtMemRead(lsmGva,
                                                 sizeof(lsmName) - 1,
                                                 lsmName,
                                                 NULL);
                        lsmName[sizeof(lsmName) - 1] = '\0';
                    }
                }

                if (NULL != pDrv)
                {
                    totalHooks++;

                    if (pDrv != gGuest.KernelDriver)
                    {
                        suspiciousHooks++;

                        // Update summary before reporting so the event carries meaningful counters.
                        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(10);
                        if (NULL != ctx)
                        {
                            ctx->Summary.ViewMask    = 0x3;
                            ctx->Summary.ViewCountA  = totalHooks;
                            ctx->Summary.ViewCountB  = suspiciousHooks;
                            ctx->Summary.DiffCountBA = suspiciousHooks;
                            ctx->SummaryValid = TRUE;
                        }

                        IntLixRkReportLsmHook(pDrv, hookFn, idxHead, lsmName[0] ? lsmName : NULL);
                    }
                }
            }

            QWORD nextNode = 0;
            status = IntKernVirtMemFetchQword(node + offListNext, &nextNode);
            if (!INT_SUCCESS(status))
            {
                break;
            }

            node = nextNode;
            visited++;
        }
    }

    {
        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(10);
        const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
        const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;

        IntLixRkCvSummarySet(10,
                              0x3,
                              totalHooks,
                              suspiciousHooks,
                              0,
                              suspiciousHooks,
                              0,
                              suppressed,
                              priorDegrade | degradeReason);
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

    DWORD diffBA = 0;
    DWORD diffAB = 0;
    DWORD degradeReason = 0;

    // NOTE: The sysfs module_kset (kobject list) view is currently disabled in this tree
    // (see IntLixRkModuleSysfsPopulateView), since it needs extra CAMI offsets that are
    // not plumbed yet. Keep CV-4 as a 2-view cross-check (logical vs physical).
    const DWORD viewMask = 0x3;

    // 启动/异常阶段如果关键视图为空，直接跳过本轮并清空 pending，避免“空视图”叠加误报。
    if (0 == Views->LogicalCount || (0 == Views->PhysicalCount && 0 == Views->SysfsCount))
    {
        LOG("[LIX-RK] CV-4 skipped (empty view): logical=%u physical=%u sysfs=%u\n",
            Views->LogicalCount,
            Views->PhysicalCount,
            Views->SysfsCount);

        IntLixRkPendingResetGeneric(gLixRkPendingHiddenMods,
                                    LIX_RK_MAX_PENDING_HIDDEN_MODS);

        if (0 == Views->LogicalCount)
        {
            degradeReason |= rkCvDegradePartialLogical;
        }
        if (0 == Views->PhysicalCount)
        {
            degradeReason |= rkCvDegradePartialPhysical;
        }

        IntLixRkCvSummarySet(4,
                              viewMask,
                              Views->LogicalCount,
                              Views->PhysicalCount,
                              Views->SysfsCount,
                              0,
                              0,
                              0,
                              degradeReason);
        return INT_STATUS_SUCCESS;
    }

    BOOLEAN scanInProgress = IntLixRkModuleExecScanInProgress();

    // Initialize summary before emitting any per-module events (so evidence has stable view counts).
    {
        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(4);
        const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
        const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;
        DWORD initDegrade = priorDegrade | degradeReason;

        if (scanInProgress)
        {
            initDegrade |= rkCvDegradePartialPhysical;
        }

        IntLixRkCvSummarySet(4,
                              viewMask,
                              Views->LogicalCount,
                              Views->PhysicalCount,
                              Views->SysfsCount,
                              0,
                              0,
                              suppressed,
                              initDegrade);
    }

    // 差集 (B|C)\A: 物理/sysfs 视图有、逻辑视图缺失 -> 隐藏模块候选。
    // 使用 pending 机制做多轮确认，避免瞬时视图抖动造成误报。
    QWORD reportedModuleGvas[1024] = { 0 };
    DWORD reportedCount = 0;

    for (DWORD i = 0; i < Views->PhysicalCount; i++)
    {
        const LIX_RK_MODULE_ENTRY *pPhys = &Views->Physical[i];
        BOOLEAN found = FALSE;

        // exec_scan 等“可执行页扫描”占位条目目前不视为模块本身，仅保留给 CV‑2/ghost 视图使用。
        // 在 CV‑4 中只对拥有有效 ModuleGva 的条目做 hidden_module 检测，避免大量 exec_scan 噪音。
        if (0 == pPhys->ModuleGva)
        {
            continue;
        }

        if (IntLixRkModuleGvaInReportedList(reportedModuleGvas, reportedCount, pPhys->ModuleGva))
        {
            continue;
        }

        found = IntLixRkModuleEntryInArray(Views->Logical, Views->LogicalCount, pPhys);

        if (!found)
        {
            if (reportedCount < ARRAYSIZE(reportedModuleGvas))
            {
                reportedModuleGvas[reportedCount++] = pPhys->ModuleGva;
            }

            diffBA++;
            LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(4);
            if (NULL != ctx)
            {
                ctx->Summary.DiffCountBA = diffBA;
                ctx->SummaryValid = TRUE;
            }
            LOG("[LIX-RK][CV4] report hidden module (B|C)\\A: core=0x%016llx gva=0x%016llx name='%.32s'\n",
                pPhys->CoreBase, pPhys->ModuleGva, pPhys->Name);
            IntLixRkHiddenModulePendingUpdate(pPhys);
        }
    }

    // 补充 sysfs 第三视图: C\A。
    for (DWORD i = 0; i < Views->SysfsCount; i++)
    {
        const LIX_RK_MODULE_ENTRY *pSys = &Views->Sysfs[i];
        BOOLEAN found = FALSE;

        if (0 == pSys->ModuleGva)
        {
            continue;
        }

        if (IntLixRkModuleGvaInReportedList(reportedModuleGvas, reportedCount, pSys->ModuleGva))
        {
            continue;
        }

        found = IntLixRkModuleEntryInArray(Views->Logical, Views->LogicalCount, pSys);

        if (!found)
        {
            if (reportedCount < ARRAYSIZE(reportedModuleGvas))
            {
                reportedModuleGvas[reportedCount++] = pSys->ModuleGva;
            }

            diffBA++;
            LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(4);
            if (NULL != ctx)
            {
                ctx->Summary.DiffCountBA = diffBA;
                ctx->SummaryValid = TRUE;
            }
            LOG("[LIX-RK][CV4] report hidden module (B|C)\\A: core=0x%016llx gva=0x%016llx name='%.32s' kobj='%.32s'\n",
                pSys->CoreBase, pSys->ModuleGva, pSys->Name, pSys->KobjName);
            IntLixRkHiddenModulePendingUpdate(pSys);
        }
    }

    if (scanInProgress)
    {
        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(4);
        const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
        const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;

        degradeReason |= rkCvDegradePartialPhysical;

        IntLixRkCvSummarySet(4,
                              viewMask,
                              Views->LogicalCount,
                              Views->PhysicalCount,
                              Views->SysfsCount,
                              diffBA,
                              0,
                              suppressed,
                              priorDegrade | degradeReason);
        return INT_STATUS_SUCCESS;
    }

    for (DWORD j = 0; j < Views->LogicalCount; j++)
    {
        const LIX_RK_MODULE_ENTRY *pLog = &Views->Logical[j];
        BOOLEAN found = FALSE;

        for (DWORD i = 0; i < Views->PhysicalCount; i++)
        {
            const LIX_RK_MODULE_ENTRY *pPhys = &Views->Physical[i];

            if (pPhys->CoreBase == pLog->CoreBase || pPhys->ModuleGva == pLog->ModuleGva)
            {
                found = TRUE;
                break;
            }
        }

        if (!found)
        {
            for (DWORD i = 0; i < Views->SysfsCount; i++)
            {
                const LIX_RK_MODULE_ENTRY *pSys = &Views->Sysfs[i];

                if (pSys->CoreBase == pLog->CoreBase || pSys->ModuleGva == pLog->ModuleGva)
                {
                    found = TRUE;
                    break;
                }
            }
        }

        if (!found)
        {
            diffAB++;
            LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(4);
            if (NULL != ctx)
            {
                ctx->Summary.DiffCountAB = diffAB;
                ctx->SummaryValid = TRUE;
            }
            IntLixRkReportModuleLogicalOnly(pLog);
        }
    }

    {
        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(4);
        const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
        const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;

        IntLixRkCvSummarySet(4,
                              viewMask,
                              Views->LogicalCount,
                              Views->PhysicalCount,
                              Views->SysfsCount,
                              diffBA,
                              diffAB,
                              suppressed,
                              priorDegrade | degradeReason);
    }

    return INT_STATUS_SUCCESS;
}

//
// CV‑4 cold-start physical fixup:
//  - 目标：在 HVMI 启动前模块已被 DKOM 隐藏（从 modules 链表摘除）时，
//          通过扫描模块映射区恢复其 struct module，从而补全物理视图。
//  - 注意：这不是 CV‑2 的“匿名 exec 页”检测；这里要求解析出 struct module，
//          以便拿到 name/core_size 等信息并稳定进入 CV‑4 物理视图。
//

typedef struct _LIX_RK_COLD_MOD_SCAN_CTX
{
    DWORD KnownCount;
    struct
    {
        QWORD ModuleGva;
        QWORD CoreBase;
    } Known[256];

    DWORD AddedCount;
    DWORD PagesScanned;
    DWORD CandidatesChecked;
    DWORD CandidatesMatched;

    DWORD MaxPagesToScan;
} LIX_RK_COLD_MOD_SCAN_CTX;

static LIX_RK_COLD_MOD_SCAN_CTX *gLixRkColdModScanCtx = NULL;
static BOOLEAN gLixRkColdModScanDone = FALSE;

static BOOLEAN
IntLixRkColdIsKnownModule(
    _In_ const LIX_RK_COLD_MOD_SCAN_CTX *Ctx,
    _In_ QWORD ModuleGva,
    _In_ QWORD CoreBase
    )
{
    if (NULL == Ctx)
    {
        return FALSE;
    }

    for (DWORD i = 0; i < Ctx->KnownCount; i++)
    {
        if (Ctx->Known[i].ModuleGva == ModuleGva || Ctx->Known[i].CoreBase == CoreBase)
        {
            return TRUE;
        }
    }

    return FALSE;
}

static INTSTATUS
IntLixRkColdCollectKnownModuleCb(
    _In_ QWORD Node,
    _In_ QWORD Aux
    )
{
    LIX_RK_COLD_MOD_SCAN_CTX *ctx = (LIX_RK_COLD_MOD_SCAN_CTX *)(uintptr_t)Aux;

    if (NULL == ctx || ctx->KnownCount >= ARRAYSIZE(ctx->Known))
    {
        return INT_STATUS_SUCCESS;
    }

    const QWORD moduleGva = Node;    // struct module GVA
    if (!IS_KERNEL_POINTER_LIX(moduleGva))
    {
        return INT_STATUS_SUCCESS;
    }

    QWORD coreBase = 0;

    if (!LIX_FIELD(Info, HasModuleLayout))
    {
        (void)IntKernVirtMemFetchQword(moduleGva + LIX_FIELD(Module, ModuleCore), &coreBase);
    }
    else
    {
        (void)IntKernVirtMemFetchQword(moduleGva + LIX_FIELD(Module, CoreLayout), &coreBase);
    }

    ctx->Known[ctx->KnownCount].ModuleGva = moduleGva;
    ctx->Known[ctx->KnownCount].CoreBase = coreBase;
    ctx->KnownCount++;

    return INT_STATUS_SUCCESS;
}

static BOOLEAN
IntLixRkColdValidateModuleCandidateFast(
    _In_reads_bytes_(PageSize) const BYTE *Page,
    _In_ DWORD PageSize,
    _In_ DWORD CandOffset,
    _Out_ QWORD *ModuleGva,
    _Out_ QWORD *CoreBase,
    _Out_ DWORD *CoreSize,
    _Out_writes_(LIX_MODULE_NAME_LEN) CHAR *Name
    )
{
    if (NULL == Page || 0 == PageSize || NULL == ModuleGva || NULL == CoreBase || NULL == CoreSize || NULL == Name)
    {
        return FALSE;
    }

    const QWORD offState = LIX_FIELD(Module, State);
    const QWORD offName  = LIX_FIELD(Module, Name);

    const QWORD offCoreBase = !LIX_FIELD(Info, HasModuleLayout)
                              ? LIX_FIELD(Module, ModuleCore)
                              : LIX_FIELD(Module, CoreLayout);
    const QWORD offCoreSize = !LIX_FIELD(Info, HasModuleLayout)
                              ? LIX_FIELD(Module, CoreSize)
                              : (LIX_FIELD(Module, CoreLayout) + 0x08);
    const QWORD offTextSize = !LIX_FIELD(Info, HasModuleLayout)
                              ? LIX_FIELD(Module, CoreTextSize)
                              : (LIX_FIELD(Module, CoreLayout) + 0x0c);

    // Minimal bounds: keep all reads inside the mapped page (avoid nested MAX shadowing).
    QWORD maxOff = offState + 4;
    if (offCoreBase + 8 > maxOff) maxOff = offCoreBase + 8;
    if (offCoreSize + 4 > maxOff) maxOff = offCoreSize + 4;
    if (offName + LIX_MODULE_NAME_LEN > maxOff) maxOff = offName + LIX_MODULE_NAME_LEN;
    if ((QWORD)CandOffset + maxOff > (QWORD)PageSize)
    {
        return FALSE;
    }

    DWORD state = 0;
    memcpy(&state, Page + CandOffset + offState, sizeof(state));

    // enum module_state: LIVE/COMING/GOING/UNFORMED (0..3)
    if (state > 3)
    {
        return FALSE;
    }

    QWORD coreBase = 0;
    memcpy(&coreBase, Page + CandOffset + offCoreBase, sizeof(coreBase));
    if (!IN_RANGE(coreBase, LIX_MODULE_MAP_START, LIX_MODULE_MAP_END))
    {
        return FALSE;
    }

    // module core base should be page-aligned.
    if (0 != (coreBase & PAGE_OFFSET))
    {
        return FALSE;
    }

    DWORD coreSize = 0;
    memcpy(&coreSize, Page + CandOffset + offCoreSize, sizeof(coreSize));
    if (0 == coreSize)
    {
        return FALSE;
    }

    // Conservative sanity cap: real modules won't be hundreds of MB.
    if (coreSize > (128u * 1024u * 1024u))
    {
        return FALSE;
    }

    const QWORD coreEnd = coreBase + (QWORD)coreSize;
    if (coreEnd <= coreBase || coreEnd > (LIX_MODULE_MAP_END + 1))
    {
        return FALSE;
    }

    DWORD textSize = 0;
    memcpy(&textSize, Page + CandOffset + offTextSize, sizeof(textSize));
    if (0 == textSize || textSize > coreSize)
    {
        return FALSE;
    }

    memzero(Name, LIX_MODULE_NAME_LEN);
    memcpy(Name, Page + CandOffset + offName, LIX_MODULE_NAME_LEN - 1);
    Name[LIX_MODULE_NAME_LEN - 1] = '\0';

    size_t nameLen = strnlen(Name, LIX_MODULE_NAME_LEN);
    if (0 == nameLen || nameLen >= LIX_MODULE_NAME_LEN)
    {
        return FALSE;
    }

    for (size_t i = 0; i < nameLen; i++)
    {
        if (Name[i] < ' ' || Name[i] > 'z')
        {
            return FALSE;
        }
    }

    // The candidate must be within module mapping space, and struct module must be at/after core base.
    // NOTE: moduleGva is filled by the caller using the candidate address.
    *CoreBase = coreBase;
    *CoreSize = coreSize;

    return TRUE;
}

static BOOLEAN
IntLixRkColdValidateModuleKobjName(
    _In_ QWORD ModuleGva,
    _In_z_ const CHAR *ModuleName
    )
{
    if (0 == ModuleGva || NULL == ModuleName || 0 == ModuleName[0])
    {
        return FALSE;
    }

    const QWORD mkobjOffset = LIX_FIELD(Module, Mkobj);
    if (0 == mkobjOffset)
    {
        return FALSE;
    }

    const QWORD kobj = ModuleGva + mkobjOffset + LIX_FIELD(ModuleKobject, Kobj);
    QWORD namePtr = 0;
    if (!INT_SUCCESS(IntKernVirtMemFetchQword(kobj + LIX_FIELD(Kobject, Name), &namePtr)) ||
        !IS_KERNEL_POINTER_LIX(namePtr))
    {
        return FALSE;
    }

    CHAR kobjName[32] = {0};
    if (!INT_SUCCESS(IntKernVirtMemRead(namePtr, sizeof(kobjName) - 1, kobjName, NULL)))
    {
        return FALSE;
    }
    kobjName[sizeof(kobjName) - 1] = '\0';

    return 0 == strncmp(kobjName, ModuleName, sizeof(kobjName));
}

static INTSTATUS
IntLixRkColdScanModuleMapVaCallback(
    _In_ QWORD Cr3,
    _In_ QWORD VirtualAddress,
    _In_ QWORD Entry,
    _In_ QWORD PageSize
    )
{
    UNREFERENCED_PARAMETER(Cr3);

    LIX_RK_COLD_MOD_SCAN_CTX *ctx = gLixRkColdModScanCtx;
    if (NULL == ctx)
    {
        return INT_STATUS_SUCCESS;
    }

    // Hard stop: keep the scan bounded even if the module mapping is huge.
    if (ctx->PagesScanned >= ctx->MaxPagesToScan || ctx->AddedCount >= 32u)
    {
        return INT_STATUS_SUCCESS;
    }

    // Only consider module mapping space.
    const QWORD pageStart = VirtualAddress & PAGE_MASK;
    if (pageStart < LIX_MODULE_MAP_START || pageStart > LIX_MODULE_MAP_END)
    {
        return INT_STATUS_SUCCESS;
    }

    // Only kernel pages.
    if (Entry & PT_US)
    {
        return INT_STATUS_SUCCESS;
    }

    // Prefer scanning non-executable pages (module data); this keeps the scan cheaper and reduces false positives.
    // NOTE: Do not enforce NX here. On kernels without strict module RWX, module data pages may still be executable,
    // which would cause pre-attach hidden modules to be missed.

    // Only scan the first 4K even if the mapping uses a large page.
    const DWORD scanSize = (DWORD)MIN(PageSize, PAGE_SIZE);

    BYTE *pPage = NULL;
    INTSTATUS status = IntVirtMemMap(pageStart, scanSize, gGuest.Mm.SystemCr3, 0, &pPage);
    if (!INT_SUCCESS(status))
    {
        return INT_STATUS_SUCCESS;
    }

    ctx->PagesScanned++;

    // Coarse scan step; struct module is typically aligned.
    const DWORD step = 0x10;
    for (DWORD off = 0; off + step < scanSize; off += step)
    {
        ctx->CandidatesChecked++;

        QWORD moduleGva = pageStart + off;
        QWORD coreBase  = 0;
        DWORD coreSize  = 0;
        CHAR  name[LIX_MODULE_NAME_LEN] = {0};

        if (!IntLixRkColdValidateModuleCandidateFast(pPage, scanSize, off, &moduleGva, &coreBase, &coreSize, name))
        {
            continue;
        }

        // module struct should reside after its core base (see IntLixDrvValidate logic).
        if (coreBase > moduleGva)
        {
            continue;
        }

        // module struct should also be inside the module core layout.
        const QWORD coreEnd = coreBase + (QWORD)coreSize;
        if (coreEnd <= coreBase || moduleGva >= coreEnd)
        {
            continue;
        }

        // Skip known/visible modules (already in the guest modules list).
        if (IntLixRkColdIsKnownModule(ctx, moduleGva, coreBase))
        {
            continue;
        }

        // Extra validation using sysfs kobject name (best-effort; if it fails, still keep the candidate).
        // This reduces the risk of false positives while still allowing rootkits that also break sysfs
        // to be detected via CV‑2 ghost code.
        const BOOLEAN kobjOk = IntLixRkColdValidateModuleKobjName(moduleGva, name);

        ctx->CandidatesMatched++;

        LOG("[LIX-RK][CV4] coldscan module candidate: module=0x%016llx name='%.32s' core=0x%016llx size=0x%x kobj=%u\n",
            moduleGva, name, coreBase, coreSize, kobjOk ? 1u : 0u);

        // Add to the independent physical module view. This will be merged into CV‑4 physical view.
        IntLixRkModulePhysAddOrUpdate(moduleGva, coreBase, coreSize, name);
        ctx->AddedCount++;
    }

    IntVirtMemUnmap(&pPage);

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkColdStartModulePhysicalFixup(
    void
    )
{
    if (gLixRkColdModScanDone)
    {
        return INT_STATUS_NOT_NEEDED_HINT;
    }

    if (!gGuest.GuestInitialized || gGuest.OSType != introGuestLinux)
    {
        return INT_STATUS_NOT_NEEDED_HINT;
    }

    // Do not attempt the scan before SystemCr3 is resolved to a page-aligned physical address.
    if (0 == gGuest.Mm.SystemCr3 || (gGuest.Mm.SystemCr3 & PAGE_OFFSET) != 0)
    {
        return INT_STATUS_NOT_INITIALIZED_HINT;
    }

    LIX_RK_COLD_MOD_SCAN_CTX ctx;
    memzero(&ctx, sizeof(ctx));
    ctx.MaxPagesToScan = 16384u;

    // Collect the current logical module list so we can skip visible modules.
    (void)IntLixDrvIterateList(IntLixRkColdCollectKnownModuleCb, (QWORD)(uintptr_t)&ctx);

    LOG("[LIX-RK][CV4] coldscan start: known_modules=%u max_pages=%u\n",
        ctx.KnownCount, ctx.MaxPagesToScan);

    gLixRkColdModScanCtx = &ctx;
    (void)IntIterateVirtualAddressSpace(gGuest.Mm.SystemCr3, IntLixRkColdScanModuleMapVaCallback);
    gLixRkColdModScanCtx = NULL;

    LOG("[LIX-RK][CV4] coldscan done: pages=%u checked=%u matched=%u added=%u\n",
        ctx.PagesScanned, ctx.CandidatesChecked, ctx.CandidatesMatched, ctx.AddedCount);

    gLixRkColdModScanDone = TRUE;

    return INT_STATUS_SUCCESS;
}


//
// CV‑2: 内核布局 (kernel text + modules) vs 页表交叉视图:
//  - 视图 K1: 内核代码布局视图 – gLixGuest->Layout.CodeStart/CodeEnd + 已知模块 BaseVa/Size;
//  - 视图 K2: 页表视图 – SystemCr3 下所有“可执行且内核态”的页面;
//  - 差集 K2 \ K1: 不属于任何已知 text/module 的可执行内核页, 视为 kernel ghost code 候选。
//

static void
IntLixRkResetExecRegions(
    void
    )
{
    gLixRkExecRegionCount = 0;
    memzero(gLixRkExecRegions, sizeof(gLixRkExecRegions));
}


static void
IntLixRkAddExecRegion(
    _In_ QWORD Start,
    _In_ QWORD End
    )
{
    if (Start >= End)
    {
        return;
    }

    // 页对齐到 [Start, End) 区间。
    Start &= PAGE_MASK;
    End = (End + PAGE_SIZE - 1) & PAGE_MASK;

    if (Start >= End)
    {
        return;
    }

    if (gLixRkExecRegionCount >= LIX_RK_MAX_EXEC_REGIONS)
    {
        return;
    }

    LIX_RK_EXEC_REGION *r = &gLixRkExecRegions[gLixRkExecRegionCount++];
    r->Start = Start;
    r->End   = End;
}


static INTSTATUS
IntLixRkCollectDriverExecRegion(
    _In_ QWORD Node,
    _In_ QWORD Aux
    )
{
    UNREFERENCED_PARAMETER(Aux);

    KERNEL_DRIVER *pDrv = (KERNEL_DRIVER *)Node;

    if (NULL == pDrv)
    {
        return INT_STATUS_SUCCESS;
    }

    if (IS_KERNEL_POINTER_LIX(pDrv->BaseVa) && pDrv->Size > 0)
    {
        IntLixRkAddExecRegion(pDrv->BaseVa, pDrv->BaseVa + pDrv->Size);
    }

    return INT_STATUS_SUCCESS;
}

static INTSTATUS
IntLixRkCollectGuestModuleExecRegion(
    _In_ QWORD Node,
    _In_ QWORD Aux
    )
{
    UNREFERENCED_PARAMETER(Aux);

    const QWORD moduleGva = Node;    // struct module GVA.
    if (!IS_KERNEL_POINTER_LIX(moduleGva))
    {
        return INT_STATUS_SUCCESS;
    }

    QWORD moduleBase = 0;
    DWORD coreSize   = 0;
    INTSTATUS status;

    if (!LIX_FIELD(Info, HasModuleLayout))
    {
        status = IntKernVirtMemFetchQword(moduleGva + LIX_FIELD(Module, ModuleCore), &moduleBase);
        if (!INT_SUCCESS(status))
        {
            return INT_STATUS_SUCCESS;
        }

        status = IntKernVirtMemFetchDword(moduleGva + LIX_FIELD(Module, CoreSize), &coreSize);
        if (!INT_SUCCESS(status))
        {
            return INT_STATUS_SUCCESS;
        }
    }
    else
    {
        status = IntKernVirtMemFetchQword(moduleGva + LIX_FIELD(Module, CoreLayout), &moduleBase);
        if (!INT_SUCCESS(status))
        {
            return INT_STATUS_SUCCESS;
        }

        status = IntKernVirtMemFetchDword(moduleGva + LIX_FIELD(Module, CoreLayout) + 0x08, &coreSize);
        if (!INT_SUCCESS(status))
        {
            return INT_STATUS_SUCCESS;
        }
    }

    if (IS_KERNEL_POINTER_LIX(moduleBase) && coreSize > 0)
    {
        IntLixRkAddExecRegion(moduleBase, moduleBase + coreSize);
    }

    return INT_STATUS_SUCCESS;
}


static void
IntLixRkBuildKernelExecRegions(
    void
    )
{
    IntLixRkResetExecRegions();

    //
    // 1) 内核主体 text 区间。
    //
    if (IS_KERNEL_POINTER_LIX(gLixGuest->Layout.CodeStart) &&
        gLixGuest->Layout.CodeEnd > gLixGuest->Layout.CodeStart)
    {
        IntLixRkAddExecRegion(gLixGuest->Layout.CodeStart,
                              gLixGuest->Layout.CodeEnd);
    }

    //
    // 2) Guest 可见模块 (struct module list) 的代码区间。
    //    这样即使在 gKernelDrivers 还未收敛/尚为空的早期阶段，也能把“正常模块”
    //    排除出 ghost code 候选集合，避免 cap 被噪音消耗，导致漏报 pre-attach
    //    hidden module（例如 diamorphine）。
    //
    (void)IntLixDrvIterateList(IntLixRkCollectGuestModuleExecRegion, 0);

    //
    // 3) Introcore 内部模块列表 (gKernelDrivers) 的代码区间。
    //    该视图包含 detour 跟踪到的动态模块变化，作为 guest modules list 的补充。
    //
    (void)IntDriverIterateDrivers(IntLixRkCollectDriverExecRegion, 0);
}


static INTSTATUS
IntLixRkKernelVaCallback(
    _In_ QWORD Cr3,
    _In_ QWORD VirtualAddress,
    _In_ QWORD Entry,
    _In_ QWORD PageSize
    )
{
    UNREFERENCED_PARAMETER(Cr3);

    // 只关心内核地址空间。
    if (!IS_KERNEL_POINTER_LIX(VirtualAddress))
    {
        return INT_STATUS_SUCCESS;
    }

    // 只关心内核态可执行页: 非用户页且 NX 未置位。
    if (Entry & PT_US)
    {
        return INT_STATUS_SUCCESS;
    }

    if (Entry & PT_XD)
    {
        return INT_STATUS_SUCCESS;
    }

    QWORD pageStart = VirtualAddress & PAGE_MASK;
    QWORD pageEnd   = pageStart + PageSize;

    // CV‑2 当前聚焦 module mapping space，避免 direct-map 等区域的偶发 NX 异常刷屏。
    if (pageStart < LIX_MODULE_MAP_START || pageStart > LIX_MODULE_MAP_END)
    {
        return INT_STATUS_SUCCESS;
    }

    // 若该页完全落在任一已知 exec 区间内, 则视为“合法” kernel text/module。
    for (DWORD i = 0; i < gLixRkExecRegionCount; i++)
    {
        const LIX_RK_EXEC_REGION *r = &gLixRkExecRegions[i];

        if (pageStart >= r->Start && pageEnd <= r->End)
        {
            return INT_STATUS_SUCCESS;
        }
    }

    if (gLixRkGhostKernelAlertsThisRound >= LIX_RK_GHOST_MAX_KERNEL_ALERTS_PER_ROUND)
    {
        gLixRkGhostKernelSuppressedThisRound++;
        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(2);
        if (NULL != ctx)
        {
            ctx->Summary.SuppressedCount = gLixRkGhostKernelSuppressedThisRound;
            ctx->SummaryValid = TRUE;
        }
        return INT_STATUS_SUCCESS;
    }

    // De-duplicate by coarse bucket so early dense areas don't starve later detections.
    const QWORD bucketBase = pageStart & ~(LIX_RK_GHOST_BUCKET_SIZE_BYTES - 1ULL);
    for (DWORD i = 0; i < gLixRkGhostKernelAlertsThisRound; i++)
    {
        if (gLixRkGhostKernelReportedBuckets[i] == bucketBase)
        {
            gLixRkGhostKernelSuppressedThisRound++;
            LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(2);
            if (NULL != ctx)
            {
                ctx->Summary.SuppressedCount = gLixRkGhostKernelSuppressedThisRound;
                ctx->SummaryValid = TRUE;
            }
            return INT_STATUS_SUCCESS;
        }
    }

    VA_TRANSLATION tr = { 0 };

    tr.VirtualAddress  = pageStart;
    tr.PhysicalAddress = Entry & PHYS_PAGE_MASK;
    tr.Flags           = Entry;
    tr.PageSize        = PageSize;
    tr.IsExecutable    = TRUE;
    tr.IsUser          = FALSE;

    // Keep the per-run summary up to date so the emitted ghost event carries useful counts.
    LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(2);
    if (NULL != ctx)
    {
        ctx->Summary.ViewMask        = 0x3;
        ctx->Summary.ViewCountA      = gLixRkExecRegionCount;
        ctx->Summary.DiffCountBA     = gLixRkGhostKernelAlertsThisRound + 1;
        ctx->Summary.SuppressedCount = gLixRkGhostKernelSuppressedThisRound;
        ctx->SummaryValid = TRUE;
    }

    IntLixRkReportGhostCode(NULL, pageStart, &tr, pageStart, pageEnd, 0);

    gLixRkGhostKernelReportedBuckets[gLixRkGhostKernelAlertsThisRound] = bucketBase;
    gLixRkGhostKernelAlertsThisRound++;

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkDetectVmaPtCrossView(
    void
    )
{
    return IntLixRkDetectVmaPtCrossViewScoped(NULL);
}


static INTSTATUS
IntLixRkDetectVmaPtCrossViewRange(
    _In_ QWORD Start,
    _In_ QWORD End
    )
{
    if (End <= Start)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    // Align to pages; End is treated as exclusive.
    QWORD cur = Start & PAGE_MASK;
    QWORD end = (End + (PAGE_SIZE - 1)) & PAGE_MASK;

    // Sanity bound: prevent accidental huge scans due to bad inputs.
    const QWORD maxRange = 256ull * 1024ull * 1024ull; // 256MB
    if (end - cur > maxRange)
    {
        end = cur + maxRange;
    }

    while (cur < end)
    {
        VA_TRANSLATION tr = { 0 };
        INTSTATUS status = IntTranslateVirtualAddressEx(cur, gGuest.Mm.SystemCr3, TRFLG_NONE, &tr);
        if (!INT_SUCCESS(status))
        {
            cur += PAGE_SIZE;
            continue;
        }

        QWORD pageSize = tr.PageSize;
        if (0 == pageSize)
        {
            pageSize = PAGE_SIZE;
        }

        // Run the same per-page rule as the full address-space walker.
        (void)IntLixRkKernelVaCallback(gGuest.Mm.SystemCr3, cur, tr.Flags, pageSize);

        // Skip the whole mapped page size to reduce translations on large pages.
        if (pageSize < PAGE_SIZE)
        {
            pageSize = PAGE_SIZE;
        }

        QWORD next = (cur & ~(pageSize - 1)) + pageSize;
        if (next <= cur)
        {
            // Should never happen; avoid infinite loops.
            next = cur + PAGE_SIZE;
        }
        cur = next;
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkDetectVmaPtCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    //
    // CV‑2 内核版: 构建内核 text+module 的“布局视图”, 然后在 SystemCr3 下遍历整个
    // 虚拟地址空间, 对每一个“可执行且内核态”的页检查其是否落在合法 exec 区间内。
    // 若不在, 则视为 kernel ghost code 候选。
    //
    if (!gGuest.GuestInitialized)
    {
        IntLixRkCvSummarySet(2, 0x3, 0, 0, 0, 0, 0, 0, rkCvDegradeWarmup);
        return INT_STATUS_SUCCESS;
    }

    INTSTATUS st = INT_STATUS_SUCCESS;

    const QWORD prevScopedModifierId = gLixRkGhostScopedModifierId;
    gLixRkGhostScopedModifierId = (!IntLixRkScopeIsEmpty(Scope) ? Scope->ModifierId : 0);

    IntLixRkBuildKernelExecRegions();
    gLixRkGhostKernelAlertsThisRound = 0;
    gLixRkGhostKernelSuppressedThisRound = 0;
    memzero(gLixRkGhostKernelReportedBuckets, sizeof(gLixRkGhostKernelReportedBuckets));

    // Initialize the summary before scanning so early ghost alerts carry view/diff counts.
    IntLixRkCvSummarySet(2,
                          0x3,
                          gLixRkExecRegionCount,
                          0,
                          0,
                          0,
                          0,
                          0,
                          0);

    if (!IntLixRkScopeIsEmpty(Scope) && Scope->Type == lixRkScopeKernelVaRange)
    {
        const QWORD start = Scope->KernelVa.Start;
        const QWORD end = Scope->KernelVa.End;

        if (IS_KERNEL_POINTER_LIX(start) && IS_KERNEL_POINTER_LIX(end) && end > start)
        {
            st = IntLixRkDetectVmaPtCrossViewRange(start, end);
            goto ghost_done;
        }
    }

    st = IntIterateVirtualAddressSpace(gGuest.Mm.SystemCr3,
                                       IntLixRkKernelVaCallback);

ghost_done:
    gLixRkGhostScopedModifierId = prevScopedModifierId;

    IntLixRkCvSummarySet(2,
                          0x3,
                          gLixRkExecRegionCount,
                          0,
                          0,
                          gLixRkGhostKernelAlertsThisRound,
                          0,
                          gLixRkGhostKernelSuppressedThisRound,
                          0);
    return st;
}


//
// CV‑3: 凭据 / 安全上下文交叉视图 (CAMI 驱动版)
//
// 新语义:
//  - 不再依赖 lixcred/LIX_CREDS/refcount, 而是直接通过 CAMI 提供的偏移从 task_struct
//    读取当前 cred 指针, 再从 struct cred 读取 Uid/Euid/Fsuid/Suid 等字段;
//  - 在一次扫描中, 记录每个 cred GVA 首次出现的 task (Pid/TaskGva/是否 root 凭据),
//    若同一 cred GVA 被不同 Pid 的多个 task 共享, 且该 cred 描述的是 root 凭据
//    (uid/euid/fsuid/suid 之一为 0), 则视为“高风险凭据共享”候选;
//  - 为避免重复刷屏, 按 cred GVA 维度通过 IntLixRkShouldReportCredShareThrottled
//    做简单节流 (同一 cred 最多每 LIX_RK_CRED_SHARE_THROTTLE_SEC 秒上报一次)。
//

typedef struct _LIX_RK_CV3_SEEN_CRED_ENTRY
{
    QWORD   CredGva;
    QWORD   FirstTaskGva;
    DWORD   FirstPid;
    BOOLEAN FirstRoot;
    BOOLEAN Reported;   // per-scan: avoid N^2 spam for the same cred
    BOOLEAN Valid;
} LIX_RK_CV3_SEEN_CRED_ENTRY;

#define LIX_RK_CV3_MAX_SEEN_CREDS   256u

// 单轮 CV‑3 扫描使用的内存缓存: 记录每个 cred GVA 首次出现的位置。
static LIX_RK_CV3_SEEN_CRED_ENTRY gLixRkCv3SeenCreds[LIX_RK_CV3_MAX_SEEN_CREDS];
static BOOLEAN gLixRkCv3ScanActive = FALSE;   // used by paged scan
static DWORD gLixRkCv3TasksScanned = 0;
static DWORD gLixRkCv3DistinctCreds = 0;
static DWORD gLixRkCv3SharedRootCreds = 0;

static INTSTATUS
IntLixRkCredCrossViewTaskCallback(
    _In_ LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return INT_STATUS_SUCCESS;
    }

    // 仅关注用户态进程; 内核线程或 pid 0 (idle) 排除在 CV‑3 之外。
    if (Task->KernelMode || 0 == Task->Pid)
    {
        return INT_STATUS_SUCCESS;
    }

    // 忽略同一进程的线程 (pid!=tgid / IsThread)，避免线程池/多线程服务导致的刷屏。
    if (Task->IsThread || Task->Pid != Task->Tgid)
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 1) 从 task_struct 读取当前 cred 指针。
    //
    INTSTATUS status;
    QWORD credGva = 0;

    status = IntKernVirtMemFetchQword(Task->Gva + LIX_FIELD(TaskStruct, Cred), &credGva);
    if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(credGva))
    {
        return INT_STATUS_SUCCESS;
    }

    gLixRkCv3TasksScanned++;

    //
    // 2) 读取基本 UID 信息, 用于判断该 cred 是否具有 root 权限。
    //
    DWORD uid = (DWORD)-1, euid = (DWORD)-1, fsuid = (DWORD)-1, suid = (DWORD)-1;

    (void)IntKernVirtMemFetchDword(credGva + LIX_FIELD(Cred, Uid),   &uid);
    (void)IntKernVirtMemFetchDword(credGva + LIX_FIELD(Cred, Euid),  &euid);
    (void)IntKernVirtMemFetchDword(credGva + LIX_FIELD(Cred, Fsuid), &fsuid);
    (void)IntKernVirtMemFetchDword(credGva + LIX_FIELD(Cred, Suid),  &suid);

    BOOLEAN isRootCred = (0 == uid) || (0 == euid) || (0 == fsuid) || (0 == suid);

    //
    // 3) 在本轮扫描的缓存中查找/记录该 cred。首次出现时只记录; 后续再次出现,
    //    若 PID 不同且属于 root 凭据, 则视为可疑共享。
    //
    DWORD freeIndex = (DWORD)-1;

    for (DWORD i = 0; i < LIX_RK_CV3_MAX_SEEN_CREDS; i++)
    {
        LIX_RK_CV3_SEEN_CRED_ENTRY *se = &gLixRkCv3SeenCreds[i];

        if (!se->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (se->CredGva == credGva)
        {
            // 同一 cred 再次出现; 若 PID 相同, 只是同一进程重复回调, 忽略。
            if (se->FirstPid == Task->Pid)
            {
                return INT_STATUS_SUCCESS;
            }

            // 若该 cred 不具备 root 属性, 则不认为是高风险共享。
            if (!se->FirstRoot && !isRootCred)
            {
                return INT_STATUS_SUCCESS;
            }

            // 每轮扫描对同一 cred 只上报一次，避免对同一 cred 与多个 PID 组合刷屏。
            if (!se->Reported)
            {
                gLixRkCv3SharedRootCreds++;

                LIX_RK_CRED_PENDING_PAYLOAD payload;
                memzero(&payload, sizeof(payload));
                payload.CredGva       = credGva;
                payload.FirstTaskGva  = se->FirstTaskGva;
                payload.FirstPid      = se->FirstPid;
                payload.SecondTaskGva = Task->Gva;
                payload.SecondPid     = Task->Pid;
                payload.RootCred      = se->FirstRoot || isRootCred;

                IntLixRkReportCredShare(&payload);
                se->Reported = TRUE;
            }

            return INT_STATUS_SUCCESS;
        }
    }

    // 尚无记录: 若有空槽, 记录首个持有该 cred 的 task 信息。
    if ((DWORD)-1 != freeIndex)
    {
        LIX_RK_CV3_SEEN_CRED_ENTRY *se = &gLixRkCv3SeenCreds[freeIndex];

        se->Valid        = TRUE;
        se->CredGva      = credGva;
        se->FirstTaskGva = Task->Gva;
        se->FirstPid     = Task->Pid;
        se->FirstRoot    = isRootCred;
        se->Reported     = FALSE;

        gLixRkCv3DistinctCreds++;
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkDetectCredCrossView(
    void
    )
{
    // Single-pass scan: reset per-scan cache.
    memzero(gLixRkCv3SeenCreds, sizeof(gLixRkCv3SeenCreds));
    gLixRkCv3TasksScanned = 0;
    gLixRkCv3DistinctCreds = 0;
    gLixRkCv3SharedRootCreds = 0;

    INTSTATUS status = IntLixTaskIterateTasks(IntLixRkCredCrossViewTaskCallback);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] IntLixTaskIterateTasks for CV-3 cred cross-view failed: 0x%08x\n",
                status);
    }

    {
        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(3);
        const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
        const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;

        IntLixRkCvSummarySet(3,
                              0x3,
                              gLixRkCv3TasksScanned,
                              gLixRkCv3DistinctCreds,
                              0,
                              gLixRkCv3SharedRootCreds,
                              0,
                              suppressed,
                              priorDegrade);
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkDetectCredCrossViewPaged(
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed
    )
{
    // Paged scan: reset cache when starting a new full scan.
    if (!gLixRkCv3ScanActive || NULL == Cursor || NULL == Cursor->Next)
    {
        memzero(gLixRkCv3SeenCreds, sizeof(gLixRkCv3SeenCreds));
        gLixRkCv3TasksScanned = 0;
        gLixRkCv3DistinctCreds = 0;
        gLixRkCv3SharedRootCreds = 0;
        gLixRkCv3ScanActive = TRUE;
    }

    BOOLEAN done = FALSE;
    INTSTATUS status = IntLixTaskIterateTasksPaged(IntLixRkCredCrossViewTaskCallback,
                                                   MaxTasks,
                                                   Cursor,
                                                   &done);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] IntLixTaskIterateTasksPaged for CV-3 cred cross-view failed: 0x%08x\n",
                status);
    }

    if (NULL != Completed)
    {
        *Completed = done;
    }

    if (done)
    {
        gLixRkCv3ScanActive = FALSE;

        LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(3);
        const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
        const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;

        IntLixRkCvSummarySet(3,
                              0x3,
                              gLixRkCv3TasksScanned,
                              gLixRkCv3DistinctCreds,
                              0,
                              gLixRkCv3SharedRootCreds,
                              0,
                              suppressed,
                              priorDegrade);
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkDetectSuspiciousTaskFlags(
    void
    )
{
    //
    // 轻量 flags 扫描: 仅做“提醒型”事件, 不参与 CV‑1/1b 判定。这里采用一个简单的
    // 策略: 对用户态进程 (KernelMode==0, Pid>0), 若 task_struct->flags 中存在高 16 位
    // 置位, 则视为“非常规标志位组合”, 上报一条低严重度 rootkit 事件, 便于人工审计。
    //
    INTSTATUS status = INT_STATUS_SUCCESS;

    //
    // 复用 IntLixTaskIterateTasks 遍历当前已建模的任务集合; 由于该函数签名已固定,
    // 这里实现一个本地回调函数 IntLixRkDetectFlagsTaskCallback 来完成实际工作。
    //
    extern INTSTATUS IntLixRkDetectFlagsTaskCallback(_In_ LIX_TASK_OBJECT *Task);

    status = IntLixTaskIterateTasks(IntLixRkDetectFlagsTaskCallback);

    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] IntLixRkDetectSuspiciousTaskFlags failed: 0x%08x\n", status);
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkDetectFlagsTaskCallback(
    _In_ LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return INT_STATUS_SUCCESS;
    }

    if (Task->KernelMode || 0 == Task->Pid)
    {
        return INT_STATUS_SUCCESS;
    }

    // 常见高位标志允许列表：PF_RANDOMIZE、PF_NO_SETAFFINITY 等，避免正常进程被误报。
    static const DWORD allowedHighBits =
        0x00400000u |   // PF_RANDOMIZE
        0x04000000u |   // PF_NO_SETAFFINITY
        0x40000000u |   // 常见内存/调度标志（如 PF_MEMALLOC_NOFS/PF_MEMALLOC_NOIO）
        0x00000040u |   // PF_KTHREAD/PF_EXITING 位低位协同场景
        0x00008000u;    // 其他常见高位标记，放行以避免噪声

    DWORD flags = 0;
    INTSTATUS st = IntKernVirtMemFetchDword(Task->Gva + LIX_FIELD(TaskStruct, Flags), &flags);
    if (!INT_SUCCESS(st))
    {
        return INT_STATUS_SUCCESS;
    }

    DWORD suspiciousMask = (flags & 0xFFFF0000u) & ~allowedHighBits;
    if (0 == suspiciousMask)
    {
        return INT_STATUS_SUCCESS;
    }

    if (!IntLixRkShouldReportFlagsThrottled(Task))
    {
        return INT_STATUS_SUCCESS;
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action  = introGuestAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventOther;
    pEvent->Severity  = 30;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-PROC-FLAG-ODD",        sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "suspicious_task_flags",   sizeof(pEvent->RuleName) - 1);

    pEvent->Victim.Type = introObjectTypeProcess;
    IntAlertFillLixProcess(Task, &pEvent->Victim.Process);

    pEvent->Originator.Type = introObjectTypeInternal;

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "Task has non-zero high bits in task_struct->flags: pid=%u comm='%s' "
             "flags=0x%08x suspicious_mask=0x%08x",
             Task->Pid,
             Task->Comm,
             flags,
             suspiciousMask);

    pEvent->ChangeSummary.OldValue = suspiciousMask;
    pEvent->ChangeSummary.NewValue = flags;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    {
        // Best-effort attribution: treat the process as the subject (proc:<name> modifier).
        QWORD modId = 0;
        LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
        (void)IntLixRkBaselineGetModifierInfoForTask(Task, &modId, &trust, NULL);

        pEvent->ModifierId    = modId;
        pEvent->ModifierTrust = (DWORD)trust;

        char modName[64];
        snprintf(modName, sizeof(modName), "proc:%s", Task->Comm);
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 1, 0x1, Task->Gva);

    (void)IntNotifyIntroEvent(introEventRootkitViolation,
                              pEvent,
                              sizeof(*pEvent));

    return INT_STATUS_SUCCESS;
}


static BOOLEAN
IntLixRkShouldReportHiddenSocketThrottled(
    _In_ QWORD SockGva,
    _In_ QWORD KeyB
    )
{
    if (0 == SockGva)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_SEEN_HIDDEN_SOCKS; i++)
    {
        LIX_RK_SEEN_HIDDEN_SOCK *pSeen = &gLixRkSeenHiddenSocks[i];

        if (!pSeen->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (pSeen->SockGva == SockGva && pSeen->KeyB == KeyB)
        {
#if LIX_RK_HIDDEN_SOCK_THROTTLE_SEC > 0
            if ((now - pSeen->LastReportTick) < (QWORD)LIX_RK_HIDDEN_SOCK_THROTTLE_SEC)
            {
                return FALSE;
            }
#endif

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
    LIX_RK_SEEN_HIDDEN_SOCK *pNew = &gLixRkSeenHiddenSocks[idx];

    pNew->Valid          = TRUE;
    pNew->SockGva        = SockGva;
    pNew->KeyB           = KeyB;
    pNew->LastReportTick = now;

    return TRUE;
}

static BOOLEAN
IntLixRkShouldReportFlagsThrottled(
    _In_ const LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return FALSE;
    }

    const QWORD now = gGuest.TimerCalls;

    DWORD freeIndex   = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick  = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_MAX_SEEN_SUSPICIOUS_FLAGS; i++)
    {
        LIX_RK_SEEN_SUSPICIOUS_FLAGS *pSeen = &gLixRkSeenFlags[i];

        if (!pSeen->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }

        if (pSeen->TaskGva == Task->Gva && pSeen->Pid == Task->Pid)
        {
#if LIX_RK_FLAGS_THROTTLE_SEC > 0
            if ((now - pSeen->LastReportTick) < (QWORD)LIX_RK_FLAGS_THROTTLE_SEC)
            {
                return FALSE;
            }
#endif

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
    LIX_RK_SEEN_SUSPICIOUS_FLAGS *pNew = &gLixRkSeenFlags[idx];

    pNew->Valid          = TRUE;
    pNew->TaskGva        = Task->Gva;
    pNew->Pid            = Task->Pid;
    pNew->LastReportTick = now;

    return TRUE;
}

static void
IntLixRkReportHiddenSocket(
    _In_ const LIX_RK_SOCKET_ENTRY *Entry
    )
{
    if (NULL == Entry)
    {
        return;
    }

    const QWORD keyB = IntLixRkSocketMakeStableKeyB(Entry);

    if (!IntLixRkShouldReportHiddenSocketThrottled(Entry->SockGva, keyB))
    {
        IntLixRkCvSummaryAddSuppressed(7, 1);
        return;
    }

    LIX_TASK_OBJECT *pTask = (Entry->TaskGva != 0) ? IntLixTaskFindByGva(Entry->TaskGva) : NULL;
    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    if (NULL != pTask)
    {
        (void)IntLixRkBaselineGetModifierInfoForTask(pTask, &modId, &trust, NULL);
        IntLixRkTrustUpdate(modId, lixRkTrustEventHiddenObject);
        // Refresh trust after the update so the emitted event reflects the current state.
        (void)IntLixRkBaselineGetModifierInfoForTask(pTask, &modId, &trust, NULL);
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

    pEvent->EventType = rkEventHiddenSocket;
    pEvent->Severity  = 80;    // 介于隐藏进程与普通行为告警之间

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    strncpy(pEvent->RuleId,   "RK-SOCK-CV7",          sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "socket_crossview_dkom", sizeof(pEvent->RuleName) - 1);

    // 受害者: 若能解析到拥有该 socket 的进程, 则以该进程作为 victim; 否则标记为 internal。
    if (Entry->TaskGva != 0)
    {
        if (NULL != pTask)
        {
            pEvent->Victim.Type = introObjectTypeProcess;
            IntAlertFillLixProcess(pTask, &pEvent->Victim.Process);
        }
        else
        {
            pEvent->Victim.Type = introObjectTypeInternal;
        }
    }
    else
    {
        pEvent->Victim.Type = introObjectTypeInternal;
    }

    // 行为来源: 目前无法直接归因到具体模块, 统一标记为 internal。
    pEvent->Originator.Type = introObjectTypeInternal;

    CHAR localIp[INTRONET_MIN_BUFFER_SIZE]  = {0};
    CHAR remoteIp[INTRONET_MIN_BUFFER_SIZE] = {0};

    if (Entry->LocalIp4 != 0)
    {
        INTRONET_ADDRESS addr;
        memzero(&addr, sizeof(addr));
        addr.Ipv4[0] = (BYTE)((Entry->LocalIp4 >> 0)  & 0xff);
        addr.Ipv4[1] = (BYTE)((Entry->LocalIp4 >> 8)  & 0xff);
        addr.Ipv4[2] = (BYTE)((Entry->LocalIp4 >> 16) & 0xff);
        addr.Ipv4[3] = (BYTE)((Entry->LocalIp4 >> 24) & 0xff);
        IntNetAddrToStr(introNetAfIpv4, &addr, localIp);
    }

    if (Entry->RemoteIp4 != 0)
    {
        INTRONET_ADDRESS addr;
        memzero(&addr, sizeof(addr));
        addr.Ipv4[0] = (BYTE)((Entry->RemoteIp4 >> 0)  & 0xff);
        addr.Ipv4[1] = (BYTE)((Entry->RemoteIp4 >> 8)  & 0xff);
        addr.Ipv4[2] = (BYTE)((Entry->RemoteIp4 >> 16) & 0xff);
        addr.Ipv4[3] = (BYTE)((Entry->RemoteIp4 >> 24) & 0xff);
        IntNetAddrToStr(introNetAfIpv4, &addr, remoteIp);
    }

    const char *stateStr = IntNetStateToString((INTRO_NET_STATE)Entry->State);

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CV-7 hidden_socket: sock=0x%016llx pid=%u task=0x%016llx "
             "fam=%u state=%s local=%s:%u remote=%s:%u",
             Entry->SockGva,
             Entry->Pid,
             Entry->TaskGva,
             (unsigned)Entry->AddressFamily,
             stateStr,
             localIp,
             (unsigned)((Entry->LocalPort >> 8) | (Entry->LocalPort << 8)),
             remoteIp,
             (unsigned)((Entry->RemotePort >> 8) | (Entry->RemotePort << 8)));

    pEvent->ChangeSummary.OldValue = (QWORD)Entry->Pid;
    pEvent->ChangeSummary.NewValue = Entry->SockGva;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    if (NULL != pTask)
    {
        const char *srcName = NULL;
        SIZE_T srcLen = 0;

        if (NULL != pTask->ProcName && 0 != pTask->ProcNameLength)
        {
            srcName = pTask->ProcName;
            srcLen = pTask->ProcNameLength;
        }
        else
        {
            srcName = pTask->Comm;
            srcLen = strnlen(pTask->Comm, LIX_COMM_SIZE);
        }

        if (srcLen > 50)
        {
            srcLen = 50;
        }

        char modName[64];
        snprintf(modName, sizeof(modName), "proc:%.*s", (int)srcLen, (NULL != srcName) ? srcName : "");
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }
    else
    {
        strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 7, 0x3, Entry->SockGva);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/hidden_socket) failed: 0x%08x\n",
                status);
    }
}

static void
IntLixRkReportCredShare(
    _In_ const LIX_RK_CRED_PENDING_PAYLOAD *Payload
    )
{
    if (NULL == Payload)
    {
        return;
    }

    if (!IntLixRkShouldReportCredShareThrottled(Payload->CredGva))
    {
        IntLixRkCvSummaryAddSuppressed(3, 1);
        return;
    }

    // 两个持有同一 cred 的进程: 尽可能结构化填充, 避免 daemon 侧依赖 Description。
    LIX_TASK_OBJECT *pFirst  = (0 != Payload->FirstTaskGva)  ? IntLixTaskFindByGva(Payload->FirstTaskGva)  : NULL;
    LIX_TASK_OBJECT *pSecond = (0 != Payload->SecondTaskGva) ? IntLixTaskFindByGva(Payload->SecondTaskGva) : NULL;

    // Victim 选择“当前命中”的进程(Second), 其次为 First。
    LIX_TASK_OBJECT *pVictim = (NULL != pSecond) ? pSecond : pFirst;

    QWORD modId = 0;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
    if (NULL != pVictim)
    {
        (void)IntLixRkBaselineGetModifierInfoForTask(pVictim, &modId, &trust, NULL);
        IntLixRkTrustUpdate(modId, lixRkTrustEventCredShare);
        // Refresh trust after the update so the emitted event reflects the current state.
        (void)IntLixRkBaselineGetModifierInfoForTask(pVictim, &modId, &trust, NULL);
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventCredSuspiciousShare;
    pEvent->Severity  = 60;

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
    strncpy(pEvent->RuleId,   "RK-CRED-SHARE",    sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "cred_shared_root", sizeof(pEvent->RuleName) - 1);

    if (NULL != pVictim)
    {
        pEvent->Victim.Type = introObjectTypeProcess;
        IntAlertFillLixProcess(pVictim, &pEvent->Victim.Process);
    }
    else
    {
        pEvent->Victim.Type              = introObjectTypeProcess;
        pEvent->Victim.Process.Valid     = TRUE;
        pEvent->Victim.Process.Pid       = Payload->SecondPid ? Payload->SecondPid
                                                               : Payload->FirstPid;
    }

    // Originator: 在 cred share 语义下, 用于携带“另一个进程”的结构化信息。
    pEvent->Originator.Type = introObjectTypeProcess;
    LIX_TASK_OBJECT *pOther = (pVictim == pSecond) ? pFirst : pSecond;
    if (NULL != pOther)
    {
        IntAlertFillLixProcess(pOther, &pEvent->Originator.Process);
    }
    else
    {
        pEvent->Originator.Process.Valid = TRUE;
        pEvent->Originator.Process.Pid = (pVictim == pSecond) ? Payload->FirstPid : Payload->SecondPid;
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "CV-3 cred cross-view: cred 0x%016llx shared between pid %u and pid %u "
             "(root_cred=%s)",
             Payload->CredGva,
             Payload->FirstPid,
             Payload->SecondPid,
             Payload->RootCred ? "yes" : "no");

    // ChangeSummary: OldValue 携带 cred GVA, NewValue 携带 root_cred 标志。
    pEvent->ChangeSummary.OldValue = Payload->CredGva;
    pEvent->ChangeSummary.NewValue = Payload->RootCred ? 1ull : 0ull;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    pEvent->ModifierId      = modId;
    pEvent->ModifierTrust   = (DWORD)trust;
    if (NULL != pVictim)
    {
        const char *srcName = NULL;
        SIZE_T srcLen = 0;

        if (NULL != pVictim->ProcName && 0 != pVictim->ProcNameLength)
        {
            srcName = pVictim->ProcName;
            srcLen = pVictim->ProcNameLength;
        }
        else
        {
            srcName = pVictim->Comm;
            srcLen = strnlen(pVictim->Comm, LIX_COMM_SIZE);
        }

        if (srcLen > 50)
        {
            srcLen = 50;
        }

        char modName[64];
        snprintf(modName, sizeof(modName), "proc:%.*s", (int)srcLen, (NULL != srcName) ? srcName : "");
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }
    else
    {
        strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 3, 0x3, Payload->CredGva);

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/cred_share) "
                "failed: 0x%08x\n", status);
    }
}


INTSTATUS
IntLixRkReportSocketTruthSnapshot(
    _In_ const LIX_RK_SOCKET_VIEWS *Views
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    //
    // P0-3: “truth snapshot” for sockets – physical FD-based view only.
    // This is used when CV-7 is disabled, but we still want a best-effort
    // evidence set after /proc integrity alerts.
    //
    // Semantics:
    //  - View A (logical protocol tables) is unavailable by design;
    //  - View B (physical FD view) contains the observed sockets.
    //
    DWORD degradeReason = rkCvDegradePartialLogical;
    if (!gGuest.Guest64)
    {
        degradeReason |= rkCvDegradeNotSupported;
    }

    IntLixRkCvSummarySet(7,
                          0x2,
                          0,
                          Views->PhysicalCount,
                          0,
                          0,
                          0,
                          0,
                          degradeReason);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkDetectSocketCrossView(
    _Inout_ LIX_RK_SOCKET_VIEWS *Views
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    const DWORD logicalCount  = Views->LogicalCount;
    const DWORD physicalCount = Views->PhysicalCount;
    DWORD hiddenCandidates    = 0;
    DWORD suppressedCount     = 0;
    DWORD degradeReason       = 0;

    //
    // CV‑7: Socket DKOM
    //  - 视图 A: 协议哈希表 (Views->Logical, 由 tcp_hashinfo / udp_table 构建);
    //  - 视图 B: 生命周期/FD 视图 (Views->Physical, 由所有任务的 FD 表构建);
    //  - 规则: B \ A 代表“从 FD 可见但从协议哈希表不可见”的连接 -> 隐藏 socket 候选。
    //

    //
    // P0-4: If the logical protocol-table view is incomplete (missing tcp_hashinfo/udp_table
    // or required offsets), skip reporting B \ A to avoid false positives.
    // The physical FD view remains useful as supporting evidence.
    //
    {
        if (!gGuest.Guest64)
        {
            degradeReason |= rkCvDegradeNotSupported;
            // Logical protocol tables are not supported; keep the physical FD view as evidence.
            degradeReason |= rkCvDegradePartialLogical;
            IntLixRkCvSummarySet(7, 0x2, 0, physicalCount, 0, 0, 0, 0, degradeReason);
            return INT_STATUS_SUCCESS;
        }

        // TCP logical view prerequisites.
        const DWORD offEhash     = LIX_FIELD(Ungrouped, TcpHashinfoEhashOffset);
        const DWORD offEhashMask = LIX_FIELD(Ungrouped, TcpHashinfoEhashMaskOffset);
        const DWORD bucketSize   = LIX_FIELD(Ungrouped, InetEhashBucketSize);
        const DWORD offChain     = LIX_FIELD(Ungrouped, InetEhashBucketChainOffset);
        const DWORD offHeadFirst = LIX_FIELD(Ungrouped, HlistNullsHeadFirstOffset);
        const DWORD offNodeNext  = LIX_FIELD(Ungrouped, HlistNullsNodeNextOffset);
        const DWORD offSkcNode   = LIX_FIELD(Ungrouped, SockSkcNodeOffset);

        const BOOLEAN tcpOffsetsOk = (LIX_RK_CAMI_MISSING_DWORD != offEhash &&
                                      LIX_RK_CAMI_MISSING_DWORD != offEhashMask &&
                                      0 != bucketSize &&
                                      LIX_RK_CAMI_MISSING_DWORD != offChain &&
                                      LIX_RK_CAMI_MISSING_DWORD != offHeadFirst &&
                                      LIX_RK_CAMI_MISSING_DWORD != offNodeNext &&
                                      LIX_RK_CAMI_MISSING_DWORD != offSkcNode);
        const BOOLEAN tcpSymOk = (0 != IntKsymFindByName("tcp_hashinfo", NULL));
        const BOOLEAN tcpOk = tcpOffsetsOk && tcpSymOk;

        // UDP logical view prerequisites.
        const DWORD offHash       = LIX_FIELD(Ungrouped, UdpTableHashOffset);
        const DWORD offMask       = LIX_FIELD(Ungrouped, UdpTableMaskOffset);
        const DWORD offHslotHead  = LIX_FIELD(Ungrouped, UdpHslotHeadOffset);
        const DWORD offHeadFirst2 = LIX_FIELD(Ungrouped, HlistHeadFirstOffset);
        const DWORD offNodeNext2  = LIX_FIELD(Ungrouped, HlistNodeNextOffset);
        const DWORD offSkcNode2   = LIX_FIELD(Ungrouped, SockSkcNodeOffset);

        const BOOLEAN udpOffsetsOk = (LIX_RK_CAMI_MISSING_DWORD != offHash &&
                                      LIX_RK_CAMI_MISSING_DWORD != offMask &&
                                      LIX_RK_CAMI_MISSING_DWORD != offHslotHead &&
                                      LIX_RK_CAMI_MISSING_DWORD != offHeadFirst2 &&
                                      LIX_RK_CAMI_MISSING_DWORD != offNodeNext2 &&
                                      LIX_RK_CAMI_MISSING_DWORD != offSkcNode2);
        const BOOLEAN udpSymOk = (0 != IntKsymFindByName("udp_table", NULL));
        const BOOLEAN udpOk = udpOffsetsOk && udpSymOk;

        if (!tcpOk || !udpOk)
        {
            if (!tcpOffsetsOk || !udpOffsetsOk)
            {
                degradeReason |= rkCvDegradeMissingOffsets;
            }
            if (!tcpSymOk || !udpSymOk)
            {
                degradeReason |= rkCvDegradeMissingSymbols;
            }

            // P0-4: treat an incomplete logical view as unavailable and skip B\A to avoid false positives.
            degradeReason |= rkCvDegradePartialLogical;
            IntLixRkCvSummarySet(7, 0x2, 0, physicalCount, 0, 0, 0, 0, degradeReason);
            return INT_STATUS_SUCCESS;
        }
    }

    if (0 == logicalCount || 0 == physicalCount)
    {
        if (0 == logicalCount)
        {
            degradeReason |= rkCvDegradePartialLogical;
        }
        if (0 == physicalCount)
        {
            degradeReason |= rkCvDegradePartialPhysical;
        }

        const DWORD viewMask =
            (0 != logicalCount && 0 != physicalCount) ? 0x3 :
            (0 != physicalCount) ? 0x2 :
            (0 != logicalCount) ? 0x1 : 0;

        IntLixRkCvSummarySet(7, viewMask, logicalCount, physicalCount, 0, 0, 0, 0, degradeReason);
        return INT_STATUS_SUCCESS;
    }

    //
    // 为降低最坏情况下的复杂度, 先按 SockGva 对 Logical/Physical 两个视图进行排序,
    // 然后使用线性合并的方式求差集, 将整体复杂度从 O(N^2) 降到 O(N log N)。
    //
    qsort(Views->Logical,
          logicalCount,
          sizeof(LIX_RK_SOCKET_ENTRY),
          IntLixRkSocketEntryCmpByGva);

    qsort(Views->Physical,
          physicalCount,
          sizeof(LIX_RK_SOCKET_ENTRY),
          IntLixRkSocketEntryCmpByGva);

    DWORD i = 0;
    DWORD j = 0;
    DWORD alertsThisRound = 0;

    while (i < physicalCount)
    {
        const LIX_RK_SOCKET_ENTRY *pPhys = &Views->Physical[i];
        const QWORD physGva = pPhys->SockGva;

        // 推进逻辑视图索引, 直至 SockGva >= 当前物理 SockGva。
        while (j < logicalCount && Views->Logical[j].SockGva < physGva)
        {
            j++;
        }

        if (j >= logicalCount || Views->Logical[j].SockGva != physGva)
        {
            hiddenCandidates++;

            if (alertsThisRound < LIX_RK_CV7_MAX_ALERTS_PER_ROUND)
            {
                // 在逻辑视图中找不到该 sock -> 隐藏 socket 候选。
                IntLixRkHiddenSocketPendingUpdate(pPhys);
                alertsThisRound++;
            }
            else
            {
                suppressedCount++;
            }
        }

        i++;
    }

    IntLixRkCvSummarySet(7, 0x3, logicalCount, physicalCount, 0, hiddenCandidates, 0, suppressedCount, degradeReason);

    return INT_STATUS_SUCCESS;
}


//
// CV‑9: 凭据模板/状态视图 – init_cred 模板滥用检测
//
// 语义:
//  - 使用 kallsyms 解析全局 init_cred 符号, 得到其 GVA;
//  - 遍历所有任务, 统计有多少“用户态进程 (Pid>0 && !KernelMode)” 的
//    Task->Creds->Gva 直接等于 init_cred GVA;
//  - 正常系统中, init_cred 主要被早期内核线程/idle 使用, 不应被大量
//    用户态进程直接共享;
//  - 一旦同一 init_cred 模板被多个用户态进程直接共享, 视为“模板滥用/
//    批量 root cred” 的高风险场景, 通过 rkEventCredSuspiciousShare +
//    RuleId="RK-CRED-TEMPLATE-ABUSE" 记录一次 CV‑9 异常。
//

static QWORD   gLixRkInitCredTemplateGva          = 0;
static BOOLEAN gLixRkInitCredTemplateResolveTried = FALSE;
static BOOLEAN gLixRkInitCredTemplateScanActive   = FALSE;

static INTSTATUS
IntLixRkEnsureInitCredTemplateGva(
    _Out_ QWORD *InitCredGva
    )
{
    if (NULL == InitCredGva)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (0 != gLixRkInitCredTemplateGva)
    {
        *InitCredGva = gLixRkInitCredTemplateGva;
        return INT_STATUS_SUCCESS;
    }

    if (gLixRkInitCredTemplateResolveTried)
    {
        *InitCredGva = 0;
        return INT_STATUS_NOT_FOUND;
    }

    gLixRkInitCredTemplateResolveTried = TRUE;

    QWORD gva = IntKsymFindByName("init_cred", NULL);
    if (0 == gva)
    {
        WARNING("[LIX-RK] CV-9: failed to resolve 'init_cred' symbol; template abuse checks disabled.\n");
        *InitCredGva = 0;
        return INT_STATUS_NOT_FOUND;
    }

    gLixRkInitCredTemplateGva = gva;
    *InitCredGva = gva;

    LOG("[LIX-RK] CV-9: init_cred template resolved @ 0x%016llx\n", gLixRkInitCredTemplateGva);

    return INT_STATUS_SUCCESS;
}


static QWORD gLixRkInitCredTemplateUserCount = 0;
static QWORD gLixRkInitCredTemplateKernelCount = 0;
static QWORD gLixRkInitCredTemplateSampleTaskGva = 0;
static DWORD gLixRkInitCredTemplateSamplePid = 0;


static INTSTATUS
IntLixRkCredTemplateTaskCallback(
    _In_ LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task || NULL == Task->Creds)
    {
        return INT_STATUS_SUCCESS;
    }

    if (0 == gLixRkInitCredTemplateGva)
    {
        return INT_STATUS_SUCCESS;
    }

    if (Task->Creds->Gva != gLixRkInitCredTemplateGva)
    {
        return INT_STATUS_SUCCESS;
    }

    if (Task->KernelMode || 0 == Task->Pid)
    {
        gLixRkInitCredTemplateKernelCount++;
        return INT_STATUS_SUCCESS;
    }

    gLixRkInitCredTemplateUserCount++;

    if (0 == gLixRkInitCredTemplateSampleTaskGva)
    {
        gLixRkInitCredTemplateSampleTaskGva = Task->Gva;
        gLixRkInitCredTemplateSamplePid     = Task->Pid;
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkDetectCredTemplateAbuse(
    void
    )
{
    //
    // 在 guest 初始化完成之前不做任何检查。
    //
    if (!gGuest.GuestInitialized)
    {
        return INT_STATUS_SUCCESS;
    }

    QWORD initCredGva = 0;
    INTSTATUS status = IntLixRkEnsureInitCredTemplateGva(&initCredGva);
    if (!INT_SUCCESS(status) || 0 == initCredGva)
    {
        return INT_STATUS_SUCCESS;
    }

    gLixRkInitCredTemplateUserCount       = 0;
    gLixRkInitCredTemplateKernelCount     = 0;
    gLixRkInitCredTemplateSampleTaskGva   = 0;
    gLixRkInitCredTemplateSamplePid       = 0;
    gLixRkInitCredTemplateScanActive      = FALSE;

    status = IntLixTaskIterateTasks(IntLixRkCredTemplateTaskCallback);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] CV-9: IntLixTaskIterateTasks for cred template abuse failed: 0x%08x\n",
                status);
        return status;
    }

    //
    // 简单阈值: 多于 3 个用户态进程直接共享 init_cred 即视为高风险。
    // 如需更激进/保守的策略可以在后续版本中调整或改为可配置。
    //
    const QWORD abuseThreshold = 3;

    if (gLixRkInitCredTemplateUserCount <= abuseThreshold)
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 使用 CV‑3 的节流 helper, 避免对同一个 credGva 反复上报。
    //
    if (!IntLixRkShouldReportCredShareThrottled(initCredGva))
    {
        return INT_STATUS_SUCCESS;
    }

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action  = introGuestNotAllowed;
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventCredSuspiciousShare;
    pEvent->Severity  = 70;   // 比单纯 stolenTokens+share 更高一点

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
    strncpy(pEvent->RuleId,   "RK-CRED-TEMPLATE-ABUSE",   sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, "init_cred_template_abuse", sizeof(pEvent->RuleName) - 1);

    // 受害者: 选取第一个观察到的用户态进程作为代表。
    pEvent->Victim.Type = introObjectTypeProcess;

    LIX_TASK_OBJECT *pVictim = NULL;
    if (0 != gLixRkInitCredTemplateSampleTaskGva)
    {
        pVictim = IntLixTaskFindByGva(gLixRkInitCredTemplateSampleTaskGva);
    }

    if (NULL != pVictim)
    {
        IntAlertFillLixProcess(pVictim, &pEvent->Victim.Process);
    }
    else
    {
        // 若无法解析, 至少填充 pid。
        pEvent->Victim.Process.Valid = TRUE;
        pEvent->Victim.Process.Pid   = gLixRkInitCredTemplateSamplePid;
    }

    // 行为来源: 视为内部“全局模板视图”异常, 不针对具体模块。
    pEvent->Originator.Type = introObjectTypeInternal;

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "cred CV-9: init_cred template abuse – %llu user tasks share init_cred "
             "(%llu kernel tasks also bound), init_cred_gva=0x%016llx",
             (unsigned long long)gLixRkInitCredTemplateUserCount,
             (unsigned long long)gLixRkInitCredTemplateKernelCount,
             initCredGva);

    pEvent->ChangeSummary.OldValue = initCredGva;
    pEvent->ChangeSummary.NewValue = gLixRkInitCredTemplateUserCount;

    pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
    if (NULL != pVictim)
    {
        QWORD modId = 0;
        LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
        (void)IntLixRkBaselineGetModifierInfoForTask(pVictim, &modId, &trust, NULL);
        pEvent->ModifierId    = modId;
        pEvent->ModifierTrust = (DWORD)trust;

        char modName[64];
        snprintf(modName, sizeof(modName), "proc:%s", pVictim->Comm);
        strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
    }
    else
    {
        pEvent->ModifierId    = 0;
        pEvent->ModifierTrust = 0;
        strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
    }

    IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 9, 0x3, initCredGva);
    pEvent->Evidence.CrossView.ViewCountB  = (DWORD)gLixRkInitCredTemplateUserCount;

    status = IntNotifyIntroEvent(introEventRootkitViolation,
                                 pEvent,
                                 sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/cred_template_abuse) "
                "failed: 0x%08x\n", status);
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkDetectCredTemplateAbusePaged(
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed
    )
{
    DWORD degradeReason = 0;

    if (NULL == Cursor)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    if (NULL != Completed)
    {
        *Completed = FALSE;
    }

    // 在 guest 初始化完成之前不做任何检查。
    if (!gGuest.GuestInitialized)
    {
        degradeReason |= rkCvDegradeWarmup;
        IntLixRkCvSummarySet(9, 0x3, 0, 0, 0, 0, 0, 0, degradeReason);

        if (NULL != Completed)
        {
            *Completed = TRUE;
        }
        return INT_STATUS_SUCCESS;
    }

    QWORD initCredGva = 0;
    INTSTATUS status = IntLixRkEnsureInitCredTemplateGva(&initCredGva);
    if (!INT_SUCCESS(status) || 0 == initCredGva)
    {
        degradeReason |= rkCvDegradeMissingSymbols;
        IntLixRkCvSummarySet(9, 0x3, 0, 0, 0, 0, 0, 0, degradeReason);

        if (NULL != Completed)
        {
            *Completed = TRUE;
        }
        return INT_STATUS_SUCCESS;
    }

    // 首次进入一轮扫描时重置计数。
    if (!gLixRkInitCredTemplateScanActive || NULL == Cursor->Next)
    {
        gLixRkInitCredTemplateUserCount       = 0;
        gLixRkInitCredTemplateKernelCount     = 0;
        gLixRkInitCredTemplateSampleTaskGva   = 0;
        gLixRkInitCredTemplateSamplePid       = 0;
        gLixRkInitCredTemplateScanActive      = TRUE;
    }

    BOOLEAN done = FALSE;
    status = IntLixTaskIterateTasksPaged(IntLixRkCredTemplateTaskCallback,
                                         MaxTasks,
                                         Cursor,
                                         &done);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] CV-9: IntLixTaskIterateTasksPaged for cred template abuse failed: 0x%08x\n",
                status);
        // 在失败情况下，强制认为本轮结束，避免卡住。
        done = TRUE;
    }

    if (done)
    {
        const QWORD abuseThreshold = 3;

        {
            LIX_RK_CV_CONTEXT *ctx = IntLixRkCvGetCtxMutable(9);
            const DWORD suppressed = (NULL != ctx) ? ctx->Summary.SuppressedCount : 0;
            const DWORD priorDegrade = (NULL != ctx) ? ctx->Summary.DegradeReason : 0;

            IntLixRkCvSummarySet(9,
                                  0x3,
                                  1,
                                  (DWORD)gLixRkInitCredTemplateUserCount,
                                  (DWORD)gLixRkInitCredTemplateKernelCount,
                                  (DWORD)gLixRkInitCredTemplateUserCount,
                                  0,
                                  suppressed,
                                  priorDegrade | degradeReason);
        }

        if (gLixRkInitCredTemplateUserCount > abuseThreshold)
        {
            if (IntLixRkShouldReportCredShareThrottled(initCredGva))
            {
                EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;
                memzero(pEvent, sizeof(*pEvent));

                IntAlertFillVersionInfo(&pEvent->Header);

                pEvent->Header.Flags = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
                if (gGuest.KernelBetaDetections)
                {
                    pEvent->Header.Flags |= ALERT_FLAG_BETA;
                }

                pEvent->Header.Action  = introGuestNotAllowed;
                pEvent->Header.Reason  = introReasonNoException;
                pEvent->Header.MitreID = idRootkit;

                pEvent->EventType = rkEventCredSuspiciousShare;
                pEvent->Severity  = 70;   // 比单纯 stolenTokens+share 更高一点

                memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
                memzero(pEvent->RuleName, sizeof(pEvent->RuleName));
                strncpy(pEvent->RuleId,   "RK-CRED-TEMPLATE-ABUSE",   sizeof(pEvent->RuleId)   - 1);
                strncpy(pEvent->RuleName, "init_cred_template_abuse", sizeof(pEvent->RuleName) - 1);

                pEvent->Victim.Type = introObjectTypeProcess;

                LIX_TASK_OBJECT *pVictim = NULL;
                if (0 != gLixRkInitCredTemplateSampleTaskGva)
                {
                    pVictim = IntLixTaskFindByGva(gLixRkInitCredTemplateSampleTaskGva);
                }

                if (NULL != pVictim)
                {
                    IntAlertFillLixProcess(pVictim, &pEvent->Victim.Process);
                }
                else
                {
                    // 若无法解析, 至少填充 pid。
                    pEvent->Victim.Process.Valid = TRUE;
                    pEvent->Victim.Process.Pid   = gLixRkInitCredTemplateSamplePid;
                }

                pEvent->Originator.Type = introObjectTypeInternal;

                snprintf(pEvent->Description, sizeof(pEvent->Description),
                         "cred CV-9: init_cred template abuse – %llu user tasks share init_cred "
                         "(%llu kernel tasks also bound), init_cred_gva=0x%016llx",
                         (unsigned long long)gLixRkInitCredTemplateUserCount,
                         (unsigned long long)gLixRkInitCredTemplateKernelCount,
                         initCredGva);

                pEvent->ChangeSummary.OldValue = initCredGva;
                pEvent->ChangeSummary.NewValue = gLixRkInitCredTemplateUserCount;

                pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
                if (NULL != pVictim)
                {
                    QWORD modId = 0;
                    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
                    (void)IntLixRkBaselineGetModifierInfoForTask(pVictim, &modId, &trust, NULL);
                    pEvent->ModifierId    = modId;
                    pEvent->ModifierTrust = (DWORD)trust;

                    char modName[64];
                    snprintf(modName, sizeof(modName), "proc:%s", pVictim->Comm);
                    strlcpy(pEvent->ModifierName, modName, sizeof(pEvent->ModifierName));
                }
                else
                {
                    pEvent->ModifierId    = 0;
                    pEvent->ModifierTrust = 0;
                    strlcpy(pEvent->ModifierName, "unknown", sizeof(pEvent->ModifierName));
                }

                IntLixRkEvidenceInitCrossViewFromCtx(pEvent, 9, 0x3, initCredGva);
                pEvent->Evidence.CrossView.ViewCountB  = (DWORD)gLixRkInitCredTemplateUserCount;

                status = IntNotifyIntroEvent(introEventRootkitViolation,
                                             pEvent,
                                             sizeof(*pEvent));
                if (!INT_SUCCESS(status))
                {
                    WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/cred_template_abuse) "
                            "failed: 0x%08x\n", status);
                }
            }
            else
            {
                // Throttled (same init_cred too frequent); reflect suppression in the summary.
                IntLixRkCvSummaryAddSuppressed(9, 1);
            }
        }

        // 重置状态，准备下一轮。
        gLixRkInitCredTemplateUserCount       = 0;
        gLixRkInitCredTemplateKernelCount     = 0;
        gLixRkInitCredTemplateSampleTaskGva   = 0;
        gLixRkInitCredTemplateSamplePid       = 0;
        gLixRkInitCredTemplateScanActive      = FALSE;

        if (NULL != Cursor)
        {
            Cursor->Next = NULL;
        }
        if (NULL != Completed)
        {
            *Completed = TRUE;
        }
    }

    return INT_STATUS_SUCCESS;
}
