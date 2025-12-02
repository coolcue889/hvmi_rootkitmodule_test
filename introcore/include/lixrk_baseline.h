#ifndef _LIXRK_BASELINE_H_
#define _LIXRK_BASELINE_H_

#include "introcore.h"

//
// Linux rootkit baseline subsystem – public interface.
//
// 本子系统负责两类数据:
//  1) 当前被接受的锚点基线值 (T0/Tn) – 用于在线检测时做对比;
//  2) 锚点变化记录 (diff log) – 记录哪个锚点被改成了什么值, 以后用于人工审核
//     和滚动基线合并。
//

//
// Lifecycle.
//

// Initialize the baseline manager (allocate internal state, etc.).
INTSTATUS
IntLixRkBaselineInit(
    void
    );

// Tear down baseline-related state.
void
IntLixRkBaselineUninit(
    void
    );

//
// Baseline management.
//

// Capture the T0 baseline for the current guest (sys_call_table, MSR_LSTAR,
// IDT entries, etc.). In the first iteration this can be limited to a small
// subset of anchors.
INTSTATUS
IntLixRkBaselineCaptureT0(
    void
    );

// Periodically check the protected anchors against the stored baseline
// and, if needed, emit rkEventAnchorTamper rootkit alerts.
INTSTATUS
IntLixRkBaselineCheckAnchors(
    void
    );

// Anchor 检查来源 (用于区分周 期性轮询 / EPT 写触发 / MSR 写触发等)。
typedef enum _LIX_RK_CHECK_SOURCE
{
    lixRkCheckSourceUnknown   = 0,
    lixRkCheckSourcePeriodic  = 1,   // 定时器/手工触发的周期检查
    lixRkCheckSourceSyscallEpt,      // sys_call_table 等 EPT 写触发
    lixRkCheckSourceLstarMsr,        // IA32_LSTAR MSR 写触发
    lixRkCheckSourceCodeEpt          // 关键函数前缀所在页 EPT 写触发
} LIX_RK_CHECK_SOURCE;

// 前向声明, 避免在头文件中引入 drivers.h。
struct _KERNEL_DRIVER;
typedef struct _KERNEL_DRIVER KERNEL_DRIVER;

// 携带来源信息与可选的 OriginatorDriver 进行锚点检查。内部会在一次调用范围内
// 设置/恢复当前检查来源, 方便后续在 AnchorTamper 事件中区分 source 并抄录模块。
INTSTATUS
IntLixRkBaselineCheckAnchorsSource(
    _In_ LIX_RK_CHECK_SOURCE Source,
    _In_opt_ const KERNEL_DRIVER *OriginatorDriver
    );

// 启用/关闭静态锚点检测 (T0 基线对比)。在关闭状态下, 所有锚点检查 API
// 将直接返回, 不再产生 rkEventAnchorTamper 事件。
void
IntLixRkBaselineSetEnabled(
    _In_ BOOLEAN Enabled
    );

BOOLEAN
IntLixRkBaselineIsEnabled(
    void
    );

BOOLEAN
IntLixRkBaselineConsumeInitialCheckPending(
    void
    );

// 手工更新某个锚点的“当前基线值”。AnchorName 使用 Anchor 事件中的名字,
// 例如 "sys_call_table_base", "sys_call_table_hash", "IA32_LSTAR"。
// 注意: 该函数只更新 introspection 侧的基线视图, 不会修改 guest 内存。
INTSTATUS
IntLixRkBaselineUpdateAnchor(
    _In_z_ const CHAR *AnchorName,
    _In_ QWORD NewValue
    );

//
// Diff (Tn) management – 初始版本只在内存中维护变化记录, 后续可导出到 daemon。
//

// 单条锚点变化的审核状态。
typedef enum _LIX_RK_ANCHOR_DIFF_STATE
{
    lixRkDiffPending  = 0,   // 尚未人工审核
    lixRkDiffApproved = 1,   // 已被确认为合法, 可合并入基线
    lixRkDiffRejected = 2    // 被判定为恶意/异常, 仅保留为证据
} LIX_RK_ANCHOR_DIFF_STATE;


// 单条锚点变化的摘要信息, 供后续导出/审核使用。
typedef struct _LIX_RK_ANCHOR_DIFF
{
    QWORD                       Id;             // 递增 ID, 在单机上唯一
    QWORD                       Timestamp;      // 粗略时间戳 (使用 guest TSC 或 host 时间)

    CHAR                        AnchorName[32]; // 锚点名字, 例如 "sys_call_table_hash"

    // TODO: 后续接入 EPT/MSR 事件时填充具体模块身份; 当前版本留空(0)
    DWORD                       ModuleNameHash; // 可选: 模块名的 CRC32

    QWORD                       OldValue;       // 变化前的锚点值(通常是当前基线值)
    QWORD                       NewValue;       // 变化后的锚点值

    LIX_RK_ANCHOR_DIFF_STATE    State;          // Pending / Approved / Rejected
} LIX_RK_ANCHOR_DIFF, *PLIX_RK_ANCHOR_DIFF;


// 返回当前已记录的 diff 总数 (包括 Pending/Approved/Rejected)。
INTSTATUS
IntLixRkBaselineGetDiffCount(
    _Out_ DWORD *Count
    );

// 简单枚举当前内存中的 diff, 由回调决定如何消费; 初始实现仅用于调试/统计。
typedef INTSTATUS
(*PFUNC_LixRkBaselineEnumDiffCallback)(
    _In_ const LIX_RK_ANCHOR_DIFF *Diff,
    _In_opt_ void *Context
    );

INTSTATUS
IntLixRkBaselineEnumDiffs(
    _In_ PFUNC_LixRkBaselineEnumDiffCallback Callback,
    _In_opt_ void *Context
    );

// 根据 Id 显式更新某条 diff 的审核状态 (Pending/Approved/Rejected)。
INTSTATUS
IntLixRkBaselineSetDiffState(
    _In_ QWORD DiffId,
    _In_ LIX_RK_ANCHOR_DIFF_STATE State
    );

// 导出当前 Linux T0 基线锚点值 (仅在 Linux guest 下有意义)。
typedef struct _LIX_RK_T0_EXPORT
{
    BOOLEAN KernelBaseValid;
    QWORD   KernelBase;

    BOOLEAN SyscallTableBaseValid;
    QWORD   SyscallTableBase;

    BOOLEAN SyscallTableHashValid;
    DWORD   SyscallTableHash;

    BOOLEAN MsrLstarValid;
    QWORD   MsrLstar;

    // modules 链表头: "modules" list_head 的 next 指针。
    BOOLEAN ModulesHeadValid;
    QWORD   ModulesHead;

    // 进程链表头: init_task.tasks.next 指针。
    BOOLEAN TasklistHeadValid;
    QWORD   TasklistHead;

    // 函数前缀锚点哈希 (前若干字节), 注意字段命名需与 AnchorName 对应。
    BOOLEAN FuncCommitCredsValid;
    DWORD   FuncCommitCredsHash;

    BOOLEAN FuncPrepareKernelCredValid;
    DWORD   FuncPrepareKernelCredHash;

    BOOLEAN FuncCopyCredsValid;
    DWORD   FuncCopyCredsHash;

    BOOLEAN FuncExitCredsValid;
    DWORD   FuncExitCredsHash;

    BOOLEAN FuncAuditAllocValid;
    DWORD   FuncAuditAllocHash;

    BOOLEAN FuncSysGetdents64Valid;
    DWORD   FuncSysGetdents64Hash;

    BOOLEAN FuncFilldirValid;
    DWORD   FuncFilldirHash;

    BOOLEAN FuncSysReadValid;
    DWORD   FuncSysReadHash;

    BOOLEAN FuncSysWriteValid;
    DWORD   FuncSysWriteHash;

    BOOLEAN FuncSysOpenValid;
    DWORD   FuncSysOpenHash;

    BOOLEAN FuncSysGetdentsValid;
    DWORD   FuncSysGetdentsHash;

    BOOLEAN FuncSysKillValid;
    DWORD   FuncSysKillHash;

    BOOLEAN FuncVfsReadValid;
    DWORD   FuncVfsReadHash;

    BOOLEAN FuncVfsWriteValid;
    DWORD   FuncVfsWriteHash;

    BOOLEAN FuncVfsStatxValid;
    DWORD   FuncVfsStatxHash;

    BOOLEAN FuncDLookupValid;
    DWORD   FuncDLookupHash;

    BOOLEAN FuncFillonedirValid;
    DWORD   FuncFillonedirHash;

    BOOLEAN FuncFilldir64Valid;
    DWORD   FuncFilldir64Hash;

    BOOLEAN FuncFindTaskByVpidValid;
    DWORD   FuncFindTaskByVpidHash;

    BOOLEAN FuncDoExitValid;
    DWORD   FuncDoExitHash;

    BOOLEAN FuncDoForkValid;
    DWORD   FuncDoForkHash;

    BOOLEAN FuncModuleAllocValid;
    DWORD   FuncModuleAllocHash;

    BOOLEAN FuncDoInitModuleValid;
    DWORD   FuncDoInitModuleHash;

    BOOLEAN FuncLoadModuleValid;
    DWORD   FuncLoadModuleHash;

    BOOLEAN FuncSysDeleteModuleValid;
    DWORD   FuncSysDeleteModuleHash;

    BOOLEAN FuncKallsymsLookupNameValid;
    DWORD   FuncKallsymsLookupNameHash;

    BOOLEAN FuncLoadElfBinaryValid;
    DWORD   FuncLoadElfBinaryHash;

    BOOLEAN FuncExt4ReaddirValid;
    DWORD   FuncExt4ReaddirHash;

    BOOLEAN FuncDcacheReaddirValid;
    DWORD   FuncDcacheReaddirHash;

    BOOLEAN FuncProcRootReaddirValid;
    DWORD   FuncProcRootReaddirHash;

    BOOLEAN FuncProcPidReaddirValid;
    DWORD   FuncProcPidReaddirHash;

    BOOLEAN FuncNextTgidValid;
    DWORD   FuncNextTgidHash;

    BOOLEAN FuncTcp4SeqShowValid;
    DWORD   FuncTcp4SeqShowHash;

    BOOLEAN FuncUdp4SeqShowValid;
    DWORD   FuncUdp4SeqShowHash;

    BOOLEAN FuncIpRcvValid;
    DWORD   FuncIpRcvHash;

    BOOLEAN FuncInetIoctlValid;
    DWORD   FuncInetIoctlHash;
} LIX_RK_T0_EXPORT, *PLIX_RK_T0_EXPORT;

INTSTATUS
IntLixRkBaselineExportT0(
    _Out_ LIX_RK_T0_EXPORT *Export
    );

#endif // _LIXRK_BASELINE_H_
