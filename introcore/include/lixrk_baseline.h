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

// 返回当前基线版本号 (单机内递增)。
QWORD
IntLixRkBaselineGetVersion(
    void
    );

// 设置当前基线版本号（通常仅在导入外部基线时使用）。
void
IntLixRkBaselineSetVersion(
    _In_ QWORD Version
    );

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
    _In_opt_ const KERNEL_DRIVER *OriginatorDriver,
    _In_opt_ const INTRO_CPUCTX *CpuContextHint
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

// Fine-grained static-anchor monitor lifecycle control (EPT write monitor only).
// This does not change baseline values/check logic; it only controls whether
// event-driven write hooks are installed/kept for a given anchor.
INTSTATUS
IntLixRkBaselineSetAnchorMonitorEnabled(
    _In_z_ const CHAR *AnchorName,
    _In_ BOOLEAN Enabled
    );

BOOLEAN
IntLixRkBaselineIsAnchorMonitorEnabled(
    _In_z_ const CHAR *AnchorName
    );

//
// Optional: inline-hook EXEC behavior tracking.
// This installs short-lived EPT EXEC hooks on parsed inline jump targets when a code anchor tamper is detected.
// Enabled by default so inline hook behavior is captured without extra configuration; can be disabled at
// runtime (for example via debugger command) if performance is a concern.
//

void
IntLixRkBaselineSetInlineExecEnabled(
    _In_ BOOLEAN Enabled
    );

BOOLEAN
IntLixRkBaselineIsInlineExecEnabled(
    void
    );

// Best-effort expiration for inline EXEC hooks that were installed but never hit (page-granular).
void
IntLixRkBaselineExpireInlineExecHooks(
    _In_ QWORD NowTick
    );

BOOLEAN
IntLixRkBaselineConsumeInitialCheckPending(
    void
    );

// 由代码前缀 EPT 写回调设置的“需要尽快做一次锚点检查”标志的消费接口。
BOOLEAN
IntLixRkBaselineConsumeCodeCheckPending(
    _Out_opt_ INTRO_CPUCTX *CpuContextHint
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

    // 记录该差分产生时引用的基线版本，以及是否已经被合入某个基线版本。
    QWORD                       FromBaselineVer;    // 产生时的参考基线版本
    QWORD                       MergedBaselineVer;  // 被合入的基线版本；0 表示尚未合入

    DWORD                       ModuleNameHash; // 可选: 模块名的 CRC32

    // Best-effort execution context when the diff was recorded (may be 0 for periodic checks).
    DWORD                       Cpu;            // VCPU index
    DWORD                       CtxDigest;      // Optional call-path digest (0 if unavailable)

    // 修改者标识: 指向当前会话内维护的 LIX_RK_MODIFIER::Id；0 表示未知/未归类。
    QWORD                       ModifierId;

    QWORD                       Rip;            // Best-effort callsite RIP for the write/trigger
    QWORD                       Cr3;            // Best-effort process context (CR3)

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

// 将当前会话中所有 State==lixRkDiffApproved 的 diff 合并入基线视图。
// 具体行为为：按时间顺序遍历 diff，针对每条已批准的 diff 调用
// IntLixRkBaselineUpdateAnchor(Diff->AnchorName, Diff->NewValue)。
// 该操作仅影响 introspection 侧的基线值，不会修改 guest 内存。
INTSTATUS
IntLixRkBaselineApplyApprovedDiffs(
    void
    );

// Trust/alert driven state update (high-level event categories).
typedef enum _LIX_RK_TRUST_EVENT
{
    lixRkTrustEventAnchorTamper = 1,
    lixRkTrustEventHiddenObject,
    lixRkTrustEventGhostCode,
    lixRkTrustEventCredShare,
    lixRkTrustEventCredEscalation,
    lixRkTrustEventSymEnum,
    lixRkTrustEventInlineHook,
    lixRkTrustEventNfHook,
    lixRkTrustEventTracePatch,
    lixRkTrustEventBpfSyscall,
    lixRkTrustEventTraceReg
} LIX_RK_TRUST_EVENT;

void
IntLixRkTrustUpdate(
    _In_ QWORD ModifierId,
    _In_ LIX_RK_TRUST_EVENT EventType
    );

void
IntLixRkTrustPeriodicTick(
    void
    );

//
// Trust query helpers (for behavior predicates/logging).
//
// Returns best-effort current sliding-window stats for a modifier.
//
INTSTATUS
IntLixRkTrustQuery(
    _In_ QWORD ModifierId,
    _Out_opt_ DWORD *HighCount,
    _Out_opt_ QWORD *WindowStartTick,
    _Out_opt_ QWORD *LastHighTick,
    _Out_opt_ DWORD *EventMask
    );

//
// Trust configuration (runtime-tunable; persisted in baseline.json as "trust_config").
//
typedef struct _LIX_RK_TRUST_CONFIG
{
    DWORD   WindowSec;          // Sliding window length (seconds)
    DWORD   DownHigh;           // High-event threshold to downgrade to Suspect
    DWORD   UpSec;              // Silent/high-free time to auto-upgrade to Benign
    DWORD   PendingMax;         // Pending diff total threshold
    DWORD   PendingDup;         // Pending diff distinct anchor threshold
    DWORD   SymEnumHighStep;    // SymEnum events per 1 high-event
    BOOLEAN AutoUpgradeBenign;  // Enable Monitored -> Benign auto-upgrade
} LIX_RK_TRUST_CONFIG;

void
IntLixRkTrustGetConfig(
    _Out_ LIX_RK_TRUST_CONFIG *Cfg
    );

void
IntLixRkTrustSetConfig(
    _In_ const LIX_RK_TRUST_CONFIG *Cfg
    );

//
// 修改者信任标签的初始版本: 目前仅用于分类/统计, 不影响检测决策。
//
typedef enum _LIX_RK_MODIFIER_TRUST_STATE
{
    lixRkModifierTrustUnknown   = 0,    // 默认状态, 尚未分类
    lixRkModifierTrustKernel    = 1,    // 内核本体 (vmlinux)
    lixRkModifierTrustBenign    = 2,    // 已审核通过/预期内组件
    lixRkModifierTrustMonitored = 3,    // 受监测状态（默认）
    lixRkModifierTrustSuspect   = 4,    // 可疑状态
    lixRkModifierTrustUntrusted = lixRkModifierTrustSuspect // 兼容旧命名
} LIX_RK_MODIFIER_TRUST_STATE;

//
// Modifier attribution helpers (KERNEL_DRIVER -> ModifierId/TrustState).
//
INTSTATUS
IntLixRkBaselineGetModifierInfoForDriver(
    _In_opt_ const KERNEL_DRIVER *Drv,
    _Out_opt_ QWORD *ModifierId,
    _Out_opt_ LIX_RK_MODIFIER_TRUST_STATE *TrustState,
    _Out_opt_ BOOLEAN *HasTrustLinks
    );

//
// Modifier attribution helpers (LIX_TASK_OBJECT -> ModifierId/TrustState).
// This is primarily used for behavior-only events triggered from user space (tracefs/debugfs),
// where the callsite resolves to vmlinux ("kernel") and module attribution would be too coarse.
//
struct _LIX_TASK_OBJECT;
typedef struct _LIX_TASK_OBJECT LIX_TASK_OBJECT;

INTSTATUS
IntLixRkBaselineGetModifierInfoForTask(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _Out_opt_ QWORD *ModifierId,
    _Out_opt_ LIX_RK_MODIFIER_TRUST_STATE *TrustState,
    _Out_opt_ BOOLEAN *HasTrustLinks
    );

//
// Baseline/trust persistence (JSON sidecar files).
//  - Baseline file stores anchors + modifiers (default: /var/lib/hvmi/baseline/baseline.json)
//  - Diffs are stored separately in a sidecar: <baseline_path_without_.json>_diffs.json
//  - Trust chains are stored separately in two sidecars based on grouping key:
//      - <trust_base_path_without_.json>_anchor.json
//      - <trust_base_path_without_.json>_modifier.json
//  - Load keeps backward compatibility with the previous "combined" baseline/trust JSON formats.
//

INTSTATUS
IntLixRkBaselineSave(
    _In_opt_z_ const char *BaselinePath,
    _In_opt_z_ const char *LinkPath
    );

INTSTATUS
IntLixRkBaselineLoad(
    _In_opt_z_ const char *BaselinePath,
    _In_opt_z_ const char *LinkPath
    );

//
// Modifier (修改者) 视图 – 用于按“谁修改了哪些锚点”进行聚合。
// 初始阶段仅在内存中维护, 作为后续信任状态机和基线版本化的基础。
//

// 单个修改者在当前 introspection 会话内的摘要信息。
typedef struct _LIX_RK_MODIFIER
{
    QWORD                       Id;          // 递增 ID, 在单机上唯一
    DWORD                       NameHash;    // 来自 KERNEL_DRIVER->NameHash, 或 0 表示未知
    CHAR                        Name[32];    // 模块名 (尽力填充), 例如 "kernel" / "xfs"

    LIX_RK_MODIFIER_TRUST_STATE TrustState;  // 粗粒度信任标签

    DWORD                       DiffCount;   // 当前会话中已归因到该修改者的锚点变化条数
} LIX_RK_MODIFIER, *PLIX_RK_MODIFIER;

//
// 锚点信任链：记录每个锚点在各基线版本上是由哪个修改者贡献的。
//

#define LIX_RK_MAX_TRUST_CHAIN_LEN    8

typedef struct _LIX_RK_ANCHOR_TRUST_LINK
{
    QWORD ModifierId;       // 修改者 Id（LIX_RK_MODIFIER::Id）
    QWORD BaselineVer;      // 该修改被采纳的基线版本
} LIX_RK_ANCHOR_TRUST_LINK;

typedef struct _LIX_RK_ANCHOR_TRUST_CHAIN
{
    CHAR   AnchorName[32];
    DWORD  LinkCount;
    LIX_RK_ANCHOR_TRUST_LINK Links[LIX_RK_MAX_TRUST_CHAIN_LEN];
} LIX_RK_ANCHOR_TRUST_CHAIN, *PLIX_RK_ANCHOR_TRUST_CHAIN;

//
// 修改者视角的信任链：记录某个修改者被采纳进基线的锚点及其基线版本。
//

typedef struct _LIX_RK_MOD_TRUST_LINK
{
    CHAR  AnchorName[32];
    QWORD BaselineVer;
} LIX_RK_MOD_TRUST_LINK;

#define LIX_RK_MAX_MOD_TRUST_LINKS    16

typedef struct _LIX_RK_MOD_TRUST_CHAIN
{
    QWORD ModifierId;
    DWORD LinkCount;
    LIX_RK_MOD_TRUST_LINK Links[LIX_RK_MAX_MOD_TRUST_LINKS];
} LIX_RK_MOD_TRUST_CHAIN, *PLIX_RK_MOD_TRUST_CHAIN;


// 返回当前已知的修改者数量。
INTSTATUS
IntLixRkBaselineGetModifierCount(
    _Out_ DWORD *Count
    );


// 枚举当前会话内已知的修改者, 用于调试/统计/后续策略。
typedef INTSTATUS
(*PFUNC_LixRkBaselineEnumModifierCallback)(
    _In_ const LIX_RK_MODIFIER *Modifier,
    _In_opt_ void *Context
    );

INTSTATUS
IntLixRkBaselineEnumModifiers(
    _In_ PFUNC_LixRkBaselineEnumModifierCallback Callback,
    _In_opt_ void *Context
    );

//
// Trust chain export (per-anchor provenance).
//

// 返回当前已记录的锚点信任链数量。
INTSTATUS
IntLixRkBaselineGetTrustChainCount(
    _Out_ DWORD *Count
    );

// 枚举所有锚点信任链。
typedef INTSTATUS
(*PFUNC_LixRkBaselineEnumTrustChainCallback)(
    _In_ const LIX_RK_ANCHOR_TRUST_CHAIN *Chain,
    _In_opt_ void *Context
    );

INTSTATUS
IntLixRkBaselineEnumTrustChains(
    _In_ PFUNC_LixRkBaselineEnumTrustChainCallback Callback,
    _In_opt_ void *Context
    );

// 修改者视角的信任链枚举。
INTSTATUS
IntLixRkBaselineGetModTrustChainCount(
    _Out_ DWORD *Count
    );

typedef INTSTATUS
(*PFUNC_LixRkBaselineEnumModTrustChainCallback)(
    _In_ const LIX_RK_MOD_TRUST_CHAIN *Chain,
    _In_opt_ void *Context
    );

INTSTATUS
IntLixRkBaselineEnumModTrustChains(
    _In_ PFUNC_LixRkBaselineEnumModTrustChainCallback Callback,
    _In_opt_ void *Context
    );

//
// Import helpers (for daemon/JSON restore).
//

// 重置基线元数据（版本号=0，清空修改者/信任链视图；不改动锚点值）。
INTSTATUS
IntLixRkBaselineResetMeta(
    void
    );

// 导入/覆盖单个修改者的信任标签（按 NameHash/Name 归并，不创建驱动对象）。
INTSTATUS
IntLixRkBaselineImportModifierTrust(
    _In_opt_z_ const CHAR *Name,
    _In_ DWORD NameHash,
    _In_ LIX_RK_MODIFIER_TRUST_STATE Trust
    );

// 导入/覆盖单个锚点的信任链（链条长度自动截断到上限）。
INTSTATUS
IntLixRkBaselineImportTrustChain(
    _In_ const LIX_RK_ANCHOR_TRUST_CHAIN *Chain
    );

// 导入/覆盖单个修改者视角的信任链。
INTSTATUS
IntLixRkBaselineImportModTrustChain(
    _In_ const LIX_RK_MOD_TRUST_CHAIN *Chain
    );

// 导出当前 Linux T0 基线锚点值 (仅在 Linux guest 下有意义)。
typedef struct _LIX_RK_T0_EXPORT
{
    QWORD   BaselineVersion;   // 当前基线版本号

    BOOLEAN KernelBaseValid;
    QWORD   KernelBase;

    BOOLEAN SyscallTableBaseValid;
    QWORD   SyscallTableBase;
    BOOLEAN SyscallTableBaseOffValid;   // 相对 KernelBase 的偏移
    QWORD   SyscallTableBaseOff;

    BOOLEAN SyscallTableHashValid;
    DWORD   SyscallTableHash;

    BOOLEAN MsrLstarValid;
    QWORD   MsrLstar;
    BOOLEAN MsrLstarOffValid;           // 相对 KernelBase 的偏移
    QWORD   MsrLstarOff;

    // modules 链表头: "modules" list_head 的 next 指针。
    BOOLEAN ModulesHeadValid;
    QWORD   ModulesHead;
    BOOLEAN ModulesHeadOffValid;        // 相对 KernelBase 的偏移
    QWORD   ModulesHeadOff;

    // 进程链表头: init_task.tasks.next 指针。
    BOOLEAN TasklistHeadValid;
    QWORD   TasklistHead;
    BOOLEAN TasklistHeadOffValid;       // 相对 KernelBase 的偏移
    QWORD   TasklistHeadOff;

    // GDT 关键描述符: 内核代码段 (__KERNEL_CS, 通常 selector=0x10) 的原始描述符 QWORD。
    BOOLEAN GdtKernelCsDescValid;
    QWORD   GdtKernelCsDesc;

    // IDT 关键向量 handler 锚点。
    BOOLEAN IdtInt80HandlerValid;
    QWORD   IdtInt80Handler;
    BOOLEAN IdtInt80HandlerOffValid;    // 相对 KernelBase 的偏移
    QWORD   IdtInt80HandlerOff;

    BOOLEAN IdtPageFaultHandlerValid;
    QWORD   IdtPageFaultHandler;
    BOOLEAN IdtPageFaultHandlerOffValid; // 相对 KernelBase 的偏移
    QWORD   IdtPageFaultHandlerOff;

    // LSM security_hook_heads 结构指纹 (前若干字节哈希)。
    BOOLEAN LsmHookHeadsHashValid;
    DWORD   LsmHookHeadsHash;

    // Netfilter nf_hooks_needed 静态开关矩阵:
    //  - Addr/Off: 纯静态定位信息, 跨 KASLR 重启保持稳定。
    //  - Hash:     “软静态”指纹, 会随合法 hook 注册/注销而变化，不作为强制告警。
    BOOLEAN NfHooksNeededAddrValid;
    QWORD   NfHooksNeededAddr;
    BOOLEAN NfHooksNeededOffValid;      // 相对 KernelBase 的偏移
    QWORD   NfHooksNeededOff;
    BOOLEAN NfHooksNeededHashValid;     // 仅表示已捕获 T0 hash，可用于信息性输出
    DWORD   NfHooksNeededHash;

    // init_cred 全局 cred 模板结构指纹 (完整 struct cred 的哈希)。
    BOOLEAN InitCredHashValid;
    DWORD   InitCredHash;

    // /proc/modules 与 /proc 根目录的 file_operations 指纹。
    BOOLEAN ProcModulesFopsHashValid;
    DWORD   ProcModulesFopsHash;

    BOOLEAN ProcRootFopsHashValid;
    DWORD   ProcRootFopsHash;

    // /proc/net/{tcp,tcp6,udp,udp6} 上的 seq_operations 指纹。
    BOOLEAN ProcNetTcp4SeqOpsHashValid;
    DWORD   ProcNetTcp4SeqOpsHash;

    BOOLEAN ProcNetTcp6SeqOpsHashValid;
    DWORD   ProcNetTcp6SeqOpsHash;

    BOOLEAN ProcNetUdpSeqOpsHashValid;
    DWORD   ProcNetUdpSeqOpsHash;

    BOOLEAN ProcNetUdp6SeqOpsHashValid;
    DWORD   ProcNetUdp6SeqOpsHash;

    //
    // Netfilter 细粒度链表锚点哈希: 目前覆盖 IPv4/IPv6/ARP/BRIDGE 各链的 hook
    // 函数指针序列。字段命名与 AnchorName 一致, 便于在 T0 JSON 中直接映射。
    //
    BOOLEAN NfIpv4PreroutingChainValid;
    DWORD   NfIpv4PreroutingChainHash;

    BOOLEAN NfIpv4LocalInChainValid;
    DWORD   NfIpv4LocalInChainHash;

    BOOLEAN NfIpv4ForwardChainValid;
    DWORD   NfIpv4ForwardChainHash;

    BOOLEAN NfIpv4LocalOutChainValid;
    DWORD   NfIpv4LocalOutChainHash;

    BOOLEAN NfIpv4PostroutingChainValid;
    DWORD   NfIpv4PostroutingChainHash;

    BOOLEAN NfIpv6PreroutingChainValid;
    DWORD   NfIpv6PreroutingChainHash;

    BOOLEAN NfIpv6LocalInChainValid;
    DWORD   NfIpv6LocalInChainHash;

    BOOLEAN NfIpv6ForwardChainValid;
    DWORD   NfIpv6ForwardChainHash;

    BOOLEAN NfIpv6LocalOutChainValid;
    DWORD   NfIpv6LocalOutChainHash;

    BOOLEAN NfIpv6PostroutingChainValid;
    DWORD   NfIpv6PostroutingChainHash;

    BOOLEAN NfArpInChainValid;
    DWORD   NfArpInChainHash;

    BOOLEAN NfArpOutChainValid;
    DWORD   NfArpOutChainHash;

    BOOLEAN NfArpForwardChainValid;
    DWORD   NfArpForwardChainHash;

    BOOLEAN NfBridgePreroutingChainValid;
    DWORD   NfBridgePreroutingChainHash;

    BOOLEAN NfBridgeLocalInChainValid;
    DWORD   NfBridgeLocalInChainHash;

    BOOLEAN NfBridgeForwardChainValid;
    DWORD   NfBridgeForwardChainHash;

    BOOLEAN NfBridgeLocalOutChainValid;
    DWORD   NfBridgeLocalOutChainHash;

    BOOLEAN NfBridgePostroutingChainValid;
    DWORD   NfBridgePostroutingChainHash;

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
