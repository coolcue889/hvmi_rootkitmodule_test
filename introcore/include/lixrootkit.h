/*
 * Linux rootkit monitoring – public interface.
 *
 * This header exposes a minimal API used by other introcore Linux
 * components (detours, hooks, guest init) to notify the rootkit
 * monitor about interesting events. Detection logic lives in the
 * corresponding implementation file(s).
 */

#ifndef _LIXROOTKIT_H_
#define _LIXROOTKIT_H_

#include "introcore.h"
#include "lixprocess.h"
#include "lixrk_views.h"
#include "drivers.h"

//
// Monitoring policy profiles (simplified, fixed sets).
// Used to "relax/tighten" runtime monitoring intensity based on trust evolution,
// without auto-tuning per-rule thresholds.
//
typedef enum _LIX_RK_MONITOR_PROFILE
{
    lixRkProfileRelaxed    = 0,   ///< Lower overhead / lower scan frequency.
    lixRkProfileNormal     = 1,   ///< Default monitoring intensity.
    lixRkProfileAggressive = 2,   ///< Higher overhead / higher scan frequency and extra evidence.
} LIX_RK_MONITOR_PROFILE;

typedef struct _LIX_RK_MONITOR_PROFILE_STATUS
{
    BOOLEAN AutoEnabled;
    LIX_RK_MONITOR_PROFILE Profile;

    DWORD AnchorCheckIntervalSec;
    DWORD CrossViewIntervalSec;

    DWORD CvProcIntervalSec;
    DWORD CvProcfsIntervalSec;
    DWORD CvSocketIntervalSec;
    DWORD CvSocketTasksPerBatch;
    DWORD CvModuleIntervalSec;
    DWORD CvLsmIntervalSec;
    DWORD CvGhostIntervalSec;

    BOOLEAN CvGhostEnabled;
    BOOLEAN InlineExecEnabled;
} LIX_RK_MONITOR_PROFILE_STATUS;

//
// Lifecycle.
//

// Initialize the Linux rootkit monitoring subsystem.
// Must be called after the Linux guest has been identified and the
// CAMI profile has been loaded.
INTSTATUS
IntLixRootkitInit(
    void
    );

// Tear down any state allocated by IntLixRootkitInit.
void
IntLixRootkitUninit(
    void
    );

// Periodic work entry point, intended to be called from an existing
// timer/heartbeat (for example the integrity timer) in order to run
// cross‑view checks and lightweight analysis without impacting hot
// hook paths.
void
IntLixRootkitPeriodicCheck(
    void
    );

// Query whether the Linux rootkit subsystem has finished initialization.
BOOLEAN
IntLixRootkitIsInitialized(
    void
    );

// Enable/disable periodic Linux rootkit cross-view/behavior scans.
// This does not affect static anchor checks (baseline) which are controlled separately.
void
IntLixRootkitSetViewsEnabled(
    _In_ BOOLEAN Enabled
    );

// Query whether cross-view/behavior scans are enabled.
BOOLEAN
IntLixRootkitIsViewsEnabled(
    void
    );

//
// CV-7 socket cross-view control (safety toggle).
//
// CV-7 can be expensive/unstable on some guests; allow disabling it at runtime.
//
void
IntLixRootkitSetSocketCvEnabled(
    _In_ BOOLEAN Enabled
    );

BOOLEAN
IntLixRootkitIsSocketCvEnabled(
    void
    );

//
// Monitoring profile control/query.
//
// When auto is enabled, the profile is periodically derived from the current modifier trust states
// (Suspect -> Aggressive, Monitored/Unknown -> Normal, all Benign/Kernel -> Relaxed).
//
void
IntLixRootkitSetMonitorProfileAuto(
    _In_ BOOLEAN Enabled
    );

BOOLEAN
IntLixRootkitIsMonitorProfileAutoEnabled(
    void
    );

void
IntLixRootkitSetMonitorProfile(
    _In_ LIX_RK_MONITOR_PROFILE Profile
    );

LIX_RK_MONITOR_PROFILE
IntLixRootkitGetMonitorProfile(
    void
    );

INTSTATUS
IntLixRootkitGetMonitorProfileStatus(
    _Out_ LIX_RK_MONITOR_PROFILE_STATUS *Status
    );

//
// Event notification entry points.
// These are called from detour / hook callbacks and should keep the
// work done on the hot path minimal (typically just buffering state
// for later analysis).
//

//
// Cross‑view 调度请求:
//  - 由静态锚点 / EPT WRITE 回调在可疑写入发生时调用, 仅设置一个轻量级的 pending
//    标志; 实际的 CV‑1/CV‑2 检查仍然在 IntLixRootkitPeriodicCheck 中集中执行。
//
void
IntLixRootkitRequestProcessCrossView(
    _In_ DWORD TriggerFlags
    );

// CV‑4 (module visibility) cross-view scheduling.
void
IntLixRootkitRequestModuleCrossView(
    _In_ DWORD TriggerFlags
    );

// CV‑7 (socket visibility) cross-view scheduling.
void
IntLixRootkitRequestSocketCrossView(
    _In_ DWORD TriggerFlags
    );

void
IntLixRootkitRequestSocketTruthSnapshot(
    _In_ DWORD TriggerFlags
    );

void
IntLixRootkitRequestKernelGhostCrossView(
    _In_ DWORD TriggerFlags
    );

// Scoped cross-view scheduling (Scope == NULL => keep default full-scan behavior).
// Scope contents are copied; the caller does not need to keep it alive.
void
IntLixRootkitRequestProcessCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    );

void
IntLixRootkitRequestModuleCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    );

void
IntLixRootkitRequestSocketCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    );

void
IntLixRootkitRequestKernelGhostCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope,
    _In_ DWORD TriggerFlags
    );

// Notified when lixcred detects a credential integrity violation for a task
// (struct cred hash mismatch vs baseline). This allows the rootkit module
// to record the same fact作为 CV‑3 视图中的“不一致事件”，统一输出到
// EVENT_ROOTKIT_VIOLATION 流中。
void
IntLixRootkitOnCredIntegrityViolation(
    _In_ const LIX_TASK_OBJECT *Task
    );

// Notified when the Linux kernel commit_creds() function is executed.
// Parameters are guest virtual addresses; they are intentionally kept
// generic so that the implementation can decide how much semantic
// decoding it wants to perform.
void
IntLixRootkitOnCommitCreds(
    _In_ QWORD TaskGva,
    _In_ QWORD OldCredGva,
    _In_ QWORD NewCredGva,
    _In_ QWORD CallerRip
    );

// 轻量行为记录版的 commit_creds 通知：不解析 cred/模块，只做最小化计数/日志。
void
IntLixRootkitOnCommitCredsLite(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD CallerRip
    );

// Notified when kallsyms_lookup_name is invoked inside the guest kernel.
//  - Task may be NULL if当前 task 无法解析；
//  - NameGva 为被查询的符号名字符串 GVA；
//  - CallerRip 为发起查询的指令地址，可用来解析来源模块。
void
IntLixRootkitOnKsymLookup(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD NameGva,
    _In_ QWORD CallerRip
    );

// Netfilter hook registration/unregistration behavior view (CV-8):
//  - Task may be NULL if current task cannot be resolved;
//  - NetGva 为 struct net * 指针 (通常 init_net 或其它 netns);
//  - OpsGva 为 const struct nf_hook_ops * 指针;
//  - CallerRip 为触发 nf_register_net_hook/nf_unregister_net_hook 的指令地址。
void
IntLixRootkitOnNfRegisterHook(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD NetGva,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    );

void
IntLixRootkitOnNfUnregisterHook(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD NetGva,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    );

// CV‑12 (简化版): 调试/追踪 patch 行为视图。
//  - 当 text_poke/ftrace_write 对某内核模块文本区域打 patch 时, 由 lixguest.c
//    调用该接口通知 rootkit 模块, 以便记录 rkEventSuspiciousHook 事件。
void
IntLixRootkitOnTracePatch(
    _In_ const KERNEL_DRIVER *Drv,
    _In_opt_ const KERNEL_DRIVER *OriginatorDrv,
    _In_ QWORD PatchGva,
    _In_ WORD PatchLength,
    _In_ QWORD CallerRip,
    _In_ BOOLEAN IsFtrace
    );

// Tracing registration behavior view (ftrace/kprobe):
//  - Task may be NULL if current task cannot be resolved;
//  - Ops/Kprobe/Kretprobe pointers are guest virtual addresses;
//  - CallerRip is the return address into the original caller (not the detour RIP).
void
IntLixRootkitOnFtraceRegisterFunction(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    );

void
IntLixRootkitOnFtraceUnregisterFunction(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD OpsGva,
    _In_ QWORD CallerRip
    );

void
IntLixRootkitOnKprobeRegister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KprobeGva,
    _In_ QWORD CallerRip
    );

void
IntLixRootkitOnKprobeUnregister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KprobeGva,
    _In_ QWORD CallerRip
    );

void
IntLixRootkitOnKretprobeRegister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KretprobeGva,
    _In_ QWORD CallerRip
    );

void
IntLixRootkitOnKretprobeUnregister(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD KretprobeGva,
    _In_ QWORD CallerRip
    );

// CV‑11: eBPF 行为视图 (有限监控版)。
//  - Task     : 当前 task_struct (若可解析, 否则 NULL)；
//  - Cmd      : sys_bpf 命令号 (BPF_CMD)；
//  - AttrGva  : union bpf_attr * 的 GVA (当前实现中仅用于调试/可视化)；
//  - CallerRip: 调用 sys_bpf 的 RIP (用户态地址)。
void
IntLixRootkitOnBpfSyscall(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ DWORD Cmd,
    _In_ QWORD AttrGva,
    _In_ QWORD CallerRip
    );

// CV‑1b (真实 /proc 视图): 通过 getdents64 detour 上报的目录读取行为。
//  - Task       : 当前 task_struct (若可解析, 否则 NULL);
//  - Fd         : 被读目录的文件描述符;
//  - DirentGva  : 用户缓冲区的 GVA (struct linux_dirent64 数组开头);
//  - Count      : 用户请求的缓冲区大小 (字节数)。
void
IntLixRootkitOnGetdents64(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _In_ QWORD Fd,
    _In_ QWORD DirentGva,
    _In_ DWORD Count
    );

//
// 真实 /proc 视图快照:
//  - 若已有最近一次 (/proc) getdents64 解析得到的 PID 集合, 返回指针与时间戳;
//  - 若尚未构建或已过期, 返回 FALSE。
//
BOOLEAN
IntLixRkRealProcViewSnapshot(
    _Outptr_ const LIX_RK_PROCFS_VIEW **View,
    _Out_opt_ QWORD *LastRefreshTick
    );

void
IntLixRkModulePhysAddOrUpdate(
    _In_ QWORD ModuleGva,
    _In_ QWORD CoreBase,
    _In_ DWORD CoreSize,
    _In_opt_z_ const CHAR *Name
    );

void
IntLixRkModulePhysRemove(
    _In_ QWORD ModuleGva
    );

// 将独立维护的物理模块视图填充到 CV-4 视图中。
void
IntLixRkModulePhysPopulateView(
    _Inout_ LIX_RK_MODULE_VIEWS *Views,
    _In_ DWORD Capacity,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

#endif // _LIXROOTKIT_H_
