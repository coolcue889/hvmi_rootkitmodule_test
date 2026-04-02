/*
 * Linux rootkit detector – cross‑view diff rules (skeleton).
 *
 * This header declares simple cross‑view diff detectors for processes and
 * modules. The initial implementation only performs a naive set difference
 * between logical and physical views and emits Rootkit events for any
 * entries present in the physical view but missing from the logical one.
 */

#ifndef _LIXRK_DETECTOR_H_
#define _LIXRK_DETECTOR_H_

#include "introcore.h"
#include "lixrk_views.h"

//
// P0-1/P0-2: unified evidence context for cross-view scans.
// Rootkit periodic scheduling sets a per-CV run context (trigger flags + correlation id),
// which is then used by detectors/reporters to fill EVENT_ROOTKIT_VIOLATION.Evidence consistently.
//
void
IntLixRkCvSetCurrentRunContext(
    _In_ DWORD CvId,
    _In_ DWORD TriggerFlags,
    _In_ QWORD CorrelationId
    );

void
IntLixRkCvReportSummary(
    _In_ DWORD CvId,
    _In_opt_z_ const CHAR *CvName
    );

// CV‑1: 进程可见性交叉视图 (tasklist / PID 视图 / runqueue)。
//  - 主要用于检测进程 DKOM 隐藏 (rkEventHiddenProcess) 以及视图不同步。
INTSTATUS
IntLixRkDetectProcessCrossView(
    _In_ const LIX_RK_PROCESS_VIEWS *Views
    );

INTSTATUS
IntLixRkDetectCredCrossViewPaged(
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed
    );

INTSTATUS
IntLixRkDetectCredTemplateAbusePaged(
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed
    );

INTSTATUS
IntLixRkProcessPendingAgeout(
    void
    );

void
IntLixRkPendingHiddenProcessFlush(
    void
    );

void
IntLixRkPendingCredShareFlush(
    void
    );

void
IntLixRkPendingCv1DesyncFlush(
    void
    );

void
IntLixRkPendingHiddenSocketFlush(
    void
    );

INTSTATUS
IntLixRkReportSocketTruthSnapshot(
    _In_ const LIX_RK_SOCKET_VIEWS *Views
    );

INTSTATUS
IntLixRkDetectTasklistVsProcfs(
    void
    );

INTSTATUS
IntLixRkDetectTasklistVsProcfsScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

INTSTATUS
IntLixRkDetectSuspiciousTaskFlags(
    void
    );

// 模块交叉视图 (modules 链表 / 内部驱动列表)。
//  - 用于检测隐藏模块 (rkEventHiddenModule)。
INTSTATUS
IntLixRkDetectModuleCrossView(
    _In_ const LIX_RK_MODULE_VIEWS *Views
    );

//
// CV‑4 cold-start physical fixup:
//  - 扫描模块映射区，按 struct module 特征识别“已存在但不在 modules 链表中的模块”，
//    并将其补充进 CV‑4 物理视图（用于 HVMI 附着前已隐藏模块的场景）。
//
INTSTATUS
IntLixRkColdStartModulePhysicalFixup(
    void
    );

// CV‑2: 内核布局 (kernel text + modules) vs 页表交叉视图:
//  - 视图 K1: gLixGuest->Layout.CodeStart/End + 所有已知模块的 BaseVa/Size;
//  - 视图 K2: SystemCr3 下所有“可执行且内核态”的页面;
//  - 差集 K2\K1: 不属于任何合法 text/module 的可执行内核页, 视为 kernel ghost code。
INTSTATUS
IntLixRkDetectVmaPtCrossView(
    void
    );

// Scoped CV-2 (kernel ghost): if Scope is NULL/empty -> full scan, otherwise
// allow limiting the scan to a kernel VA range (Scope->Type == lixRkScopeKernelVaRange).
INTSTATUS
IntLixRkDetectVmaPtCrossViewScoped(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

// CV‑3: 凭据/安全上下文交叉视图:
//  - 利用 lixcred 模块的完整性检查结果 (Task->Dpi.StolenTokens) 作为一条视图,
//    结合当前进程列表, 识别“被标记为 token stolen 的进程集合”这一异常安全上下文视图;
//  - 发现异常时发出 rkEventCredSuspiciousShare, 作为 CV‑3 视图不一致的记录。
INTSTATUS
IntLixRkDetectCredCrossView(
    void
    );

// CV‑7: Socket DKOM 交叉视图:
//  - 视图 A: 协议哈希表视图 (tcp_hashinfo / udp_table) 中的 struct sock 集合;
//  - 视图 B: 生命周期/FD 视图 – 从进程 task_struct.files->fdt->fd[] 可达的 socket;
//  - 规则: (B \ A) 代表“从 FD 可见但从协议哈希表不可见”的连接, 作为隐藏 socket 候选,
//           使用 rkEventHiddenSocket 记录。
INTSTATUS
IntLixRkDetectSocketCrossView(
    _Inout_ LIX_RK_SOCKET_VIEWS *Views
    );

// CV‑9: 凭据模板/状态视图:
//  - 视图 A: 全局 init_cred 模板 (struct cred) – 通过符号解析获得其 GVA;
//  - 视图 B: 各进程 task_struct.cred 指向的 cred 实例;
//  - 规则: 若发现有大量用户态进程直接共享全局 init_cred 模板, 则认为存在
//          “模板滥用/批量 root cred” 的高风险场景, 通过 rkEventCredSuspiciousShare
//          记录一次 CV‑9 视图异常。
INTSTATUS
IntLixRkDetectCredTemplateAbuse(
    void
    );

// CV‑10: LSM hook 视图:
//  - 视图 A: security_hook_heads 中各 hook 链表 (struct security_hook_list);
//  - 视图 B: 模块视图 – 每个 hook 回调函数来自哪个 KERNEL_DRIVER;
//  - 规则: 未信任/非 kernel 模块在任意 LSM hook 链上注册回调时, 记录一次行为事件
//          (rkEventSuspiciousHook, RuleId="RK-LSM-HOOK")。
INTSTATUS
IntLixRkDetectLsmHooks(
    void
    );

#endif // _LIXRK_DETECTOR_H_
