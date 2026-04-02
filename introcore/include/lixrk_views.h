/*
 * Linux rootkit cross‑view subsystem – public interface.
 *
 * This header exposes minimal data structures & APIs used by the Linux
 * rootkit module to build process/module cross‑views. The initial
 * implementation focuses on collecting basic counts & identifiers;
 * full DKOM detection logic will be added incrementally.
 */

#ifndef _LIXRK_VIEWS_H_
#define _LIXRK_VIEWS_H_

#include "introcore.h"
#include "lixprocess.h"
#include "lixmodule.h"
#include "lixguest.h"

//
// Scan scope (NULL => default full scan).
//
// The scope structure is used to limit cross-view builders/detectors to a subset of objects/regions
// relevant to a given modifier/event (for performance and noise control).
//
typedef enum _LIX_RK_SCAN_SCOPE_TYPE
{
    lixRkScopeNone          = 0,
    lixRkScopeProcess       = 1,
    lixRkScopeModule        = 2,
    lixRkScopeSocket        = 3,
    lixRkScopeKernelVaRange = 4,
} LIX_RK_SCAN_SCOPE_TYPE;

#define LIX_RK_SCAN_SCOPE_VERSION  1u

typedef struct _LIX_RK_SCAN_SCOPE
{
    DWORD                   Version;     ///< Must be #LIX_RK_SCAN_SCOPE_VERSION.
    LIX_RK_SCAN_SCOPE_TYPE  Type;
    DWORD                   Flags;       ///< Reserved for future use.

    // Optional hint: which modifier triggered this scoped scan.
    QWORD                   ModifierId;

    union
    {
        struct
        {
            DWORD           Pid;        ///< 0 => ignore.
            QWORD           TaskGva;     ///< 0 => ignore.
        } Process;

        struct
        {
            QWORD           ModuleGva;   ///< 0 => ignore.
            QWORD           CoreBase;    ///< 0 => ignore.
            DWORD           CoreSize;    ///< 0 => ignore.
            CHAR            Name[LIX_MODULE_NAME_LEN]; ///< Optional module name hint.
        } Module;

        struct
        {
            QWORD           SockGva;     ///< 0 => ignore.
            DWORD           Pid;         ///< 0 => ignore.
        } Socket;

        struct
        {
            QWORD           Start;       ///< Inclusive start.
            QWORD           End;         ///< Exclusive end; must be > Start.
        } KernelVa;
    };
} LIX_RK_SCAN_SCOPE;

static __inline BOOLEAN
IntLixRkScopeIsEmpty(
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    return (NULL == Scope) || (Scope->Type == lixRkScopeNone) || (Scope->Version != LIX_RK_SCAN_SCOPE_VERSION);
}

//
// Process views.
//

typedef struct _LIX_RK_PROCESS_ENTRY
{
    QWORD   TaskGva;        ///< task_struct 的 GVA
    DWORD   Pid;            ///< PID
    DWORD   Tgid;           ///< 线程组 ID
    QWORD   Cr3;            ///< 该任务的 CR3
    BOOLEAN KernelMode;     ///< 是否内核线程
    BYTE    Source;         ///< 来源标志: bit0=生命周期视图(gLixTasks), bit1=runqueue 近似视图
} LIX_RK_PROCESS_ENTRY;


typedef struct _LIX_RK_PROCESS_VIEWS
{
    DWORD               LogicalCount;   ///< 逻辑视图中任务数量（init_task -> tasks 链表）
    DWORD               PhysicalCount;  ///< 物理视图中任务数量（后续用于 slab/runqueue）

    LIX_RK_PROCESS_ENTRY *Logical;      ///< 逻辑视图条目数组
    LIX_RK_PROCESS_ENTRY *Physical;     ///< 物理视图条目数组（当前实现中为占位）
} LIX_RK_PROCESS_VIEWS;


INTSTATUS
IntLixRkBuildProcessViews(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

INTSTATUS
IntLixRkBuildProcessViewsPaged(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

INTSTATUS
IntLixRkInitProcessViews(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

INTSTATUS
IntLixRkProcessViewsCollectPhysicalPaged(
    _Inout_ LIX_RK_PROCESS_VIEWS *Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

void
IntLixRkFreeProcessViews(
    _Inout_ LIX_RK_PROCESS_VIEWS **Views
    );


//
// Procfs 视图: 通过纯 HV 方式构建的“理想 /proc 进程列表视图”。
// 当前实现直接基于内核 tasklist (init_task -> tasks 链表) 采集所有用户态
// 进程的 PID 集合, 可视为“在不存在用户态 hook 的情况下 /proc 下应当出现的
// PID 列表”。后续可以在不改变接口的前提下, 将其实现替换为基于 getdents/
// filldir detour 的“实际 /proc 视图”。
//

typedef struct _LIX_RK_PROCFS_VIEW
{
    DWORD  Count;     ///< 视图中 PID 的数量
    DWORD *Pids;      ///< PID 数组, 长度为 Count
} LIX_RK_PROCFS_VIEW;


INTSTATUS
IntLixRkBuildProcfsView(
    _Out_ LIX_RK_PROCFS_VIEW **View,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

void
IntLixRkFreeProcfsView(
    _Inout_ LIX_RK_PROCFS_VIEW **View
    );


//
// Module views.
//

typedef struct _LIX_RK_MODULE_ENTRY
{
    QWORD   ModuleGva;      ///< struct module / KERNEL_DRIVER 关联的核心地址
    QWORD   CoreBase;       ///< 模块核心代码段起始地址
    DWORD   CoreSize;       ///< 核心代码段大小

    CHAR    Name[LIX_MODULE_NAME_LEN]; ///< 模块名（以 0 结尾，若可用）
    CHAR    KobjName[64];   ///< sysfs kobject 名（若可用）
    CHAR    KobjParent[64]; ///< sysfs kobject 父节点名（若可用）
} LIX_RK_MODULE_ENTRY;


typedef struct _LIX_RK_MODULE_VIEWS
{
    DWORD               LogicalCount;   ///< 逻辑视图中模块数量（modules 链表）
    DWORD               PhysicalCount;  ///< 物理视图中模块数量（KERNEL_DRIVER / detour / 扫描等）
    DWORD               SysfsCount;     ///< sysfs 视图中模块数量（module_kset kobject 列表）

    LIX_RK_MODULE_ENTRY *Logical;       ///< 逻辑视图条目数组
    LIX_RK_MODULE_ENTRY *Physical;      ///< 物理视图条目数组（当前实现中为占位）
    LIX_RK_MODULE_ENTRY *Sysfs;         ///< sysfs 视图条目数组（可选，缺少符号时为空）
} LIX_RK_MODULE_VIEWS;


INTSTATUS
IntLixRkBuildModuleViews(
    _Out_ LIX_RK_MODULE_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

void
IntLixRkFreeModuleViews(
    _Inout_ LIX_RK_MODULE_VIEWS **Views
    );

// 模块 exec 扫描是否仍在进行（用于抑制逻辑缺失类差集）。
BOOLEAN
IntLixRkModuleExecScanInProgress(
    void
    );


//
// Socket views (CV‑7: Socket DKOM).
//

typedef struct _LIX_RK_SOCKET_ENTRY
{
    QWORD   SockGva;        ///< struct sock 的 GVA

    DWORD   Pid;            ///< 首次观察到该 socket 的拥有进程 PID（来自 FD 视图）
    QWORD   TaskGva;        ///< 对应 task_struct 的 GVA（如可解析）

    DWORD   LocalIp4;       ///< 本地 IPv4 地址 (network byte order, 仅用于日志；若非 IPv4 则为 0)
    DWORD   RemoteIp4;      ///< 远端 IPv4 地址
    WORD    LocalPort;      ///< 本地端口 (network byte order)
    WORD    RemotePort;     ///< 远端端口 (network byte order)

    BYTE    AddressFamily;  ///< 地址族 (AF_INET/AF_INET6 等)
    BYTE    State;          ///< 协议状态 (见 LIX_SOCK_STATE 枚举; UDP 可置 0)
} LIX_RK_SOCKET_ENTRY;


typedef struct _LIX_RK_SOCKET_VIEWS
{
    DWORD               LogicalCount;   ///< 逻辑视图: 协议哈希表 (tcp_hashinfo / udp_table) 中的 sock
    DWORD               PhysicalCount;  ///< 物理视图: 从进程 FD/生命周期视图中枚举到的 sock

    LIX_RK_SOCKET_ENTRY *Logical;       ///< 逻辑视图条目数组
    LIX_RK_SOCKET_ENTRY *Physical;      ///< 物理视图条目数组
} LIX_RK_SOCKET_VIEWS;


INTSTATUS
IntLixRkBuildSocketViews(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

//
// P0-4: CV-7 stability/perf helpers.
//  - Allow building a socket view window in batches, so we can spread FD scanning across timer ticks.
//  - The caller owns the returned Views and must free it with IntLixRkFreeSocketViews.
//
INTSTATUS
IntLixRkInitSocketViews(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_ BOOLEAN IncludeLogical
    );

INTSTATUS
IntLixRkSocketViewsCollectPhysicalPaged(
    _Inout_ LIX_RK_SOCKET_VIEWS *Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *TaskCursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

INTSTATUS
IntLixRkBuildSocketViewsPhysicalOnly(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

void
IntLixRkFreeSocketViews(
    _Inout_ LIX_RK_SOCKET_VIEWS **Views
    );

INTSTATUS
IntLixRkBuildSocketViewsPaged(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *TaskCursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );

INTSTATUS
IntLixRkBuildProcessViewsPagedLogicalOnly(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    );


#endif // _LIXRK_VIEWS_H_
