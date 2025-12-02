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
    _Out_ LIX_RK_PROCESS_VIEWS **Views
    );

void
IntLixRkFreeProcessViews(
    _Inout_ LIX_RK_PROCESS_VIEWS **Views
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
} LIX_RK_MODULE_ENTRY;


typedef struct _LIX_RK_MODULE_VIEWS
{
    DWORD               LogicalCount;   ///< 逻辑视图中模块数量（modules 链表）
    DWORD               PhysicalCount;  ///< 物理视图中模块数量（module_alloc / 扫描等）

    LIX_RK_MODULE_ENTRY *Logical;       ///< 逻辑视图条目数组
    LIX_RK_MODULE_ENTRY *Physical;      ///< 物理视图条目数组（当前实现中为占位）
} LIX_RK_MODULE_VIEWS;


INTSTATUS
IntLixRkBuildModuleViews(
    _Out_ LIX_RK_MODULE_VIEWS **Views
    );

void
IntLixRkFreeModuleViews(
    _Inout_ LIX_RK_MODULE_VIEWS **Views
    );


#endif // _LIXRK_VIEWS_H_
