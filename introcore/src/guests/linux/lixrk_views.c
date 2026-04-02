/*
 * Linux rootkit cross‑view subsystem – skeleton implementation.
 *
 * This file currently builds lightweight process/module views:
 *  - process logical view is populated from the internal LIX_TASK_OBJECT
 *    list (IntLixTaskIterateTasks);
 *  - module logical view is populated from the KERNEL_DRIVER list
 *    (IntLixDrvIterateList);
 *  - physical views are kept as simple copies/place‑holders for now.
 *
 * The goal is to wire the plumbing needed by the rootkit detector; full
 * DKOM detection logic (logical vs physical diff) will be added later.
 */

#include "lixrk_views.h"

#include "drivers.h"
#include "memtags.h"
#include "guests.h"
#include "lixnet.h"
#include "lixddefs.h"
#include "lixksym.h"
#include "lixrootkit.h"
#include "introcore.h"

// 模块映射区页表扫描的分批状态
static QWORD   gModExecScanStart = 0;
static QWORD   gModExecScanEnd   = 0;
static QWORD   gModExecScanCur   = 0;
static BOOLEAN gModExecScanActive = FALSE;

#define LIX_RK_MODULE_EXEC_SCAN_ENABLED       1       // 启用 exec_scan，补充 CV-4/CV-2 的可执行页视图覆盖
#define LIX_RK_MODULE_EXEC_PAGES_PER_ROUND   1024u   // 每轮最多扫描页数（约 4MB）
#ifndef LIX_MODULE_MAP_START
#define LIX_MODULE_MAP_START    0xffffffffa0000000ULL
#define LIX_MODULE_MAP_END      0xfffffffffeffffffULL
#endif


//
// Process cross‑view.
//

typedef struct _LIX_RK_PROCESS_BUILD_CTX
{
    LIX_RK_PROCESS_VIEWS *Views;
    DWORD                 Capacity;
    const LIX_RK_SCAN_SCOPE *Scope;
} LIX_RK_PROCESS_BUILD_CTX;

// 分批扫描开关，默认启用。
static const BOOLEAN gLixRkPagingEnabled = TRUE;


// Global, single‑use context used while building process views.
static LIX_RK_PROCESS_BUILD_CTX gProcBuildCtx = { 0 };


//
// Procfs (/proc) 视图构建上下文。
//

typedef struct _LIX_RK_PROCFS_BUILD_CTX
{
    LIX_RK_PROCFS_VIEW *View;
    DWORD               Capacity;
    const LIX_RK_SCAN_SCOPE *Scope;
} LIX_RK_PROCFS_BUILD_CTX;

static LIX_RK_PROCFS_BUILD_CTX gProcfsBuildCtx = { 0 };


static INTSTATUS
IntLixRkProcessCollectCallback(
    _In_ LIX_TASK_OBJECT *Task
    )
{
    LIX_RK_PROCESS_BUILD_CTX *ctx = &gProcBuildCtx;

    if (NULL == ctx->Views || NULL == ctx->Views->Physical)
    {
        return INT_STATUS_SUCCESS;
    }

    // Optional scoped filter: only keep the requested PID/TGID/task.
    if (!IntLixRkScopeIsEmpty(ctx->Scope) && ctx->Scope->Type == lixRkScopeProcess)
    {
        const LIX_RK_SCAN_SCOPE *s = ctx->Scope;
        if (s->Process.TaskGva != 0 && Task->Gva != s->Process.TaskGva)
        {
            return INT_STATUS_SUCCESS;
        }

        if (s->Process.Pid != 0)
        {
            const DWORD want = s->Process.Pid;
            if (Task->Pid != want && Task->Tgid != want)
            {
                return INT_STATUS_SUCCESS;
            }
        }
    }

    for (DWORD i = 0; i < ctx->Views->PhysicalCount; i++)
    {
        LIX_RK_PROCESS_ENTRY *existing = &ctx->Views->Physical[i];
        if (existing->TaskGva == Task->Gva)
        {
            existing->Pid        = Task->Pid;
            existing->Tgid       = Task->Tgid;
            existing->Cr3        = Task->Cr3;
            existing->KernelMode = Task->KernelMode ? TRUE : FALSE;
            existing->Source    |= 0x01;   // 标记为来自生命周期视图（gLixTasks）
            return INT_STATUS_SUCCESS;
        }
    }

    if (ctx->Views->PhysicalCount >= ctx->Capacity)
    {
        // Should not happen under normal circumstances; we just stop collecting.
        return INT_STATUS_SUCCESS;
    }

    LIX_RK_PROCESS_ENTRY *entry = &ctx->Views->Physical[ctx->Views->PhysicalCount++];

    entry->TaskGva    = Task->Gva;
    entry->Pid        = Task->Pid;
    entry->Tgid       = Task->Tgid;
    entry->Cr3        = Task->Cr3;
    entry->KernelMode = Task->KernelMode ? TRUE : FALSE;
    entry->Source    |= 0x01;   // 标记为来自生命周期视图（gLixTasks）

    return INT_STATUS_SUCCESS;
}

static INTSTATUS
IntLixRkProcessLogicalCollectFromInternalCallback(
    _In_ LIX_TASK_OBJECT *Task
    )
{
    LIX_RK_PROCESS_BUILD_CTX *ctx = &gProcBuildCtx;

    if (NULL == ctx->Views || NULL == ctx->Views->Logical)
    {
        return INT_STATUS_SUCCESS;
    }

    // Optional scoped filter: only keep the requested PID/TGID/task.
    if (!IntLixRkScopeIsEmpty(ctx->Scope) && ctx->Scope->Type == lixRkScopeProcess)
    {
        const LIX_RK_SCAN_SCOPE *s = ctx->Scope;
        if (s->Process.TaskGva != 0 && Task->Gva != s->Process.TaskGva)
        {
            return INT_STATUS_SUCCESS;
        }

        if (s->Process.Pid != 0)
        {
            const DWORD want = s->Process.Pid;
            if (Task->Pid != want && Task->Tgid != want)
            {
                return INT_STATUS_SUCCESS;
            }
        }
    }

    for (DWORD i = 0; i < ctx->Views->LogicalCount; i++)
    {
        if (ctx->Views->Logical[i].TaskGva == Task->Gva)
        {
            return INT_STATUS_SUCCESS;
        }
    }

    if (ctx->Views->LogicalCount >= ctx->Capacity)
    {
        return INT_STATUS_SUCCESS;
    }

    LIX_RK_PROCESS_ENTRY *entry = &ctx->Views->Logical[ctx->Views->LogicalCount++];
    memzero(entry, sizeof(*entry));

    entry->TaskGva    = Task->Gva;
    entry->Pid        = Task->Pid;
    entry->Tgid       = Task->Tgid;
    entry->Cr3        = Task->Cr3;
    entry->KernelMode = Task->KernelMode ? TRUE : FALSE;
    entry->Source     = 0x01;

    return INT_STATUS_SUCCESS;
}


static void
IntLixRkModuleAddExecScan(
    _Inout_ LIX_RK_MODULE_VIEWS *Views,
    _In_ DWORD Capacity
    )
{
    if (!LIX_RK_MODULE_EXEC_SCAN_ENABLED)
    {
        return;
    }

    if (NULL == Views || NULL == Views->Physical)
    {
        return;
    }

    // 初始化扫描窗口（仅在未激活时计算一次）。
    if (!gModExecScanActive)
    {
        if (0 == Views->PhysicalCount)
        {
            //
            // 冷启动场景: 当前尚未从 KERNEL_DRIVER/物理视图中解析出任何模块，
            // 但为了捕获 HVMI 附着前就已加载且被隐藏的模块代码，先对整个
            // 模块映射区做一次“自底向上”的可执行页扫描。
            //
            gModExecScanStart = LIX_MODULE_MAP_START;
            gModExecScanEnd   = LIX_MODULE_MAP_END;
        }
        else
        {
            QWORD minBase = (QWORD)(-1);
            QWORD maxEnd  = 0;
            for (DWORD i = 0; i < Views->PhysicalCount; i++)
            {
                QWORD base = Views->Physical[i].CoreBase;
                QWORD end  = base + Views->Physical[i].CoreSize;
                if (base < minBase) minBase = base;
                if (end  > maxEnd)  maxEnd  = end;
            }

            if (minBase == (QWORD)(-1) || maxEnd <= minBase)
            {
                return;
            }

            const QWORD windowPad   = 16 * ONE_MEGABYTE;
            gModExecScanStart = (minBase > windowPad) ? (minBase - windowPad) : minBase;
            gModExecScanEnd   = maxEnd + windowPad;
        }

        if (gModExecScanStart < LIX_MODULE_MAP_START) gModExecScanStart = LIX_MODULE_MAP_START;
        if (gModExecScanEnd   > LIX_MODULE_MAP_END)   gModExecScanEnd   = LIX_MODULE_MAP_END;

        gModExecScanCur    = gModExecScanStart & PAGE_MASK;
        gModExecScanActive = TRUE;
    }

    if (!gModExecScanActive)
    {
        return;
    }

    DWORD pagesScanned = 0;
    while (gModExecScanCur < gModExecScanEnd &&
           pagesScanned < LIX_RK_MODULE_EXEC_PAGES_PER_ROUND &&
           Views->PhysicalCount < Capacity)
    {
        VA_TRANSLATION tr = {0};
        INTSTATUS status = IntTranslateVirtualAddressEx(gModExecScanCur, gGuest.Mm.SystemCr3, TRFLG_NONE, &tr);
        if (INT_SUCCESS(status))
        {
            const QWORD PTE_NX = (1ull << 63);
            if ((tr.Flags & PML4_P) && 0 == (tr.Flags & PTE_NX))
            {
                BOOLEAN covered = FALSE;
                for (DWORD i = 0; i < Views->PhysicalCount; i++)
                {
                    QWORD base = Views->Physical[i].CoreBase;
                    QWORD end  = base + Views->Physical[i].CoreSize;
                    if (gModExecScanCur >= base && gModExecScanCur < end)
                    {
                        covered = TRUE;
                        break;
                    }
                }

                if (!covered)
                {
                    LIX_RK_MODULE_ENTRY *dst = &Views->Physical[Views->PhysicalCount++];
                    memzero(dst, sizeof(*dst));
                    dst->CoreBase  = gModExecScanCur;
                    dst->CoreSize  = PAGE_SIZE;
                    dst->ModuleGva = 0;
                    strncpy(dst->Name, "exec_scan", sizeof(dst->Name) - 1);
                }
            }
        }

        gModExecScanCur += PAGE_SIZE;
        pagesScanned++;
    }

    if (gModExecScanCur >= gModExecScanEnd || Views->PhysicalCount >= Capacity)
    {
        gModExecScanActive = FALSE;
        gModExecScanStart = gModExecScanEnd = gModExecScanCur = 0;
    }
}

BOOLEAN
IntLixRkModuleExecScanInProgress(
    void
    )
{
    return gModExecScanActive;
}

static void
IntLixRkFillKobjInfo(
    _In_ QWORD ModuleGva,
    _Inout_ LIX_RK_MODULE_ENTRY *Entry
    )
{
    if (NULL == Entry || 0 == ModuleGva)
    {
        return;
    }

    //
    // module->mkobj is an embedded struct module_kobject, not a pointer.
    // Therefore, MkobjOffset is an in-struct offset and must not be dereferenced.
    //
    const QWORD mkobjOffset = LIX_FIELD(Module, Mkobj);
    if (0 == mkobjOffset)
    {
        // mkobj is not expected to be at offset 0; treat 0 as "not available".
        return;
    }

    QWORD kobj = ModuleGva + mkobjOffset + LIX_FIELD(ModuleKobject, Kobj);
    QWORD namePtr = 0;
    if (INT_SUCCESS(IntKernVirtMemFetchQword(kobj + LIX_FIELD(Kobject, Name), &namePtr)) &&
        IS_KERNEL_POINTER_LIX(namePtr))
    {
        (void)IntKernVirtMemRead(namePtr, sizeof(Entry->KobjName) - 1, Entry->KobjName, NULL);
        Entry->KobjName[sizeof(Entry->KobjName) - 1] = '\0';
    }

    QWORD parentKobj = 0;
    if (INT_SUCCESS(IntKernVirtMemFetchQword(kobj + LIX_FIELD(Kobject, Parent), &parentKobj)) &&
        IS_KERNEL_POINTER_LIX(parentKobj))
    {
        QWORD parentNamePtr = 0;
        if (INT_SUCCESS(IntKernVirtMemFetchQword(parentKobj + LIX_FIELD(Kobject, Name), &parentNamePtr)) &&
            IS_KERNEL_POINTER_LIX(parentNamePtr))
        {
            (void)IntKernVirtMemRead(parentNamePtr, sizeof(Entry->KobjParent) - 1, Entry->KobjParent, NULL);
            Entry->KobjParent[sizeof(Entry->KobjParent) - 1] = '\0';
        }
    }
}

//
// Procfs 视图构建回调: 直接遍历 init_task->tasks 链表, 收集所有“用户态进程”的
// PID 集合, 作为当前阶段的“理想 /proc 视图”。这里不依赖用户态 agent, 也不依赖
// getdents/filldir detour, 完全基于 HV 对 task_struct 的解析。
//
static INTSTATUS
IntLixRkProcfsCollectCallback(
    _In_ QWORD TaskStructGva,
    _In_ QWORD Aux
    )
{
    UNREFERENCED_PARAMETER(Aux);

    LIX_RK_PROCFS_BUILD_CTX *ctx = &gProcfsBuildCtx;

    if (NULL == ctx->View || NULL == ctx->View->Pids)
    {
        return INT_STATUS_SUCCESS;
    }

    if (ctx->View->Count >= ctx->Capacity)
    {
        // 视图已满, 后续 PID 将被静默截断, 以避免异常负载导致内存/时间开销失控。
        return INT_STATUS_SUCCESS;
    }

    if (!IS_KERNEL_POINTER_LIX(TaskStructGva))
    {
        return INT_STATUS_SUCCESS;
    }

    INTSTATUS status;
    DWORD     pid = 0;
    QWORD     mm  = 0;

    status = IntKernVirtMemFetchDword(TaskStructGva + LIX_FIELD(TaskStruct, Pid), &pid);
    if (!INT_SUCCESS(status) || 0 == pid)
    {
        return INT_STATUS_SUCCESS;
    }

    // 通过 mm 是否为 NULL 粗略区分用户态进程 / 内核线程; 仅将用户态进程纳入 /proc 视图。
    status = IntKernVirtMemFetchQword(TaskStructGva + LIX_FIELD(TaskStruct, Mm), &mm);
    if (!INT_SUCCESS(status) || 0 == mm)
    {
        return INT_STATUS_SUCCESS;
    }

    // Optional scoped filter: only keep the requested PID/task.
    if (!IntLixRkScopeIsEmpty(ctx->Scope) && ctx->Scope->Type == lixRkScopeProcess)
    {
        const LIX_RK_SCAN_SCOPE *s = ctx->Scope;
        if (s->Process.TaskGva != 0 && TaskStructGva != s->Process.TaskGva)
        {
            return INT_STATUS_SUCCESS;
        }

        if (s->Process.Pid != 0 && pid != s->Process.Pid)
        {
            return INT_STATUS_SUCCESS;
        }
    }

    // 简单去重: 检查当前 PID 是否已存在于视图中。
    for (DWORD i = 0; i < ctx->View->Count; i++)
    {
        if (ctx->View->Pids[i] == pid)
        {
            return INT_STATUS_SUCCESS;
        }
    }

    ctx->View->Pids[ctx->View->Count++] = pid;

    return INT_STATUS_SUCCESS;
}


//
// Build the logical process view by walking the guest's task list in
// kernel memory (init_task -> tasks + thread lists). This uses the
// existing IntLixTaskIterateGuestTasks helper which enumerates every
// task_struct visible in the kernel list, independently from introcore's
// internal cache (gLixTasks).
//
static INTSTATUS
IntLixRkProcessGuestCollectCallback(
    _In_ QWORD TaskStructGva,
    _In_ QWORD Aux
    )
{
    UNREFERENCED_PARAMETER(Aux);

    LIX_RK_PROCESS_BUILD_CTX *ctx = &gProcBuildCtx;

    if (NULL == ctx->Views || NULL == ctx->Views->Logical)
    {
        return INT_STATUS_SUCCESS;
    }

    if (ctx->Views->LogicalCount >= ctx->Capacity)
    {
        return INT_STATUS_SUCCESS;
    }

    if (!IS_KERNEL_POINTER_LIX(TaskStructGva))
    {
        return INT_STATUS_SUCCESS;
    }

    // Optional scoped filter by task GVA (fast-path, avoids extra reads).
    if (!IntLixRkScopeIsEmpty(ctx->Scope) &&
        ctx->Scope->Type == lixRkScopeProcess &&
        ctx->Scope->Process.TaskGva != 0 &&
        TaskStructGva != ctx->Scope->Process.TaskGva)
    {
        return INT_STATUS_SUCCESS;
    }

    LIX_RK_PROCESS_ENTRY *entry = &ctx->Views->Logical[ctx->Views->LogicalCount];

    memzero(entry, sizeof(*entry));

    entry->TaskGva = TaskStructGva;

    //
    // Best-effort extraction of PID/TGID and kernel/user mode flag
    // directly from the guest task_struct. For the logical view we
    // don't strictly need CR3, since DKOM detection is keyed on
    // TaskGva; we leave Cr3 = 0 for now.
    //
    INTSTATUS status;
    DWORD     pid  = 0;
    DWORD     tgid = 0;
    QWORD     mm   = 0;

    status = IntKernVirtMemFetchDword(TaskStructGva + LIX_FIELD(TaskStruct, Pid), &pid);
    if (INT_SUCCESS(status))
    {
        entry->Pid = pid;
    }

    status = IntKernVirtMemFetchDword(TaskStructGva + LIX_FIELD(TaskStruct, Tgid), &tgid);
    if (INT_SUCCESS(status))
    {
        entry->Tgid = tgid;
    }

    // Optional scoped filter by PID/TGID (pid treated as "process id", so threads are included via TGID match).
    if (!IntLixRkScopeIsEmpty(ctx->Scope) &&
        ctx->Scope->Type == lixRkScopeProcess &&
        ctx->Scope->Process.Pid != 0)
    {
        const DWORD want = ctx->Scope->Process.Pid;
        if (entry->Pid != want && entry->Tgid != want)
        {
            return INT_STATUS_SUCCESS;
        }
    }

    status = IntKernVirtMemFetchQword(TaskStructGva + LIX_FIELD(TaskStruct, Mm), &mm);
    if (INT_SUCCESS(status))
    {
        entry->KernelMode = (0 == mm) ? TRUE : FALSE;
    }
    else
    {
        entry->KernelMode = FALSE;
    }

    entry->Cr3 = 0;

    ctx->Views->LogicalCount++;

    return INT_STATUS_SUCCESS;
}


//
// Augment the physical process view with a lightweight runqueue-style
// snapshot: the task_struct currently running on each CPU. This gives
// us a first approximation of P_rq (tasks that are actively scheduled),
// even if we don't yet enumerate the full runqueue data structures.
//
static void
IntLixRkProcessAugmentPhysicalWithRunqueue(
    _Inout_ LIX_RK_PROCESS_VIEWS *Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views || NULL == Views->Physical)
    {
        return;
    }

    const BOOLEAN scoped = !IntLixRkScopeIsEmpty(Scope) && Scope->Type == lixRkScopeProcess;
    const QWORD scopeTaskGva = scoped ? Scope->Process.TaskGva : 0;
    const DWORD scopePid = scoped ? Scope->Process.Pid : 0;

    for (DWORD cpu = 0; cpu < gGuest.CpuCount; cpu++)
    {
        QWORD tsGva = 0;
        INTSTATUS status = IntLixTaskGetCurrentTaskStruct(cpu, &tsGva);
        if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(tsGva))
        {
            continue;
        }

        if (scopeTaskGva != 0 && tsGva != scopeTaskGva)
        {
            continue;
        }

        // Skip if we already have this task in the physical view.
        BOOLEAN exists = FALSE;
        for (DWORD i = 0; i < Views->PhysicalCount; i++)
        {
            if (Views->Physical[i].TaskGva == tsGva)
            {
                exists = TRUE;
                break;
            }
        }

        if (exists || Views->PhysicalCount >= LIX_PROCESSES_MAX_COUNT)
        {
            continue;
        }

        LIX_RK_PROCESS_ENTRY *entry = &Views->Physical[Views->PhysicalCount];
        memzero(entry, sizeof(*entry));

        entry->TaskGva = tsGva;
        entry->Source  = 0x02;   // 标记为来自 runqueue 近似视图

        // Prefer reusing cached LIX_TASK_OBJECT data when available.
        LIX_TASK_OBJECT *task = IntLixTaskFindByGva(tsGva);
        if (NULL != task)
        {
            entry->Pid        = task->Pid;
            entry->Tgid       = task->Tgid;
            entry->Cr3        = task->Cr3;
            entry->KernelMode = task->KernelMode ? TRUE : FALSE;
        }
        else
        {
            DWORD pid  = 0;
            DWORD tgid = 0;
            QWORD mm   = 0;

            status = IntKernVirtMemFetchDword(tsGva + LIX_FIELD(TaskStruct, Pid), &pid);
            if (INT_SUCCESS(status))
            {
                entry->Pid = pid;
            }

            status = IntKernVirtMemFetchDword(tsGva + LIX_FIELD(TaskStruct, Tgid), &tgid);
            if (INT_SUCCESS(status))
            {
                entry->Tgid = tgid;
            }

            status = IntKernVirtMemFetchQword(tsGva + LIX_FIELD(TaskStruct, Mm), &mm);
            if (INT_SUCCESS(status))
            {
                entry->KernelMode = (0 == mm) ? TRUE : FALSE;
            }
        }

        if (scopePid != 0 && entry->Pid != scopePid && entry->Tgid != scopePid)
        {
            continue;
        }

        Views->PhysicalCount++;
    }
}


INTSTATUS
IntLixRkBuildProcessViews(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;

    LIX_RK_PROCESS_VIEWS *views = NULL;
    INTSTATUS status = IntLixRkInitProcessViews(&views, Scope);
    if (!INT_SUCCESS(status))
    {
        return status;
    }

    LIX_TASK_ITER_CURSOR cursor;
    memzero(&cursor, sizeof(cursor));

    BOOLEAN completed = FALSE;
    do
    {
        status = IntLixRkProcessViewsCollectPhysicalPaged(views,
                                                          LIX_PROCESSES_MAX_COUNT,
                                                          &cursor,
                                                          &completed,
                                                          Scope);
    } while (INT_SUCCESS(status) && !completed);

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeProcessViews(&views);
        return status;
    }

    *Views = views;
    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkInitProcessViews(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;
    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    LIX_RK_PROCESS_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    views->Logical = HpAllocWithTag(sizeof(LIX_RK_PROCESS_ENTRY) * LIX_PROCESSES_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Logical)
    {
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->Physical = HpAllocWithTag(sizeof(LIX_RK_PROCESS_ENTRY) * LIX_PROCESSES_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Physical)
    {
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    gProcBuildCtx.Views    = views;
    gProcBuildCtx.Capacity = LIX_PROCESSES_MAX_COUNT;
    gProcBuildCtx.Scope    = scope;

    INTSTATUS status = IntLixTaskIterateGuestTasks(IntLixRkProcessGuestCollectCallback, 0);

    gProcBuildCtx.Views    = NULL;
    gProcBuildCtx.Capacity = 0;
    gProcBuildCtx.Scope    = NULL;

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeProcessViews(&views);
        return status;
    }

    *Views = views;
    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkProcessViewsCollectPhysicalPaged(
    _Inout_ LIX_RK_PROCESS_VIEWS *Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (0 == MaxTasks)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    if (NULL != Completed)
    {
        *Completed = FALSE;
    }

    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    gProcBuildCtx.Views    = Views;
    gProcBuildCtx.Capacity = LIX_PROCESSES_MAX_COUNT;
    gProcBuildCtx.Scope    = scope;

    BOOLEAN completed = FALSE;
    INTSTATUS status;

    if (!gLixRkPagingEnabled || NULL == Cursor)
    {
        status = IntLixTaskIterateTasks(IntLixRkProcessCollectCallback);
        completed = TRUE;
    }
    else
    {
        status = IntLixTaskIterateTasksPaged(IntLixRkProcessCollectCallback,
                                             MaxTasks,
                                             Cursor,
                                             &completed);
    }

    gProcBuildCtx.Views    = NULL;
    gProcBuildCtx.Capacity = 0;
    gProcBuildCtx.Scope    = NULL;

    if (!INT_SUCCESS(status))
    {
        return status;
    }

    if (completed)
    {
        IntLixRkProcessAugmentPhysicalWithRunqueue(Views, scope);
    }

    if (NULL != Completed)
    {
        *Completed = completed;
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBuildProcessViewsPaged(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (!gLixRkPagingEnabled)
    {
        return IntLixRkBuildProcessViews(Views, Scope);
    }

    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    LIX_RK_PROCESS_VIEWS *views = NULL;
    INTSTATUS status = IntLixRkInitProcessViews(&views, Scope);
    if (!INT_SUCCESS(status))
    {
        return status;
    }

    status = IntLixRkProcessViewsCollectPhysicalPaged(views,
                                                      MaxTasks,
                                                      Cursor,
                                                      Completed,
                                                      Scope);
    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeProcessViews(&views);
        return status;
    }

    *Views = views;

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBuildProcessViewsPagedLogicalOnly(
    _Out_ LIX_RK_PROCESS_VIEWS **Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *Cursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (!gLixRkPagingEnabled)
    {
        // Keep this API logical-only even when paging is disabled.
        MaxTasks = LIX_PROCESSES_MAX_COUNT;
        Cursor = NULL;
    }

    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;
    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    LIX_RK_PROCESS_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    views->Logical = HpAllocWithTag(sizeof(LIX_RK_PROCESS_ENTRY) * LIX_PROCESSES_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Logical)
    {
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->Physical = NULL;

    gProcBuildCtx.Views    = views;
    gProcBuildCtx.Capacity = LIX_PROCESSES_MAX_COUNT;
    gProcBuildCtx.Scope    = scope;

    BOOLEAN completed = FALSE;
    INTSTATUS status;
    if (NULL == Cursor)
    {
        status = IntLixTaskIterateTasks(IntLixRkProcessLogicalCollectFromInternalCallback);
        completed = TRUE;
    }
    else
    {
        status = IntLixTaskIterateTasksPaged(IntLixRkProcessLogicalCollectFromInternalCallback,
                                             MaxTasks,
                                             Cursor,
                                             &completed);
    }

    gProcBuildCtx.Views    = NULL;
    gProcBuildCtx.Capacity = 0;
    gProcBuildCtx.Scope    = NULL;

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeProcessViews(&views);
        return status;
    }

    if (NULL != Completed)
    {
        *Completed = completed;
    }

    *Views = views;
    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBuildProcfsView(
    _Out_ LIX_RK_PROCFS_VIEW **View,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == View)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *View = NULL;
    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    LIX_RK_PROCFS_VIEW *v = HpAllocWithTag(sizeof(*v), IC_TAG_ALLOC);
    if (NULL == v)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(v, sizeof(*v));

    // 复用进程视图的上限常量, 作为 /proc PID 视图的容量。
    v->Pids = HpAllocWithTag(sizeof(DWORD) * LIX_PROCESSES_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == v->Pids)
    {
        HpFreeAndNullWithTag(&v, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    gProcfsBuildCtx.View     = v;
    gProcfsBuildCtx.Capacity = LIX_PROCESSES_MAX_COUNT;
    gProcfsBuildCtx.Scope    = scope;

    INTSTATUS status = IntLixTaskIterateGuestTasks(IntLixRkProcfsCollectCallback, 0);

    gProcfsBuildCtx.View     = NULL;
    gProcfsBuildCtx.Capacity = 0;
    gProcfsBuildCtx.Scope    = NULL;

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeProcfsView(&v);
        return status;
    }

    *View = v;

    return INT_STATUS_SUCCESS;
}


void
IntLixRkFreeProcfsView(
    _Inout_ LIX_RK_PROCFS_VIEW **View
    )
{
    if (NULL == View || NULL == *View)
    {
        return;
    }

    LIX_RK_PROCFS_VIEW *v = *View;

    if (NULL != v->Pids)
    {
        HpFreeAndNullWithTag(&v->Pids, IC_TAG_ALLOC);
    }

    HpFreeAndNullWithTag(View, IC_TAG_ALLOC);
}


void
IntLixRkFreeProcessViews(
    _Inout_ LIX_RK_PROCESS_VIEWS **Views
    )
{
    if (NULL == Views || NULL == *Views)
    {
        return;
    }

    LIX_RK_PROCESS_VIEWS *views = *Views;

    if (views->Logical)
    {
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
    }

    if (views->Physical)
    {
        HpFreeAndNullWithTag(&views->Physical, IC_TAG_ALLOC);
    }

    HpFreeAndNullWithTag(Views, IC_TAG_ALLOC);
}


//
// Socket views (CV‑7).
//

// 上限: 单轮 CV‑7 扫描中最多跟踪的 sock 数量。真实系统中活跃 socket 通常远低于该值；
// 达到上限时后续 socket 将被静默截断，以防止异常负载导致内存/时间开销失控。
// 注: 该值越大，构建/排序差集的最坏开销越高；为降低 CV‑7 对网络/IPC 微基准的干扰，
// 默认取一个更保守的上限。
#define LIX_RK_SOCKETS_MAX_COUNT   16384u

typedef struct _LIX_RK_SOCKET_BUILD_CTX
{
    LIX_RK_SOCKET_VIEWS *Views;
    DWORD                 Capacity;
    const LIX_RK_SCAN_SCOPE *Scope;
} LIX_RK_SOCKET_BUILD_CTX;

// 全局、单次使用的构建上下文，与进程视图类似。
static LIX_RK_SOCKET_BUILD_CTX gSockBuildCtx = { 0 };

#define LIX_RK_FD_SCAN_HARD_MAX       4096u   ///< 物理 FD 扫描硬上限
#define LIX_RK_FD_EMPTY_BREAK         128u    ///< 连续空洞 FD 数达到此值则提前结束
#define LIX_RK_FD_SOCKET_CACHE_SIZE   256u
#define LIX_RK_FD_SOCKET_CACHE_TTL    300u    ///< 秒

typedef struct _LIX_RK_FD_SOCKET_CACHE
{
    QWORD   TaskGva;
    DWORD   Fd;
    QWORD   SockGva;
    BOOLEAN IsSocket;
    QWORD   LastTick;
    BOOLEAN Valid;
} LIX_RK_FD_SOCKET_CACHE;

static LIX_RK_FD_SOCKET_CACHE gLixRkFdSockCache[LIX_RK_FD_SOCKET_CACHE_SIZE];

static BOOLEAN
IntLixRkFdSockCacheLookup(
    _In_ QWORD TaskGva,
    _In_ DWORD Fd,
    _Out_ QWORD *SockGva,
    _Out_ BOOLEAN *IsSocket
    )
{
    if (NULL != SockGva)
    {
        *SockGva = 0;
    }
    if (NULL != IsSocket)
    {
        *IsSocket = FALSE;
    }

    const QWORD now = gGuest.TimerCalls;
    const QWORD ttlTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_FD_SOCKET_CACHE_TTL;

    for (DWORD i = 0; i < LIX_RK_FD_SOCKET_CACHE_SIZE; i++)
    {
        LIX_RK_FD_SOCKET_CACHE *e = &gLixRkFdSockCache[i];
        if (!e->Valid)
        {
            continue;
        }
        if (now - e->LastTick > ttlTicks)
        {
            e->Valid = FALSE;
            continue;
        }
        if (e->TaskGva == TaskGva && e->Fd == Fd)
        {
            if (NULL != SockGva)
            {
                *SockGva = e->SockGva;
            }
            if (NULL != IsSocket)
            {
                *IsSocket = e->IsSocket;
            }
            return TRUE;
        }
    }
    return FALSE;
}

static void
IntLixRkFdSockCacheStore(
    _In_ QWORD TaskGva,
    _In_ DWORD Fd,
    _In_ BOOLEAN IsSocket,
    _In_ QWORD SockGva
    )
{
    const QWORD now = gGuest.TimerCalls;
    const QWORD ttlTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)LIX_RK_FD_SOCKET_CACHE_TTL;
    DWORD freeIndex = (DWORD)-1;
    DWORD oldestIndex = 0;
    QWORD oldestTick = (QWORD)-1;

    for (DWORD i = 0; i < LIX_RK_FD_SOCKET_CACHE_SIZE; i++)
    {
        LIX_RK_FD_SOCKET_CACHE *e = &gLixRkFdSockCache[i];
        if (!e->Valid)
        {
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }
        if (now - e->LastTick > ttlTicks)
        {
            e->Valid = FALSE;
            if ((DWORD)-1 == freeIndex)
            {
                freeIndex = i;
            }
            continue;
        }
        if (e->TaskGva == TaskGva && e->Fd == Fd)
        {
            e->IsSocket = IsSocket;
            e->SockGva  = SockGva;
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
    LIX_RK_FD_SOCKET_CACHE *e = &gLixRkFdSockCache[idx];
    e->Valid    = TRUE;
    e->TaskGva  = TaskGva;
    e->Fd       = Fd;
    e->IsSocket = IsSocket;
    e->SockGva  = SockGva;
    e->LastTick = now;
}


static BOOLEAN
IntLixRkSocketEntryExists(
    _In_reads_(Count) const LIX_RK_SOCKET_ENTRY *Entries,
    _In_ DWORD Count,
    _In_ QWORD SockGva
    )
{
    for (DWORD i = 0; i < Count; i++)
    {
        if (Entries[i].SockGva == SockGva)
        {
            return TRUE;
        }
    }

    return FALSE;
}


static void
IntLixRkSocketAppend(
    _Inout_ LIX_RK_SOCKET_ENTRY *Entries,
    _Inout_ DWORD *Count,
    _In_ DWORD Capacity,
    _In_ QWORD SockGva,
    _In_opt_ const LIX_TASK_OBJECT *OwnerTask,
    _In_opt_ const INTRONET_ENDPOINT *Endpoint
    )
{
    if (NULL == Entries || NULL == Count)
    {
        return;
    }

    if (!IS_KERNEL_POINTER_LIX(SockGva))
    {
        return;
    }

    // Optional scoped filter: only keep the requested socket.
    const LIX_RK_SCAN_SCOPE *scope = gSockBuildCtx.Scope;
    if (!IntLixRkScopeIsEmpty(scope) && scope->Type == lixRkScopeSocket)
    {
        if (scope->Socket.SockGva != 0 && scope->Socket.SockGva != SockGva)
        {
            return;
        }

        if (scope->Socket.Pid != 0 && NULL != OwnerTask)
        {
            const DWORD want = scope->Socket.Pid;
            if (OwnerTask->Pid != want && OwnerTask->Tgid != want)
            {
                return;
            }
        }
    }

    if (*Count >= Capacity)
    {
        return;
    }

    if (IntLixRkSocketEntryExists(Entries, *Count, SockGva))
    {
        return;
    }

    LIX_RK_SOCKET_ENTRY *entry = &Entries[*Count];
    memzero(entry, sizeof(*entry));

    entry->SockGva = SockGva;

    if (NULL != OwnerTask)
    {
        entry->Pid     = OwnerTask->Pid;
        entry->TaskGva = OwnerTask->Gva;
    }

    if (NULL != Endpoint)
    {
        entry->AddressFamily = (BYTE)Endpoint->AddressFamily;
        entry->State         = (BYTE)Endpoint->State;

        if (introNetAfIpv4 == Endpoint->AddressFamily)
        {
            DWORD ip4 = 0;

            // 将 4 字节 IPv4 地址打包为一个 DWORD (网络序), 便于后续在告警中打印。
            memmove(&ip4, Endpoint->LocalAddress.Ipv4, sizeof(ip4));
            entry->LocalIp4 = ip4;

            ip4 = 0;
            memmove(&ip4, Endpoint->RemoteAddress.Ipv4, sizeof(ip4));
            entry->RemoteIp4 = ip4;
        }

        entry->LocalPort  = Endpoint->LocalPort;
        entry->RemotePort = Endpoint->RemotePort;
    }

    (*Count)++;
}


//
// 为了不依赖 INTRO_OPT_EVENT_CONNECTIONS 选项, 这里复制了一份简化版 FD 遍历逻辑,
// 直接从 task_struct.files->fdt->fd[] 解析 struct file / struct socket / struct sock。
// 该实现参考了 lixnet.c 中的 IntLixNetIterateTaskConnections / IntLixNetFileIsSocket。
//

static BOOLEAN
IntLixRkFileIsSocket(
    _In_ QWORD StructFileGva,
    _Out_ QWORD *SocketGva
    )
{
    INTSTATUS status;
    QWORD dentry, inode;
    UINT16 imode;

    if (NULL != SocketGva)
    {
        *SocketGva = 0;
    }

    status = IntKernVirtMemFetchQword(StructFileGva + LIX_FIELD(Ungrouped, FileDentry), &dentry);
    if (!INT_SUCCESS(status))
    {
        return FALSE;
    }

    status = IntKernVirtMemFetchQword(dentry + LIX_FIELD(Dentry, Inode), &inode);
    if (!INT_SUCCESS(status))
    {
        return FALSE;
    }

    status = IntKernVirtMemRead(inode + LIX_FIELD(Inode, Imode), sizeof(imode), &imode, NULL);
    if (!INT_SUCCESS(status))
    {
        return FALSE;
    }

    if (!S_ISSOCK(imode))
    {
        return FALSE;
    }

    if (NULL != SocketGva)
    {
        *SocketGva = inode - LIX_FIELD(Ungrouped, SocketAllocVfsInode);
    }

    return TRUE;
}


static INTSTATUS
IntLixRkSocketCollectFromTaskFdsRaw(
    _In_ LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    LIX_RK_SOCKET_BUILD_CTX *ctxBuild = &gSockBuildCtx;

    if (NULL == ctxBuild->Views || NULL == ctxBuild->Views->Physical)
    {
        return INT_STATUS_SUCCESS;
    }

    if (ctxBuild->Views->PhysicalCount >= ctxBuild->Capacity)
    {
        return INT_STATUS_SUCCESS;
    }

    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(ctxBuild->Scope) ? NULL : ctxBuild->Scope;
    const QWORD wantSockGva = (NULL != scope && scope->Type == lixRkScopeSocket) ? scope->Socket.SockGva : 0;

    // Optional scoped filter: only scan the requested task/process for physical FD view collection.
    if (NULL != scope)
    {
        if (scope->Type == lixRkScopeSocket && scope->Socket.Pid != 0)
        {
            const DWORD want = scope->Socket.Pid;
            if (Task->Pid != want && Task->Tgid != want)
            {
                return INT_STATUS_SUCCESS;
            }
        }
        else if (scope->Type == lixRkScopeProcess)
        {
            if (scope->Process.TaskGva != 0 && Task->Gva != scope->Process.TaskGva)
            {
                return INT_STATUS_SUCCESS;
            }

            if (scope->Process.Pid != 0)
            {
                const DWORD want = scope->Process.Pid;
                if (Task->Pid != want && Task->Tgid != want)
                {
                    return INT_STATUS_SUCCESS;
                }
            }
        }
    }

    INTSTATUS status;

    QWORD files, fdt, fdArray;
    DWORD maxFds;

    status = IntKernVirtMemFetchQword(Task->Gva + LIX_FIELD(TaskStruct, Files), &files);
    if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(files))
    {
        return INT_STATUS_SUCCESS;
    }

    status = IntKernVirtMemFetchQword(files + LIX_FIELD(Files, Fdt), &fdt);
    if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(fdt))
    {
        return INT_STATUS_SUCCESS;
    }

    status = IntKernVirtMemFetchDword(fdt + LIX_FIELD(FdTable, MaxFds), &maxFds);
    if (!INT_SUCCESS(status))
    {
        return INT_STATUS_SUCCESS;
    }

    status = IntKernVirtMemFetchQword(fdt + LIX_FIELD(FdTable, Fd), &fdArray);
    if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(fdArray))
    {
        return INT_STATUS_SUCCESS;
    }

    maxFds = MIN(maxFds, LIX_FDTABLE_MAX_FDS_CAP);
    maxFds = MIN(maxFds, LIX_RK_FD_SCAN_HARD_MAX);

    DWORD emptyStreak = 0;

    for (DWORD iFd = 0; iFd < maxFds; iFd++)
    {
        if (ctxBuild->Views->PhysicalCount >= ctxBuild->Capacity)
        {
            break;
        }

        QWORD file;
        status = IntKernVirtMemFetchQword(fdArray + iFd * sizeof(QWORD), &file);
        if (!INT_SUCCESS(status))
        {
            break;
        }

        if (!IS_KERNEL_POINTER_LIX(file))
        {
            emptyStreak++;
            if (emptyStreak >= LIX_RK_FD_EMPTY_BREAK)
            {
                break;
            }
            continue;
        }
        emptyStreak = 0;

        QWORD cachedSock = 0;
        BOOLEAN cachedIsSock = FALSE;
        if (IntLixRkFdSockCacheLookup(Task->Gva, iFd, &cachedSock, &cachedIsSock))
        {
            if (!cachedIsSock)
            {
                continue;
            }
            if (IS_KERNEL_POINTER_LIX(cachedSock))
            {
                if (0 != wantSockGva && cachedSock != wantSockGva)
                {
                    continue;
                }

                IntLixRkSocketAppend(ctxBuild->Views->Physical,
                                     &ctxBuild->Views->PhysicalCount,
                                     ctxBuild->Capacity,
                                     cachedSock,
                                     Task,
                                     NULL);

                if (0 != wantSockGva)
                {
                    return INT_STATUS_SUCCESS;
                }
                continue;
            }
        }

        QWORD socketGva = 0;
        if (!IntLixRkFileIsSocket(file, &socketGva) || !IS_KERNEL_POINTER_LIX(socketGva))
        {
            IntLixRkFdSockCacheStore(Task->Gva, iFd, FALSE, 0);
            continue;
        }

        IntLixRkFdSockCacheStore(Task->Gva, iFd, TRUE, socketGva);

        // 从 struct socket 取出 struct sock*。
        QWORD sockGva = 0;
        status = IntKernVirtMemFetchQword(socketGva + LIX_FIELD(Socket, Sk), &sockGva);
        if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(sockGva))
        {
            continue;
        }

        if (0 != wantSockGva && sockGva != wantSockGva)
        {
            continue;
        }

        // 尝试解析基本连接信息 (IPv4 地址/端口), 仅用于日志; 若失败不会影响 cross‑view。
        INTRONET_ENDPOINT ep;
        memzero(&ep, sizeof(ep));

        ep.OwnerTask = Task;
        ep.Endpoint  = sockGva;

        // 仅复用 lixnet.c 中的字段布局, 不依赖其 helper 函数。
        // AddressFamily
        BYTE family = 0;
        status = IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, Family), sizeof(family), &family, NULL);
        if (INT_SUCCESS(status))
        {
            ep.AddressFamily = (INTRO_NET_AF)family;
        }

        // State
        BYTE state = 0;
        status = IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, State), sizeof(state), &state, NULL);
        if (INT_SUCCESS(status))
        {
            ep.State = (INTRO_NET_STATE)state;
        }

        if (introNetAfIpv6 == ep.AddressFamily)
        {
            IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, V6RcvSaddr), 16, &ep.LocalAddress, NULL);
            IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, V6Daddr), 16, &ep.RemoteAddress, NULL);
        }
        else if (introNetAfIpv4 == ep.AddressFamily)
        {
            IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, RcvSaddr), 4, &ep.LocalAddress, NULL);
            IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, Daddr), 4, &ep.RemoteAddress, NULL);
        }

        // 端口
        IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, Num),   sizeof(ep.LocalPort),  &ep.LocalPort, NULL);
        IntKernVirtMemRead(sockGva + LIX_FIELD(Sock, Dport), sizeof(ep.RemotePort), &ep.RemotePort, NULL);

        IntLixRkSocketAppend(ctxBuild->Views->Physical,
                             &ctxBuild->Views->PhysicalCount,
                             ctxBuild->Capacity,
                             sockGva,
                             Task,
                             &ep);

        if (0 != wantSockGva)
        {
            return INT_STATUS_SUCCESS;
        }
    }

    return INT_STATUS_SUCCESS;
}


//
// 逻辑视图 (View A): 从协议哈希表 (tcp_hashinfo / udp_table) 枚举所有 sock 对象。
// 当前实现覆盖:
//  - TCP: tcp_hashinfo.hashinfo.ehash / ehash_mask + inet_ehash_bucket 链;
//  - UDP: udp_table.hash / mask + udp_hslot.head。
// 为了简单起见, 仅针对 64 位 Linux 做支持, 并在必要偏移缺失时自动降级为“视图不可用”。
//

#define LIX_RK_CAMI_MISSING_DWORD   0xFFFFFFFFu

static void
IntLixRkSocketCollectFromTcpHashinfo(
    _Inout_ LIX_RK_SOCKET_VIEWS *Views,
    _In_ DWORD Capacity
    )
{
    if (NULL == Views || NULL == Views->Logical)
    {
        return;
    }

    if (!gGuest.Guest64)
    {
        return;
    }

    DWORD offEhash     = LIX_FIELD(Ungrouped, TcpHashinfoEhashOffset);
    DWORD offEhashMask = LIX_FIELD(Ungrouped, TcpHashinfoEhashMaskOffset);
    DWORD bucketSize   = LIX_FIELD(Ungrouped, InetEhashBucketSize);
    DWORD offChain     = LIX_FIELD(Ungrouped, InetEhashBucketChainOffset);
    DWORD offHeadFirst = LIX_FIELD(Ungrouped, HlistNullsHeadFirstOffset);
    DWORD offNodeNext  = LIX_FIELD(Ungrouped, HlistNullsNodeNextOffset);
    DWORD offSkcNode   = LIX_FIELD(Ungrouped, SockSkcNodeOffset);

    if (LIX_RK_CAMI_MISSING_DWORD == offEhash || LIX_RK_CAMI_MISSING_DWORD == offEhashMask || 0 == bucketSize ||
        LIX_RK_CAMI_MISSING_DWORD == offChain || LIX_RK_CAMI_MISSING_DWORD == offHeadFirst ||
        LIX_RK_CAMI_MISSING_DWORD == offNodeNext || LIX_RK_CAMI_MISSING_DWORD == offSkcNode)
    {
        return;
    }

    QWORD tcpHashinfoGva = IntKsymFindByName("tcp_hashinfo", NULL);
    if (0 == tcpHashinfoGva)
    {
        return;
    }

    INTSTATUS status;
    QWORD ehashGva = 0;
    DWORD ehashMask = 0;

    status = IntKernVirtMemFetchQword(tcpHashinfoGva + offEhash, &ehashGva);
    if (!INT_SUCCESS(status) || 0 == ehashGva)
    {
        return;
    }

    status = IntKernVirtMemFetchDword(tcpHashinfoGva + offEhashMask, &ehashMask);
    if (!INT_SUCCESS(status) || 0 == ehashMask)
    {
        return;
    }

    QWORD bucketCount = (QWORD)ehashMask + 1ull;
    const QWORD maxBucketCount = 1ull << 20; // 防御性上限，避免异常值导致长时间扫描。
    // tcp ehash buckets are expected to be a power-of-two (mask+1); treat abnormal values as invalid offsets/data.
    if ((bucketCount & (bucketCount - 1ull)) != 0 || bucketCount > maxBucketCount)
    {
        return;
    }

    const DWORD maxNodesPerBucket = 4096; // 防御性限制

    for (QWORD i = 0; i < bucketCount; i++)
    {
        if (Views->LogicalCount >= Capacity)
        {
            break;
        }

        QWORD bucketGva = ehashGva + i * (QWORD)bucketSize;
        if (!IS_KERNEL_POINTER_LIX(bucketGva))
        {
            continue;
        }

        QWORD headGva = bucketGva + offChain;
        QWORD node = 0;

        status = IntKernVirtMemFetchQword(headGva + offHeadFirst, &node);
        if (!INT_SUCCESS(status) || 0 == node)
        {
            continue;
        }

        DWORD nodesVisited = 0;

        while (0 != node && 0 == (node & 1ull))   // hlist_nulls 链的终止节点通常携带标记位
        {
            if (Views->LogicalCount >= Capacity || nodesVisited >= maxNodesPerBucket)
            {
                break;
            }

            if (!IS_KERNEL_POINTER_LIX(node))
            {
                break;
            }

            QWORD sockGva = node - (QWORD)offSkcNode;
            IntLixRkSocketAppend(Views->Logical,
                                 &Views->LogicalCount,
                                 Capacity,
                                 sockGva,
                                 NULL,
                                 NULL);

            QWORD next = 0;
            status = IntKernVirtMemFetchQword(node + offNodeNext, &next);
            if (!INT_SUCCESS(status))
            {
                break;
            }

            node = next;
            nodesVisited++;
        }
    }
}


static void
IntLixRkSocketCollectFromUdpTable(
    _Inout_ LIX_RK_SOCKET_VIEWS *Views,
    _In_ DWORD Capacity
    )
{
    if (NULL == Views || NULL == Views->Logical)
    {
        return;
    }

    if (!gGuest.Guest64)
    {
        return;
    }

    DWORD offHash       = LIX_FIELD(Ungrouped, UdpTableHashOffset);
    DWORD offMask       = LIX_FIELD(Ungrouped, UdpTableMaskOffset);
    DWORD offHslotHead  = LIX_FIELD(Ungrouped, UdpHslotHeadOffset);
    DWORD offHslotSize  = LIX_FIELD(Ungrouped, UdpHslotSize);
    DWORD offHeadFirst  = LIX_FIELD(Ungrouped, HlistHeadFirstOffset);
    DWORD offNodeNext   = LIX_FIELD(Ungrouped, HlistNodeNextOffset);
    DWORD offSkcNode    = LIX_FIELD(Ungrouped, SockSkcNodeOffset);

    if (LIX_RK_CAMI_MISSING_DWORD == offHash || LIX_RK_CAMI_MISSING_DWORD == offMask ||
        LIX_RK_CAMI_MISSING_DWORD == offHslotHead || LIX_RK_CAMI_MISSING_DWORD == offHeadFirst ||
        LIX_RK_CAMI_MISSING_DWORD == offNodeNext || LIX_RK_CAMI_MISSING_DWORD == offSkcNode)
    {
        return;
    }

    QWORD udpTableGva = IntKsymFindByName("udp_table", NULL);
    if (0 == udpTableGva)
    {
        return;
    }

    INTSTATUS status;
    QWORD hashGva = 0;
    DWORD hashMask = 0;

    status = IntKernVirtMemFetchQword(udpTableGva + offHash, &hashGva);
    if (!INT_SUCCESS(status) || 0 == hashGva)
    {
        return;
    }

    status = IntKernVirtMemFetchDword(udpTableGva + offMask, &hashMask);
    if (!INT_SUCCESS(status) || 0 == hashMask)
    {
        return;
    }

    QWORD bucketCount = (QWORD)hashMask + 1ull;
    const QWORD maxBucketCount = 1ull << 20;
    if ((bucketCount & (bucketCount - 1ull)) != 0 || bucketCount > maxBucketCount)
    {
        return;
    }

    const DWORD maxNodesPerBucket = 4096;

    // sizeof(struct udp_hslot) – 优先使用 CAMI 导出的精确大小; 若为 0 则退化为
    // “假设每个 bucket 仅包含一个 udp_hslot 且 head 在偏移 0”的保守近似。
    DWORD hslotSize = offHslotSize;
    if (0 == hslotSize)
    {
        hslotSize = sizeof(QWORD) * 2u;
    }

    for (QWORD i = 0; i < bucketCount; i++)
    {
        if (Views->LogicalCount >= Capacity)
        {
            break;
        }

        QWORD hslotGva = hashGva + i * (QWORD)hslotSize;
        if (!IS_KERNEL_POINTER_LIX(hslotGva))
        {
            continue;
        }

        QWORD headGva = hslotGva + offHslotHead;
        QWORD node = 0;

        status = IntKernVirtMemFetchQword(headGva + offHeadFirst, &node);
        if (!INT_SUCCESS(status) || 0 == node)
        {
            continue;
        }

        DWORD nodesVisited = 0;

        while (0 != node)
        {
            if (Views->LogicalCount >= Capacity || nodesVisited >= maxNodesPerBucket)
            {
                break;
            }

            if (!IS_KERNEL_POINTER_LIX(node))
            {
                break;
            }

            QWORD sockGva = node - (QWORD)offSkcNode;
            IntLixRkSocketAppend(Views->Logical,
                                 &Views->LogicalCount,
                                 Capacity,
                                 sockGva,
                                 NULL,
                                 NULL);

            QWORD next = 0;
            status = IntKernVirtMemFetchQword(node + offNodeNext, &next);
            if (!INT_SUCCESS(status))
            {
                break;
            }

            node = next;
            nodesVisited++;
        }
    }
}


INTSTATUS
IntLixRkInitSocketViews(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_ BOOLEAN IncludeLogical
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;

    LIX_RK_SOCKET_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    if (IncludeLogical)
    {
        views->Logical = HpAllocWithTag(sizeof(LIX_RK_SOCKET_ENTRY) * LIX_RK_SOCKETS_MAX_COUNT, IC_TAG_ALLOC);
        if (NULL == views->Logical)
        {
            HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
            return INT_STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    else
    {
        views->Logical = NULL;
    }

    views->Physical = HpAllocWithTag(sizeof(LIX_RK_SOCKET_ENTRY) * LIX_RK_SOCKETS_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Physical)
    {
        if (NULL != views->Logical)
        {
            HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
        }
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->LogicalCount  = 0;
    views->PhysicalCount = 0;

    if (IncludeLogical)
    {
        // Build View A once (best-effort). View B is collected later (paged) by the caller.
        IntLixRkSocketCollectFromTcpHashinfo(views, LIX_RK_SOCKETS_MAX_COUNT);
        IntLixRkSocketCollectFromUdpTable(views, LIX_RK_SOCKETS_MAX_COUNT);
    }

    *Views = views;
    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkSocketViewsCollectPhysicalPaged(
    _Inout_ LIX_RK_SOCKET_VIEWS *Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *TaskCursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views || NULL == Views->Physical)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (0 == MaxTasks)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    if (NULL != Completed)
    {
        *Completed = FALSE;
    }

    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    gSockBuildCtx.Views    = Views;
    gSockBuildCtx.Capacity = LIX_RK_SOCKETS_MAX_COUNT;
    gSockBuildCtx.Scope    = scope;

    BOOLEAN completed = FALSE;
    INTSTATUS status = IntLixTaskIterateTasksPaged(IntLixRkSocketCollectFromTaskFdsRaw,
                                                   MaxTasks,
                                                   TaskCursor,
                                                   &completed);

    gSockBuildCtx.Views    = NULL;
    gSockBuildCtx.Capacity = 0;
    gSockBuildCtx.Scope    = NULL;

    if (NULL != Completed)
    {
        *Completed = completed;
    }

    return status;
}


INTSTATUS
IntLixRkBuildSocketViews(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;
    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    LIX_RK_SOCKET_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    views->Logical = HpAllocWithTag(sizeof(LIX_RK_SOCKET_ENTRY) * LIX_RK_SOCKETS_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Logical)
    {
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->Physical = HpAllocWithTag(sizeof(LIX_RK_SOCKET_ENTRY) * LIX_RK_SOCKETS_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Physical)
    {
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->LogicalCount  = 0;
    views->PhysicalCount = 0;

    // 构建物理视图: 遍历所有进程的 FD 表。
    gSockBuildCtx.Views    = views;
    gSockBuildCtx.Capacity = LIX_RK_SOCKETS_MAX_COUNT;
    gSockBuildCtx.Scope    = scope;

    INTSTATUS status = IntLixTaskIterateTasks(IntLixRkSocketCollectFromTaskFdsRaw);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] IntLixTaskIterateTasks for CV-7 socket FD view failed: 0x%08x\n", status);
    }

    // 构建逻辑视图: 协议哈希表中所有 sock。
    IntLixRkSocketCollectFromTcpHashinfo(views, LIX_RK_SOCKETS_MAX_COUNT);
    IntLixRkSocketCollectFromUdpTable(views, LIX_RK_SOCKETS_MAX_COUNT);

    gSockBuildCtx.Views    = NULL;
    gSockBuildCtx.Capacity = 0;
    gSockBuildCtx.Scope    = NULL;

    *Views = views;

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBuildSocketViewsPhysicalOnly(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;
    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    LIX_RK_SOCKET_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    // Physical-only builder: only allocate the FD-based view.
    views->Logical      = NULL;
    views->LogicalCount = 0;

    views->Physical = HpAllocWithTag(sizeof(LIX_RK_SOCKET_ENTRY) * LIX_RK_SOCKETS_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Physical)
    {
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->PhysicalCount = 0;

    gSockBuildCtx.Views    = views;
    gSockBuildCtx.Capacity = LIX_RK_SOCKETS_MAX_COUNT;
    gSockBuildCtx.Scope    = scope;

    INTSTATUS status = IntLixTaskIterateTasks(IntLixRkSocketCollectFromTaskFdsRaw);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] IntLixTaskIterateTasks for socket truth FD view failed: 0x%08x\n", status);
    }

    gSockBuildCtx.Views    = NULL;
    gSockBuildCtx.Capacity = 0;
    gSockBuildCtx.Scope    = NULL;

    *Views = views;

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBuildSocketViewsPaged(
    _Out_ LIX_RK_SOCKET_VIEWS **Views,
    _In_ DWORD MaxTasks,
    _Inout_ LIX_TASK_ITER_CURSOR *TaskCursor,
    _Out_opt_ BOOLEAN *Completed,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;
    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    LIX_RK_SOCKET_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    views->Logical = HpAllocWithTag(sizeof(LIX_RK_SOCKET_ENTRY) * LIX_RK_SOCKETS_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Logical)
    {
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->Physical = HpAllocWithTag(sizeof(LIX_RK_SOCKET_ENTRY) * LIX_RK_SOCKETS_MAX_COUNT, IC_TAG_ALLOC);
    if (NULL == views->Physical)
    {
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->LogicalCount  = 0;
    views->PhysicalCount = 0;

    // 构建物理视图: 分批遍历部分进程的 FD 表。
    gSockBuildCtx.Views    = views;
    gSockBuildCtx.Capacity = LIX_RK_SOCKETS_MAX_COUNT;
    gSockBuildCtx.Scope    = scope;

    BOOLEAN completed = FALSE;
    INTSTATUS status = IntLixTaskIterateTasksPaged(IntLixRkSocketCollectFromTaskFdsRaw,
                                                   MaxTasks,
                                                   TaskCursor,
                                                   &completed);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] IntLixTaskIterateTasksPaged for CV-7 socket FD view failed: 0x%08x\n", status);
    }

    // 构建逻辑视图: 暂时仍全量扫描协议哈希表（开销相对可控），后续可按桶分片。
    IntLixRkSocketCollectFromTcpHashinfo(views, LIX_RK_SOCKETS_MAX_COUNT);
    IntLixRkSocketCollectFromUdpTable(views, LIX_RK_SOCKETS_MAX_COUNT);

    gSockBuildCtx.Views    = NULL;
    gSockBuildCtx.Capacity = 0;
    gSockBuildCtx.Scope    = NULL;

    *Views = views;

    if (NULL != Completed)
    {
        *Completed = completed;
    }

    return INT_STATUS_SUCCESS;
}


void
IntLixRkFreeSocketViews(
    _Inout_ LIX_RK_SOCKET_VIEWS **Views
    )
{
    if (NULL == Views || NULL == *Views)
    {
        return;
    }

    LIX_RK_SOCKET_VIEWS *views = *Views;

    if (NULL != views->Logical)
    {
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
    }

    if (NULL != views->Physical)
    {
        HpFreeAndNullWithTag(&views->Physical, IC_TAG_ALLOC);
    }

    HpFreeAndNullWithTag(Views, IC_TAG_ALLOC);
}


//
// Module cross‑view.
//

typedef struct _LIX_RK_MODULE_BUILD_CTX
{
    LIX_RK_MODULE_VIEWS *Views;
    DWORD                Capacity;
    const LIX_RK_SCAN_SCOPE *Scope;
} LIX_RK_MODULE_BUILD_CTX;

static LIX_RK_MODULE_BUILD_CTX gModBuildCtx = { 0 };

static INTSTATUS
IntLixRkModuleSysfsPopulateView(
    _Inout_ LIX_RK_MODULE_VIEWS *Views,
    _In_ DWORD Capacity,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views || NULL == Views->Sysfs)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    Views->SysfsCount = 0;

    // NOTE: The sysfs module_kset (kobject list) view needs additional CAMI offsets
    // (e.g. kobject.entry, module_kobject.mod) which are not plumbed in this tree yet.
    // Keep this view disabled to avoid build breaks on older/partial CAMI definitions.
    (void)Capacity;
    (void)Scope;
    return INT_STATUS_NOT_SUPPORTED;
}


static INTSTATUS
IntLixRkModuleCollectCallback(
    _In_ QWORD Node,
    _In_ QWORD Aux
    )
{
    UNREFERENCED_PARAMETER(Aux);

    LIX_RK_MODULE_BUILD_CTX *ctx = &gModBuildCtx;

    if (NULL == ctx->Views || NULL == ctx->Views->Physical)
    {
        return INT_STATUS_SUCCESS;
    }

    if (ctx->Views->PhysicalCount >= ctx->Capacity)
    {
        return INT_STATUS_SUCCESS;
    }

    KERNEL_DRIVER *pDriver = (KERNEL_DRIVER *)Node;

    //
    // Skip the OS kernel pseudo‑driver. Introcore represents the Linux
    // kernel itself as a KERNEL_DRIVER entry (gGuest.KernelDriver), but
    // the kernel never appears in the guest 'modules' list. If we kept
    // it in the physical view, cross‑view diff would always consider it
    // a "hidden module" on a clean system.
    //
    if (pDriver == gGuest.KernelDriver)
    {
        return INT_STATUS_SUCCESS;
    }

    // Optional scoped filter: only keep the requested module.
    if (!IntLixRkScopeIsEmpty(ctx->Scope) && ctx->Scope->Type == lixRkScopeModule)
    {
        const LIX_RK_SCAN_SCOPE *s = ctx->Scope;

        if (s->Module.ModuleGva != 0 && pDriver->ObjectGva != s->Module.ModuleGva)
        {
            return INT_STATUS_SUCCESS;
        }

        if (s->Module.CoreBase != 0 && pDriver->Lix.CoreLayout.Base != s->Module.CoreBase)
        {
            return INT_STATUS_SUCCESS;
        }

        if (s->Module.CoreSize != 0 && pDriver->Lix.CoreLayout.Size != s->Module.CoreSize)
        {
            return INT_STATUS_SUCCESS;
        }

        if (s->Module.Name[0] != '\0')
        {
            if (NULL == pDriver->Name || 0 == pDriver->NameLength)
            {
                return INT_STATUS_SUCCESS;
            }

            const SIZE_T wantLen = strlen_s(s->Module.Name, sizeof(s->Module.Name));
            if (0 == wantLen || pDriver->NameLength < wantLen)
            {
                return INT_STATUS_SUCCESS;
            }

            if (0 != memcmp(pDriver->Name, s->Module.Name, wantLen))
            {
                return INT_STATUS_SUCCESS;
            }
        }
    }

    LIX_RK_MODULE_ENTRY *entry = &ctx->Views->Physical[ctx->Views->PhysicalCount++];

    entry->ModuleGva = pDriver->ObjectGva;
    entry->CoreBase  = pDriver->Lix.CoreLayout.Base;
    entry->CoreSize  = pDriver->Lix.CoreLayout.Size;

    memzero(entry->Name, sizeof(entry->Name));
    entry->KobjName[0] = entry->KobjParent[0] = '\0';
    if (pDriver->Name != NULL && pDriver->NameLength > 0)
    {
        // On Linux, Name is a CHAR*; copy at most LIX_MODULE_NAME_LEN-1 bytes.
        SIZE_T toCopy = pDriver->NameLength;
        if (toCopy > LIX_MODULE_NAME_LEN - 1)
        {
            toCopy = LIX_MODULE_NAME_LEN - 1;
        }

        memmove(entry->Name, pDriver->Name, toCopy);
        entry->Name[toCopy] = 0;
    }

    IntLixRkFillKobjInfo(entry->ModuleGva, entry);

    return INT_STATUS_SUCCESS;
}


//
// Build the logical module view by walking the guest's 'modules' list.
//
// This uses IntLixDrvIterateList, which enumerates each struct module as
// it appears in the real Linux modules doubly-linked list. For each node
// we extract the core layout (base/size) and the module name directly
// from guest memory so that the logical view truly reflects the current
// kernel list state, independently from introcore's internal cache.
//
static INTSTATUS
IntLixRkModuleGuestCollectCallback(
    _In_ QWORD Node,
    _In_ QWORD Aux
    )
{
    UNREFERENCED_PARAMETER(Aux);

    LIX_RK_MODULE_BUILD_CTX *ctx = &gModBuildCtx;

    if (NULL == ctx->Views || NULL == ctx->Views->Logical)
    {
        return INT_STATUS_SUCCESS;
    }

    if (ctx->Views->LogicalCount >= ctx->Capacity)
    {
        return INT_STATUS_SUCCESS;
    }

    const QWORD moduleGva = Node;    // struct module GVA.
    INTSTATUS  status;

    // Optional scoped filter by module GVA (fast-path).
    if (!IntLixRkScopeIsEmpty(ctx->Scope) &&
        ctx->Scope->Type == lixRkScopeModule &&
        ctx->Scope->Module.ModuleGva != 0 &&
        moduleGva != ctx->Scope->Module.ModuleGva)
    {
        return INT_STATUS_SUCCESS;
    }

    LIX_RK_MODULE_ENTRY *entry = &ctx->Views->Logical[ctx->Views->LogicalCount];

    memzero(entry, sizeof(*entry));
    entry->ModuleGva = moduleGva;

    //
    // Extract core section base & size; layout matches the code in
    // lixmodule.c (IntLixDrvValidate / IntLixDrvCreateDriverObject).
    //
    if (!LIX_FIELD(Info, HasModuleLayout))
    {
        status = IntKernVirtMemFetchQword(moduleGva + LIX_FIELD(Module, ModuleCore),
                                          &entry->CoreBase);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK] Failed reading ModuleCore for module @ 0x%016llx: 0x%08x\n",
                    moduleGva, status);
            return INT_STATUS_SUCCESS;
        }

        status = IntKernVirtMemFetchDword(moduleGva + LIX_FIELD(Module, CoreSize),
                                          &entry->CoreSize);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK] Failed reading CoreSize for module @ 0x%016llx: 0x%08x\n",
                    moduleGva, status);
            // Keep entry, but leave CoreSize = 0.
        }
    }
    else
    {
        status = IntKernVirtMemFetchQword(moduleGva + LIX_FIELD(Module, CoreLayout),
                                          &entry->CoreBase);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK] Failed reading CoreLayout.Base for module @ 0x%016llx: 0x%08x\n",
                    moduleGva, status);
            return INT_STATUS_SUCCESS;
        }

        status = IntKernVirtMemFetchDword(moduleGva + LIX_FIELD(Module, CoreLayout) + 0x08,
                                          &entry->CoreSize);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK] Failed reading CoreLayout.Size for module @ 0x%016llx: 0x%08x\n",
                    moduleGva, status);
            // Keep entry, but leave CoreSize = 0.
        }
    }

    if (!IntLixRkScopeIsEmpty(ctx->Scope) && ctx->Scope->Type == lixRkScopeModule)
    {
        const LIX_RK_SCAN_SCOPE *s = ctx->Scope;
        if (s->Module.CoreBase != 0 && entry->CoreBase != s->Module.CoreBase)
        {
            return INT_STATUS_SUCCESS;
        }

        if (s->Module.CoreSize != 0 && entry->CoreSize != s->Module.CoreSize)
        {
            return INT_STATUS_SUCCESS;
        }
    }

    //
    // Extract module name from struct module::name.
    //
    CHAR nameBuf[LIX_MODULE_NAME_LEN] = { 0 };

    status = IntKernVirtMemRead(moduleGva + LIX_FIELD(Module, Name),
                                LIX_MODULE_NAME_LEN - 1,
                                nameBuf,
                                NULL);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK] Failed reading module name for module @ 0x%016llx: 0x%08x\n",
                moduleGva, status);
    }
    else
    {
        SIZE_T len = strlen_s(nameBuf, LIX_MODULE_NAME_LEN - 1);
        if (len > 0)
        {
            if (len > LIX_MODULE_NAME_LEN - 1)
            {
                len = LIX_MODULE_NAME_LEN - 1;
            }

            memmove(entry->Name, nameBuf, len);
            entry->Name[len] = 0;
        }
    }

    if (!IntLixRkScopeIsEmpty(ctx->Scope) && ctx->Scope->Type == lixRkScopeModule && ctx->Scope->Module.Name[0] != '\0')
    {
        if (0 != strcmp(entry->Name, ctx->Scope->Module.Name))
        {
            return INT_STATUS_SUCCESS;
        }
    }
    entry->KobjName[0] = entry->KobjParent[0] = '\0';
    IntLixRkFillKobjInfo(moduleGva, entry);

    ctx->Views->LogicalCount++;

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBuildModuleViews(
    _Out_ LIX_RK_MODULE_VIEWS **Views,
    _In_opt_ const LIX_RK_SCAN_SCOPE *Scope
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;
    const LIX_RK_SCAN_SCOPE *scope = IntLixRkScopeIsEmpty(Scope) ? NULL : Scope;

    LIX_RK_MODULE_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    // For now, we don't expect an extremely large number of kernel modules.
    const DWORD kMaxModules = 1024;

    views->Logical = HpAllocWithTag(sizeof(LIX_RK_MODULE_ENTRY) * kMaxModules, IC_TAG_ALLOC);
    if (NULL == views->Logical)
    {
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->Physical = HpAllocWithTag(sizeof(LIX_RK_MODULE_ENTRY) * kMaxModules, IC_TAG_ALLOC);
    if (NULL == views->Physical)
    {
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    views->Sysfs = HpAllocWithTag(sizeof(LIX_RK_MODULE_ENTRY) * kMaxModules, IC_TAG_ALLOC);
    if (NULL == views->Sysfs)
    {
        HpFreeAndNullWithTag(&views->Physical, IC_TAG_ALLOC);
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
        HpFreeAndNullWithTag(&views, IC_TAG_ALLOC);
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    gModBuildCtx.Views    = views;
    gModBuildCtx.Capacity = kMaxModules;
    gModBuildCtx.Scope    = scope;

    //
    // 1) Logical view: walk the guest's 'modules' list in kernel memory.
    //
    INTSTATUS status = IntLixDrvIterateList(IntLixRkModuleGuestCollectCallback, 0);
    INTSTATUS statusLogical = status;

    gModBuildCtx.Views    = NULL;
    gModBuildCtx.Capacity = 0;
    gModBuildCtx.Scope    = NULL;

    if (!INT_SUCCESS(status) &&
        status != INT_STATUS_NOT_INITIALIZED_HINT &&
        status != INT_STATUS_NOT_FOUND)
    {
        IntLixRkFreeModuleViews(&views);
        return status;
    }

    const DWORD logicalCount = views->LogicalCount;

    //
    // 2) Physical view: iterate introcore's internal driver list
    //    (gKernelDrivers) and build a view from the KERNEL_DRIVER
    //    objects already created by the Linux module subsystem.
    //
    gModBuildCtx.Views    = views;
    gModBuildCtx.Capacity = kMaxModules;
    gModBuildCtx.Scope    = scope;

    status = IntDriverIterateDrivers(IntLixRkModuleCollectCallback, 0);

    gModBuildCtx.Views    = NULL;
    gModBuildCtx.Capacity = 0;
    gModBuildCtx.Scope    = NULL;

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeModuleViews(&views);
        return status;
    }

    const DWORD physicalDriversCount = views->PhysicalCount;

    // 3) 额外合并独立维护的物理模块视图（基于 do_init_module/free_module detour）。
    const DWORD beforePhysDetourCount = views->PhysicalCount;
    IntLixRkModulePhysPopulateView(views, kMaxModules, scope);
    const DWORD afterPhysDetourCount = views->PhysicalCount;

    // 4) 从模块映射区扫描可执行页，作为附加物理来源（防护隐藏链表但仍在执行的模块）。
    const DWORD beforeExecScanCount = views->PhysicalCount;
    IntLixRkModuleAddExecScan(views, kMaxModules);
    const DWORD afterExecScanCount = views->PhysicalCount;

    const DWORD physDetourAdded = afterPhysDetourCount - beforePhysDetourCount;
    const DWORD execScanAdded   = afterExecScanCount - beforeExecScanCount;

    // 5) sysfs 视图: module_kset 下的 kobject 列表（第三视图，增强 CV-4 论证力度）。
    INTSTATUS statusSysfs = IntLixRkModuleSysfsPopulateView(views, kMaxModules, scope);

    LOG("[LIX-RK] CV-4 build module views: logical=%u (status=0x%08x) "
        "physical=%u (drivers=%u phys_detour_add=%u exec_scan_add=%u exec_scan_active=%u) "
        "sysfs=%u (status=0x%08x)\n",
        logicalCount,
        statusLogical,
        views->PhysicalCount,
        physicalDriversCount,
        physDetourAdded,
        execScanAdded,
        IntLixRkModuleExecScanInProgress() ? 1u : 0u,
        views->SysfsCount,
        statusSysfs);

    *Views = views;

    return INT_STATUS_SUCCESS;
}


void
IntLixRkFreeModuleViews(
    _Inout_ LIX_RK_MODULE_VIEWS **Views
    )
{
    if (NULL == Views || NULL == *Views)
    {
        return;
    }

    LIX_RK_MODULE_VIEWS *views = *Views;

    if (views->Logical)
    {
        HpFreeAndNullWithTag(&views->Logical, IC_TAG_ALLOC);
    }

    if (views->Physical)
    {
        HpFreeAndNullWithTag(&views->Physical, IC_TAG_ALLOC);
    }

    if (views->Sysfs)
    {
        HpFreeAndNullWithTag(&views->Sysfs, IC_TAG_ALLOC);
    }

    HpFreeAndNullWithTag(Views, IC_TAG_ALLOC);
}
