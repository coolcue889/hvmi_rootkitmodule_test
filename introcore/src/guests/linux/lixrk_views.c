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


//
// Process cross‑view.
//

typedef struct _LIX_RK_PROCESS_BUILD_CTX
{
    LIX_RK_PROCESS_VIEWS *Views;
    DWORD                 Capacity;
} LIX_RK_PROCESS_BUILD_CTX;


// Global, single‑use context used while building process views.
static LIX_RK_PROCESS_BUILD_CTX gProcBuildCtx = { 0 };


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
    _Inout_ LIX_RK_PROCESS_VIEWS *Views
    )
{
    if (NULL == Views || NULL == Views->Physical)
    {
        return;
    }

    for (DWORD cpu = 0; cpu < gGuest.CpuCount; cpu++)
    {
        QWORD tsGva = 0;
        INTSTATUS status = IntLixTaskGetCurrentTaskStruct(cpu, &tsGva);
        if (!INT_SUCCESS(status) || !IS_KERNEL_POINTER_LIX(tsGva))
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

        Views->PhysicalCount++;
    }
}


INTSTATUS
IntLixRkBuildProcessViews(
    _Out_ LIX_RK_PROCESS_VIEWS **Views
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;

    LIX_RK_PROCESS_VIEWS *views = HpAllocWithTag(sizeof(*views), IC_TAG_ALLOC);
    if (NULL == views)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    memzero(views, sizeof(*views));

    // Allocate an upper‑bound buffer for logical entries; physical view will
    // reuse the same buffer for now.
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

    //
    // 1) Logical view: enumerate the real guest task list starting
    //    from init_task and following the tasks list + thread lists.
    //
    INTSTATUS status = IntLixTaskIterateGuestTasks(IntLixRkProcessGuestCollectCallback, 0);

    // Reset context regardless of the result.
    gProcBuildCtx.Views    = NULL;
    gProcBuildCtx.Capacity = 0;

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeProcessViews(&views);
        return status;
    }

    //
    // 2) Physical view: reuse introcore's internal task cache
    //    (gLixTasks) as the "who we still track" set, then augment
    //    it with a lightweight runqueue snapshot (current task on
    //    each CPU).
    //
    gProcBuildCtx.Views    = views;
    gProcBuildCtx.Capacity = LIX_PROCESSES_MAX_COUNT;

    status = IntLixTaskIterateTasks(IntLixRkProcessCollectCallback);

    gProcBuildCtx.Views    = NULL;
    gProcBuildCtx.Capacity = 0;

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeProcessViews(&views);
        return status;
    }

    IntLixRkProcessAugmentPhysicalWithRunqueue(views);

    *Views = views;

    return INT_STATUS_SUCCESS;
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
// Module cross‑view.
//

typedef struct _LIX_RK_MODULE_BUILD_CTX
{
    LIX_RK_MODULE_VIEWS *Views;
    DWORD                Capacity;
} LIX_RK_MODULE_BUILD_CTX;


static LIX_RK_MODULE_BUILD_CTX gModBuildCtx = { 0 };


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

    LIX_RK_MODULE_ENTRY *entry = &ctx->Views->Physical[ctx->Views->PhysicalCount++];

    entry->ModuleGva = pDriver->ObjectGva;
    entry->CoreBase  = pDriver->Lix.CoreLayout.Base;
    entry->CoreSize  = pDriver->Lix.CoreLayout.Size;

    memzero(entry->Name, sizeof(entry->Name));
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

    ctx->Views->LogicalCount++;

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBuildModuleViews(
    _Out_ LIX_RK_MODULE_VIEWS **Views
    )
{
    if (NULL == Views)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Views = NULL;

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

    gModBuildCtx.Views    = views;
    gModBuildCtx.Capacity = kMaxModules;

    //
    // 1) Logical view: walk the guest's 'modules' list in kernel memory.
    //
    INTSTATUS status = IntLixDrvIterateList(IntLixRkModuleGuestCollectCallback, 0);

    gModBuildCtx.Views    = NULL;
    gModBuildCtx.Capacity = 0;

    if (!INT_SUCCESS(status) &&
        status != INT_STATUS_NOT_INITIALIZED_HINT &&
        status != INT_STATUS_NOT_FOUND)
    {
        IntLixRkFreeModuleViews(&views);
        return status;
    }

    //
    // 2) Physical view: iterate introcore's internal driver list
    //    (gKernelDrivers) and build a view from the KERNEL_DRIVER
    //    objects already created by the Linux module subsystem.
    //
    gModBuildCtx.Views    = views;
    gModBuildCtx.Capacity = kMaxModules;

    status = IntDriverIterateDrivers(IntLixRkModuleCollectCallback, 0);

    gModBuildCtx.Views    = NULL;
    gModBuildCtx.Capacity = 0;

    if (!INT_SUCCESS(status))
    {
        IntLixRkFreeModuleViews(&views);
        return status;
    }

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

    HpFreeAndNullWithTag(Views, IC_TAG_ALLOC);
}
