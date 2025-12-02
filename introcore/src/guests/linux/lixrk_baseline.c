/*
 * Linux rootkit baseline subsystem – skeleton implementation.
 *
 * This file currently provides a minimal, no-op implementation of the
 * baseline manager. It is used by the rootkit module to wire lifecycle
 * and periodic checks; the actual anchor capture and comparison logic
 * will be implemented incrementally.
 */

#include "lixrk_baseline.h"
#include "guests.h"
#include "alerts.h"
#include "drivers.h"
#include "lixksym.h"
#include "lixprocess.h"
#include "introcpu.h"
#include "crc32.h"
#include "hook.h"
#include "lixrootkit.h"

#define LIX_RK_POINTER_OFFSET_THRESHOLD   (1ull << 32)

static QWORD
IntLixRkBaselineDecodePointerValue(
    QWORD EncodedValue
    )
{
    if (0 != gGuest.KernelVa)
    {
        QWORD kernelSpan = (0 != gGuest.KernelSize) ? (QWORD)gGuest.KernelSize : LIX_RK_POINTER_OFFSET_THRESHOLD;
        if (kernelSpan < LIX_RK_POINTER_OFFSET_THRESHOLD)
        {
            kernelSpan = LIX_RK_POINTER_OFFSET_THRESHOLD;
        }

        if (EncodedValue <= kernelSpan)
        {
            return gGuest.KernelVa + EncodedValue;
        }
    }

    return EncodedValue;
}


// Minimal anchor state: sys_call_table base pointer and MSR_LSTAR.
static QWORD   gSyscallTableVarGva = 0;   // 地址：sys_call_table 变量本身的 GVA
static QWORD   gSyscallTableBaseT0 = 0;   // T0 时 sys_call_table 指向的表基址
static BOOLEAN gSyscallTableValid  = FALSE;

// 对 sys_call_table 内容做简单的 CRC32，用于检测单独 entry 被 Hook。
// 为了兼顾性能与覆盖度，当前仅对前 4KB 做校验（约 512 个 entry）。
#define LIX_RK_SYSCALL_BYTES   4096u

static DWORD   gSyscallTableHashT0    = 0;
static DWORD   gSyscallTableHashLast  = 0;
static BOOLEAN gSyscallTableHashValid = FALSE;

static QWORD   gMsrLstarT0         = 0;   // T0 时的 IA32_LSTAR 值
static BOOLEAN gMsrLstarValid      = FALSE;

// modules 链表头锚点: "modules" list_head 的 next 指针。
static QWORD   gModulesListHeadGva  = 0;  // GVA: &modules (struct list_head)
static QWORD   gModulesHeadT0       = 0;  // T0 时 modules.next 的值
static BOOLEAN gModulesHeadValid    = FALSE;
static BOOLEAN gModulesListHeadBindTried = FALSE;  // 是否已尝试解析 "modules" 符号

// 进程链表头锚点: init_task.tasks 的 next 指针。
static QWORD   gInitTaskGva         = 0;  // GVA: init_task (struct task_struct)
static QWORD   gTasklistHeadT0      = 0;  // T0 时 init_task.tasks.next 的值
static BOOLEAN gTasklistHeadValid   = FALSE;
static BOOLEAN gTasklistHeadBindTried = FALSE; // 是否已尝试解析 init_task

// 通用代码前缀锚点: 若干关键函数起始若干字节的 CRC32, 用于检测 Inline Hook 等。
#define LIX_RK_CODE_PROLOGUE_BYTES   32u

// 是否为 sys_call_table 指针与内容启用 EPT 写监控。
// 0: 仅通过周期性 hash/指针对比进行检测, 不再对 sys_call_table 做写时 hook，
//    以减少 EPT 事件风暴。
// 1: 保持原有行为, 对 sys_call_table 指针 + 前若干字节内容设置 EPT WRITE hook。
#define LIX_RK_ENABLE_SYSCALL_EPT_HOOKS   0u

typedef struct _LIX_RK_CODE_ANCHOR_STATE
{
    const CHAR *AnchorName;     // 锚点名称, 例如 "func_commit_creds"
    const CHAR *KsymName;       // 对应的内核符号名, 例如 "commit_creds"

    QWORD       FuncGva;        // 函数入口 GVA

    DWORD       HashT0;         // T0 时前缀哈希
    DWORD       HashLast;       // 上一次检测到的哈希值
    BOOLEAN     Valid;          // 是否有效 (符号解析成功且计算过哈希)

    // 如检测到 inline hook, 这里记录一次解析出的跳转目标, 并在其上设置 EPT EXEC hook,
    // 用于进行行为跟踪。
    QWORD                       InlineTarget;      // 解析出的跳转目标 GVA (如有)
    HOOK_REGION_DESCRIPTOR     *InlineExecRegion;  // 对应的 EPT EXEC hook 区域 (如已设置)
    // 为了将函数前缀 hash 检测从纯周期扫描改为“事件驱动+兜底扫描”的混合模式,
    // 我们还会在函数前缀所在区域上设置一个 EPT WRITE hook, 一旦有写入发生就触发
    // 一次锚点检查。
    HOOK_REGION_DESCRIPTOR     *PrologueWriteRegion; // 针对函数前缀区域的 EPT WRITE hook
    QWORD                       InlineExecLastReportedTarget; // 上一次已上报的 inline target
} LIX_RK_CODE_ANCHOR_STATE;

// 关键函数前缀锚点集合 – 覆盖《内核函数和内核数据结构覆盖面分析和补充》中列出的
// “内核符号表函数监控列表”的主要函数。符号解析失败时会自动降级为未启用状态。
static LIX_RK_CODE_ANCHOR_STATE gCodeAnchors[] =
{
    //
    // 权限提升相关
    //
    { "func_commit_creds",        "commit_creds",         0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_prepare_kernel_cred", "prepare_kernel_cred",  0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_copy_creds",          "copy_creds",           0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_exit_creds",          "exit_creds",           0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_audit_alloc",         "audit_alloc",          0, 0, 0, FALSE, 0, NULL, NULL, 0 },

    //
    // 系统调用层
    //
    { "func_sys_read",            "__x64_sys_read",       0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_sys_write",           "__x64_sys_write",      0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_sys_open",            "__x64_sys_open",       0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_sys_getdents",        "__x64_sys_getdents",   0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_sys_getdents64",      "__x64_sys_getdents64", 0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_sys_kill",            "__x64_sys_kill",       0, 0, 0, FALSE, 0, NULL, NULL, 0 },

    //
    // VFS 内部实现
    //
    { "func_vfs_read",            "vfs_read",             0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_vfs_write",           "vfs_write",            0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_filldir",             "filldir",              0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_vfs_statx",           "vfs_statx",            0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func___d_lookup",          "__d_lookup",           0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_fillonedir",          "fillonedir",           0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_filldir64",           "filldir64",            0, 0, 0, FALSE, 0, NULL, NULL, 0 },

    //
    // 文件系统具体实现 (ext4 / procfs)
    //
    { "func_ext4_readdir",        "ext4_readdir",         0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_dcache_readdir",      "dcache_readdir",       0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_proc_root_readdir",   "proc_root_readdir",    0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_proc_pid_readdir",    "proc_pid_readdir",     0, 0, 0, FALSE, 0, NULL, NULL, 0 },

    //
    // 进程管理
    //
    { "func_find_task_by_vpid",   "find_task_by_vpid",    0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_do_exit",             "do_exit",              0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_do_fork",             "_do_fork",             0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_next_tgid",           "next_tgid",            0, 0, 0, FALSE, 0, NULL, NULL, 0 },

    //
    // 模块/符号管理
    //
    { "func_module_alloc",        "module_alloc",         0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_do_init_module",      "do_init_module",       0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_load_module",         "load_module",          0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_sys_delete_module",   "__x64_sys_delete_module", 0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_kallsyms_lookup_name","kallsyms_lookup_name", 0, 0, 0, FALSE, 0, NULL, NULL, 0 },

    //
    // 网络/控制相关
    //
    { "func_tcp4_seq_show",       "tcp4_seq_show",        0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_udp4_seq_show",       "udp4_seq_show",        0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_ip_rcv",              "ip_rcv",               0, 0, 0, FALSE, 0, NULL, NULL, 0 },
    { "func_inet_ioctl",          "inet_ioctl",           0, 0, 0, FALSE, 0, NULL, NULL, 0 },

    //
    // 执行装载路径
    //
    { "func_load_elf_binary",     "load_elf_binary",      0, 0, 0, FALSE, 0, NULL, NULL, 0 },
};

static const DWORD gCodeAnchorsCount = (DWORD)(sizeof(gCodeAnchors) / sizeof(gCodeAnchors[0]));

// 前缀 EPT WRITE hook 安装辅助的前向声明, 便于在运行时绑定/捕获 T0 时复用。
static INTSTATUS
IntLixRkEnsurePrologueWriteHook(
    _Inout_ LIX_RK_CODE_ANCHOR_STATE *Anchor
    );

//
// 仅对少数高价值函数维持前缀 EPT WRITE hook, 其它代码锚点只通过周期性 hash 对比
// 进行完整性检查, 以减少 EPT 写事件数量, 降低对 guest 的性能影响。
//
static BOOLEAN
IntLixRkIsHighValueCodeAnchor(
    _In_ const LIX_RK_CODE_ANCHOR_STATE *Anchor
    )
{
    if (NULL == Anchor || NULL == Anchor->AnchorName)
    {
        return FALSE;
    }

    //
    // 目前仅对以下内核函数保持事件驱动的 EPT 写监控:
    //  - func_commit_creds: 典型提权路径
    //  - func_copy_creds / func_exit_creds: 凭证复制与销毁
    //  - func_vfs_read: 文件读取篡改 / 内容隐藏
    //  - func_tcp4_seq_show / func_udp4_seq_show: 网络连接隐藏
    //  - func_inet_ioctl: Reptile 控制通道入口
    //  - func_ip_rcv: 基于“魔术包”的网络后门入口
    //  - func_load_elf_binary: 执行路径上的后门触发点
    //
    if (0 == strcmp(Anchor->AnchorName, "func_commit_creds") ||
        0 == strcmp(Anchor->AnchorName, "func_copy_creds") ||
        0 == strcmp(Anchor->AnchorName, "func_exit_creds") ||
        0 == strcmp(Anchor->AnchorName, "func_vfs_read") ||
        0 == strcmp(Anchor->AnchorName, "func_tcp4_seq_show") ||
        0 == strcmp(Anchor->AnchorName, "func_udp4_seq_show") ||
        0 == strcmp(Anchor->AnchorName, "func_inet_ioctl") ||
        0 == strcmp(Anchor->AnchorName, "func_ip_rcv") ||
        0 == strcmp(Anchor->AnchorName, "func_load_elf_binary"))
    {
        return TRUE;
    }

    return FALSE;
}

// 控制是否启用静态锚点检测 (T0 基线 vs 当前值)。当被禁用时, 所有检查函数
// 将直接返回, 不再产生 rkEventAnchorTamper 事件。初始默认关闭, 由 daemon
// 通过 !rk_bl_enable 显式启用。
static BOOLEAN gLixRkAnchorsEnabled = FALSE;
static BOOLEAN gLixRkInitialCheckPending = FALSE;

// 针对 sys_call_table 的 EPT 写监控 (事件驱动): 用一个专用 hook object 管理。
static HOOK_OBJECT_DESCRIPTOR *gLixRkHookObject        = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkSyscallBaseRegion = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkSyscallTableRegion = NULL;

// 当前一次锚点检查的来源 & 可疑模块提示 (由 EPT/MSR 路径设置, 由 Anchor 事件消费)。
static LIX_RK_CHECK_SOURCE   gLixRkCurrentCheckSource = lixRkCheckSourceUnknown;
static const KERNEL_DRIVER  *gLixRkOriginatorDriver   = NULL;


//
// 简单的锚点 diff 日志实现: 使用一个固定大小的环形缓冲区保存在内存中的变化记录。
// 后续可以在 daemon 侧增加命令用于导出/审核。
//

// 保留最近若干条锚点变化记录用于调试/在线查询；真正的持久化由 daemon 负责。
// 如果后续需要，可以进一步增大或改成动态数组。
#define LIX_RK_MAX_ANCHOR_DIFFS   1024u

static LIX_RK_ANCHOR_DIFF gAnchorDiffs[LIX_RK_MAX_ANCHOR_DIFFS];
static DWORD              gAnchorDiffCount;      // 总共写入过多少条 (单调递增, 可能大于数组长度)
static QWORD              gAnchorDiffNextId;     // 用于生成递增 Id

// 针对函数前缀锚点, 记录是否已经尝试过在运行时解析符号, 避免重复日志刷屏。
static BOOLEAN            gCodeAnchorsBindTried[sizeof(gCodeAnchors) / sizeof(gCodeAnchors[0])];

//
// 动态锚点绑定辅助: 在运行时 (guest 初始化完成后) 解析某些仅依赖符号/结构的锚点,
// 例如:
//  - modules_head: 解析全局 "modules" list_head 的 GVA;
//  - tasklist_head: 解析 init_task 的 GVA。
// 这样可以避免在 debug 命令 / T0 加载路径中做复杂扫描, 同时保证创建 T0 与加载 T0
// 之后, 后续检查逻辑看到的是同一套内部视图。
//
static void
IntLixRkBaselineEnsureRuntimeAnchors(
    void
    )
{
    // 1) modules_head: 解析全局 "modules" 符号。
    if (gModulesHeadValid && 0 == gModulesListHeadGva && !gModulesListHeadBindTried)
    {
        gModulesListHeadBindTried = TRUE;

        QWORD listHead = IntKsymFindByName("modules", NULL);
        if (0 != listHead)
        {
            gModulesListHeadGva = listHead;
            LOG("[LIX-RK-BL] Runtime anchor 'modules_head': resolved 'modules' list_head @ 0x%016llx\n",
                gModulesListHeadGva);
        }
        else
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'modules_head': failed to resolve 'modules' symbol; "
                    "checks will be limited.\n");
        }
    }

    // 2) tasklist_head: 解析 init_task 的 GVA。
    if (gTasklistHeadValid && 0 == gInitTaskGva && !gTasklistHeadBindTried)
    {
        gTasklistHeadBindTried = TRUE;

        QWORD initTask = 0;
        INTSTATUS status = IntLixGetInitTask(&initTask);
        if (INT_SUCCESS(status) && 0 != initTask)
        {
            gInitTaskGva = initTask;
            LOG("[LIX-RK-BL] Runtime anchor 'tasklist_head': resolved init_task @ 0x%016llx\n",
                gInitTaskGva);
        }
        else
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'tasklist_head': IntLixGetInitTask failed (0x%08x); "
                    "checks will be limited.\n", status);
        }
    }

    //
    // 3) 函数前缀锚点: 在 guest 初始化完成、符号解析可用后, 尝试为所有已启用的
    //    函数锚点解析函数入口 GVA, 并为其前缀区域安装 EPT WRITE hook。这样无论是
    //    通过 CaptureT0 还是通过 T0 文件加载, 后续检查逻辑看到的都是统一的
    //    FuncGva + HashT0/HashLast + PrologueWriteRegion 视图。
    //
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *anchor = &gCodeAnchors[i];

        //
        // 调试输出: 观察当前会话中每个代码锚点的状态, 便于分析为何某些 runtime
        // anchor 没有被解析/安装 EPT hook。
        //
        LOG("[LIX-RK-BL] Debug code anchor state[%u]: anchor=%s ksym=%s Valid=%d FuncGva=0x%016llx BindTried=%d\n",
            i,
            anchor->AnchorName,
            anchor->KsymName,
            anchor->Valid,
            anchor->FuncGva,
            gCodeAnchorsBindTried[i]);

        if (!anchor->Valid || 0 != anchor->FuncGva)
        {
            continue;
        }

        if (gCodeAnchorsBindTried[i])
        {
            continue;
        }

        gCodeAnchorsBindTried[i] = TRUE;

        QWORD funcGva = IntKsymFindByName(anchor->KsymName, NULL);
        if (0 != funcGva)
        {
            anchor->FuncGva = funcGva;

            INTSTATUS hstatus = IntLixRkEnsurePrologueWriteHook(anchor);
            if (INT_SUCCESS(hstatus))
            {
                LOG("[LIX-RK-BL] Runtime anchor '%s': resolved symbol '%s' @ 0x%016llx (EPT write hook active)\n",
                    anchor->AnchorName, anchor->KsymName, anchor->FuncGva);
            }
            else
            {
                LOG("[LIX-RK-BL] Runtime anchor '%s': resolved symbol '%s' @ 0x%016llx but failed to install EPT hook: 0x%08x\n",
                    anchor->AnchorName, anchor->KsymName, anchor->FuncGva, hstatus);
            }
        }
        else
        {
            WARNING("[LIX-RK-BL] Runtime anchor '%s': failed to resolve symbol '%s'; "
                    "inline hook checks for this anchor will be skipped until resolved.\n",
                    anchor->AnchorName, anchor->KsymName);
        }
    }
}

// 内部辅助: 记录一条新的 diff, 并返回填充后的条目。
static LIX_RK_ANCHOR_DIFF *
IntLixRkBaselineRecordDiff(
    _In_z_ const CHAR *AnchorName,
    _In_ QWORD OldValue,
    _In_ QWORD NewValue
    )
{
    DWORD index;
    LIX_RK_ANCHOR_DIFF *pDiff;

    if (NULL == AnchorName)
    {
        return NULL;
    }

    index = gAnchorDiffCount % LIX_RK_MAX_ANCHOR_DIFFS;
    pDiff = &gAnchorDiffs[index];

    memzero(pDiff, sizeof(*pDiff));

    pDiff->Id = ++gAnchorDiffNextId;

    // 简单使用 host 侧的 "时间戳": 这里直接复用 gEventId 或 CPU TSC.
    // 由于 introcore 内部没有统一的时间 API, 先用 gEventId 做一个单调递增的近似。
    pDiff->Timestamp = gEventId;

    strncpy(pDiff->AnchorName, AnchorName, sizeof(pDiff->AnchorName) - 1);

    //
    // 尽量记录触发本次锚点变化的模块身份: 在带来源信息的检查路径中,
    // gLixRkOriginatorDriver 会被设置为当前可疑模块; 这里直接复用其
    // NameHash 作为模块标识, 方便在 daemon / 后续分析中按模块聚合 diff。
    //
    if (NULL != gLixRkOriginatorDriver)
    {
        pDiff->ModuleNameHash = gLixRkOriginatorDriver->NameHash;
    }
    else
    {
        pDiff->ModuleNameHash = 0;
    }

    pDiff->OldValue = OldValue;
    pDiff->NewValue = NewValue;

    pDiff->State = lixRkDiffPending;

    gAnchorDiffCount++;

    return pDiff;
}


//
// EPT 写回调: 针对函数前缀所在区域。一旦检测到这些区域发生写入, 立即触发一次
// 带来源信息的锚点检查, 以“事件驱动”的方式检测 inline hook。
//
static INTSTATUS
IntLixRkCodeEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);
    UNREFERENCED_PARAMETER(Address);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    // 不阻断写入, 仅作为检测信号。
    *Action = introGuestAllowed;

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 尝试通过当前 RIP 解析出写入者模块, 便于在 AnchorTamper 事件中标记
    // Originator.Module。
    //
    KERNEL_DRIVER *pDriver = IntDriverFindByAddress(gVcpu->Regs.Rip);

    IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceCodeEpt, pDriver);

    return INT_STATUS_SUCCESS;
}


//
// 针对函数前缀锚点的辅助: 在给定 FuncGva 的前提下, 确保为其安装 EPT WRITE hook,
// 用于在代码前缀被修改时以“事件驱动”的方式触发一次锚点检查。
//
static INTSTATUS
IntLixRkEnsurePrologueWriteHook(
    _Inout_ LIX_RK_CODE_ANCHOR_STATE *Anchor
    )
{
    INTSTATUS status;

    if (NULL == Anchor || 0 == Anchor->FuncGva)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    // 仅对高价值锚点安装前缀写 hook, 其它锚点仅依赖周期性前缀 hash 检查。
    if (!IntLixRkIsHighValueCodeAnchor(Anchor))
    {
        return INT_STATUS_SUCCESS;
    }

    // 已经安装过则直接返回。
    if (NULL != Anchor->PrologueWriteRegion)
    {
        return INT_STATUS_SUCCESS;
    }

    if (NULL == gLixRkHookObject)
    {
        status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
        if (!INT_SUCCESS(status))
        {
            ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (code anchors) failed: 0x%08x\n", status);
            gLixRkHookObject = NULL;
            return status;
        }
    }

    status = IntHookObjectHookRegion(
        gLixRkHookObject,
        0,
        Anchor->FuncGva,
        LIX_RK_CODE_PROLOGUE_BYTES,
        IG_EPT_HOOK_WRITE,
        IntLixRkCodeEptCallback,
        Anchor,
        0,
        &Anchor->PrologueWriteRegion);
    if (!INT_SUCCESS(status))
    {
        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for %s prologue @0x%016llx: 0x%08x\n",
              Anchor->AnchorName, Anchor->FuncGva, status);
        Anchor->PrologueWriteRegion = NULL;
        return status;
    }

    LOG("[LIX-RK-BL] EPT write hook set on %s prologue @0x%016llx (len=%u)\n",
        Anchor->AnchorName, Anchor->FuncGva, LIX_RK_CODE_PROLOGUE_BYTES);

    return INT_STATUS_SUCCESS;
}


//
// Inline hook EXEC 回调: 当执行流跳入某个疑似 inline hook 目标地址时, 生成一条
// 结构化的 rkEventSuspiciousHook 事件, 记录:
//  - 原始函数 (AnchorName + FuncGva)
//  - 跳转目标地址 (InlineTarget)
//  - 当前 RIP 与所属模块 (Originator.Module)
//  - 原始函数所属模块 (Victim.Module)
//
static INTSTATUS
IntLixRkInlineExecCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Hook);
    UNREFERENCED_PARAMETER(Address);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    // 我们目前不阻断执行, 仅做行为记录。
    *Action = introGuestAllowed;

    LIX_RK_CODE_ANCHOR_STATE *anchor = (LIX_RK_CODE_ANCHOR_STATE *)Context;
    if (NULL == anchor)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    //
    // 若当前 inline target 与上一次已上报的目标一致，则无需重复生成日志。
    // 仅当首次观察到 inline hook，或该 hook 的目标发生变化时才立即上报。
    //
    if (0 == anchor->InlineTarget)
    {
        return INT_STATUS_SUCCESS;
    }

    if (anchor->InlineTarget == anchor->InlineExecLastReportedTarget)
    {
        return INT_STATUS_SUCCESS;
    }

    anchor->InlineExecLastReportedTarget = anchor->InlineTarget;

    EVENT_ROOTKIT_VIOLATION *pEvent = &gAlert.Rootkit;

    memzero(pEvent, sizeof(*pEvent));

    IntAlertFillVersionInfo(&pEvent->Header);

    pEvent->Header.Flags  = ALERT_FLAG_LINUX | ALERT_FLAG_ASYNC;
    if (gGuest.KernelBetaDetections)
    {
        pEvent->Header.Flags |= ALERT_FLAG_BETA;
    }

    pEvent->Header.Action  = introGuestAllowed;        // 目前仅记录, 不阻断
    pEvent->Header.Reason  = introReasonNoException;
    pEvent->Header.MitreID = idRootkit;

    pEvent->EventType = rkEventSuspiciousHook;
    pEvent->Severity  = 75;    // 比 AnchorTamper 略低, 但仍为高危

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    // 规则 ID/Name: 标明为 inline hook 行为 + 原始函数锚点名。
    strncpy(pEvent->RuleId,   "RK-INLINE-HOOK",         sizeof(pEvent->RuleId)   - 1);
    strncpy(pEvent->RuleName, anchor->AnchorName,       sizeof(pEvent->RuleName) - 1);

    // Victim: 原始函数所属模块 (若能解析), 否则 internal。
    pEvent->Victim.Type = introObjectTypeInternal;
    KERNEL_DRIVER *pVictimDrv = IntDriverFindByAddress(anchor->FuncGva);
    if (NULL != pVictimDrv)
    {
        pEvent->Victim.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(pVictimDrv, &pEvent->Victim.Module);
    }

    // Originator: 当前执行该 inline 目标代码的模块 (若能解析), 否则 internal。
    pEvent->Originator.Type = introObjectTypeInternal;
    KERNEL_DRIVER *pOrigDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);
    if (NULL != pOrigDrv)
    {
        pEvent->Originator.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(pOrigDrv, &pEvent->Originator.Module);
    }

    // 当前进程上下文, 便于在 daemon 侧看到 PID/进程名。
    IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "inline hook exec: anchor=%s orig_func=0x%016llx inline_target=0x%016llx "
             "current_rip=0x%016llx",
             anchor->AnchorName,
             anchor->FuncGva,
             anchor->InlineTarget,
             gVcpu->Regs.Rip);

    // 将原始函数地址与 inline 目标地址放入 ChangeSummary, 方便后续分析。
    pEvent->ChangeSummary.OldValue = anchor->FuncGva;
    pEvent->ChangeSummary.NewValue = anchor->InlineTarget;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation/inline_hook_exec) failed: 0x%08x\n",
                status);
    }

    return INT_STATUS_SUCCESS;
}


//
// EPT 写回调: 一旦 sys_call_table 相关区域被写, 立即触发一次锚点检查。
//
static INTSTATUS
IntLixRkSyscallEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);
    UNREFERENCED_PARAMETER(Address);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    //
    // 事件驱动实现: 在静态锚点检测启用时做一次完整检查, 不阻断写入。
    // 同时, 尝试通过当前 RIP 解析出可疑模块, 后续在 AnchorTamper 事件中抄录为 Originator.Module。
    //
    *Action = introGuestAllowed;

    if (gLixRkAnchorsEnabled)
    {
        KERNEL_DRIVER *pDriver = IntDriverFindByAddress(gVcpu->Regs.Rip);

        // 标记来源为 EPT, 并将可疑模块提示传给检查逻辑。
        IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceSyscallEpt, pDriver);
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineInit(
    void
    )
{
    //
    // 初始化基线子系统的运行时状态。注意: 对于已经通过 !rk_bl_merge 加载过的
    // 外部 T0 基线 (例如 daemon 在 introspection 激活后立刻加载的 JSON 文件),
    // 我们必须避免在这里清空已经存在的基线值, 否则会丢失这些 anchor 的 HashT0/
    // 指针等信息, 导致后续的首轮检查看不到任何锚点。
    //
    // 判断是否已经存在外部基线: 只要任意一个静态锚点已标记为有效, 或任意一个
    // 函数前缀锚点的 Valid=TRUE, 就认为已有有效的 T0 视图, 此时不再重置这些
    // 基线值, 仅初始化运行时辅助状态 (diff 缓冲区 / BindTried / hook 对象等)。
    //
    BOOLEAN haveExternalBaseline = FALSE;

    if (gSyscallTableValid || gModulesHeadValid || gTasklistHeadValid)
    {
        haveExternalBaseline = TRUE;
    }
    else
    {
        for (DWORD i = 0; i < gCodeAnchorsCount; i++)
        {
            if (gCodeAnchors[i].Valid)
            {
                haveExternalBaseline = TRUE;
                break;
            }
        }
    }

    if (!haveExternalBaseline)
    {
        //
        // 当前没有外部基线, 执行完整复位: 这是 rk_save_t0 等主动捕获 T0 时的情形。
        //
        gSyscallTableVarGva = 0;
        gSyscallTableBaseT0 = 0;
        gSyscallTableValid  = FALSE;

        gSyscallTableHashT0    = 0;
        gSyscallTableHashLast  = 0;
        gSyscallTableHashValid = FALSE;

        gMsrLstarT0    = 0;
        gMsrLstarValid = FALSE;

        gModulesListHeadGva = 0;
        gModulesHeadT0      = 0;
        gModulesHeadValid   = FALSE;
        gModulesListHeadBindTried = FALSE;

        gInitTaskGva       = 0;
        gTasklistHeadT0    = 0;
        gTasklistHeadValid = FALSE;
        gTasklistHeadBindTried = FALSE;
    }
    else
    {
        //
        // 已经有通过 !rk_bl_merge 加载的基线: 保留 HashT0/指针/Valid 等基线视图,
        // 仅重置运行时辅助状态, 以便 IntLixRkBaselineEnsureRuntimeAnchors 在后续
        // 首轮检查中基于这些基线值安装 EPT hook。
        //
        gModulesListHeadBindTried = FALSE;
        gTasklistHeadBindTried    = FALSE;
    }

    // 初始化 diff 日志状态 (无论是否已有基线, diff 总是按当前会话重新记录)。
    memzero(gAnchorDiffs, sizeof(gAnchorDiffs));
    gAnchorDiffCount  = 0;
    gAnchorDiffNextId = 0;
    memzero(gCodeAnchorsBindTried, sizeof(gCodeAnchorsBindTried));

    // 重置代码前缀锚点的“运行时状态”。如果当前会话尚无外部基线 (例如在 rk_save_t0
    // 捕获路径上), 则 HashT0/Valid 一并清零; 否则保留通过 !rk_bl_merge 加载的
    // T0 基线值，仅清理运行时相关字段 (FuncGva/InlineTarget/EPT 区域等)。
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        if (!haveExternalBaseline)
        {
            gCodeAnchors[i].HashT0   = 0;
            gCodeAnchors[i].HashLast = 0;
            gCodeAnchors[i].Valid    = FALSE;
        }
        else
        {
            if (gCodeAnchors[i].Valid)
            {
                // 确保 HashLast 与 T0 基线一致, 避免首轮检查时立刻报 diff。
                gCodeAnchors[i].HashLast = gCodeAnchors[i].HashT0;
            }
        }

        gCodeAnchors[i].FuncGva          = 0;
        gCodeAnchors[i].InlineTarget     = 0;
        gCodeAnchors[i].InlineExecRegion = NULL;
        gCodeAnchors[i].PrologueWriteRegion = NULL;
        gCodeAnchors[i].InlineExecLastReportedTarget = 0;
    }

    gLixRkHookObject        = NULL;
    gLixRkSyscallBaseRegion = NULL;
    gLixRkSyscallTableRegion = NULL;

    return INT_STATUS_SUCCESS;
}


void
IntLixRkBaselineUninit(
    void
    )
{
    //
    // 当前仅存在少量标志位和基线值，反初始化阶段直接清零这些状态即可。
    //
    gSyscallTableVarGva = 0;
    gSyscallTableBaseT0 = 0;
    gSyscallTableValid  = FALSE;

    gSyscallTableHashT0    = 0;
    gSyscallTableHashLast  = 0;
    gSyscallTableHashValid = FALSE;

    gMsrLstarT0    = 0;
    gMsrLstarValid = FALSE;

    gModulesListHeadGva = 0;
    gModulesHeadT0      = 0;
    gModulesHeadValid   = FALSE;
    gModulesListHeadBindTried = FALSE;

    gInitTaskGva       = 0;
    gTasklistHeadT0    = 0;
    gTasklistHeadValid = FALSE;
    gTasklistHeadBindTried = FALSE;

    memzero(gAnchorDiffs, sizeof(gAnchorDiffs));
    gAnchorDiffCount  = 0;
    gAnchorDiffNextId = 0;
    memzero(gCodeAnchorsBindTried, sizeof(gCodeAnchorsBindTried));

    gLixRkAnchorsEnabled = FALSE;
    gLixRkInitialCheckPending = FALSE;

    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        gCodeAnchors[i].FuncGva   = 0;
        gCodeAnchors[i].HashT0    = 0;
        gCodeAnchors[i].HashLast  = 0;
        gCodeAnchors[i].Valid     = FALSE;
        gCodeAnchors[i].InlineTarget     = 0;
        gCodeAnchors[i].InlineExecRegion = NULL;
        gCodeAnchors[i].PrologueWriteRegion = NULL;
    }

    if (NULL != gLixRkSyscallBaseRegion)
    {
        IntHookObjectRemoveRegion(&gLixRkSyscallBaseRegion, 0);
        gLixRkSyscallBaseRegion = NULL;
    }

    if (NULL != gLixRkSyscallTableRegion)
    {
        IntHookObjectRemoveRegion(&gLixRkSyscallTableRegion, 0);
        gLixRkSyscallTableRegion = NULL;
    }

    //
    // 移除所有针对函数前缀/inline 目标安装的 EPT 区域。
    //
    if (NULL != gLixRkHookObject)
    {
        for (DWORD i = 0; i < gCodeAnchorsCount; i++)
        {
            if (NULL != gCodeAnchors[i].InlineExecRegion)
            {
                IntHookObjectRemoveRegion(&gCodeAnchors[i].InlineExecRegion, 0);
                gCodeAnchors[i].InlineExecRegion = NULL;
            }

            if (NULL != gCodeAnchors[i].PrologueWriteRegion)
            {
                IntHookObjectRemoveRegion(&gCodeAnchors[i].PrologueWriteRegion, 0);
                gCodeAnchors[i].PrologueWriteRegion = NULL;
            }
        }
    }

    if (NULL != gLixRkHookObject)
    {
        IntHookObjectDestroy(&gLixRkHookObject, 0);
        gLixRkHookObject = NULL;
    }
}


static void
IntLixRkBaselineSendAnchorAlert(
    _In_z_ const CHAR *AnchorName,
    _In_ QWORD OldValue,
    _In_ QWORD NewValue
    )
///
/// @brief  发送一个锚点被篡改的 Rootkit 事件（rkEventAnchorTamper）。
///
{
    //
    // 先在本地 diff 日志中记录一次变化, 便于后续人工审核和滚动基线管理。
    //
    IntLixRkBaselineRecordDiff(AnchorName, OldValue, NewValue);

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

    pEvent->EventType = rkEventAnchorTamper;
    pEvent->Severity  = 90;    // 关键锚点，一般视为高危

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    // 规则 ID 根据来源做简单区分, 便于后续分析:
    //  - RK-ANCHOR-PERIODIC: 周期性检查发现
    //  - RK-ANCHOR-EPT:      EPT 写事件触发检查发现
    //  - RK-ANCHOR-MSR:      LSTAR MSR 写事件触发检查发现
    const char *ruleId = "RK-ANCHOR";
    const char *srcStr = "unknown";

    switch (gLixRkCurrentCheckSource)
    {
    case lixRkCheckSourcePeriodic:
        ruleId = "RK-ANCHOR-PERIODIC";
        srcStr = "periodic";
        break;
    case lixRkCheckSourceSyscallEpt:
        ruleId = "RK-ANCHOR-EPT";
        srcStr = "ept";
        break;
    case lixRkCheckSourceLstarMsr:
        ruleId = "RK-ANCHOR-MSR";
        srcStr = "msr";
        break;
    case lixRkCheckSourceCodeEpt:
        ruleId = "RK-ANCHOR-CODE";
        srcStr = "code_ept";
        break;
    case lixRkCheckSourceUnknown:
    default:
        ruleId = "RK-ANCHOR";
        srcStr = "unknown";
        break;
    }

    // 规则名直接使用锚点名，便于在 daemon 侧做归类与持久化。
    strncpy(pEvent->RuleId, ruleId, sizeof(pEvent->RuleId) - 1);
    strncpy(pEvent->RuleName, AnchorName, sizeof(pEvent->RuleName) - 1);

    // Victim 仍标记为 internal, anchor 本身属于抽象对象。
    pEvent->Victim.Type = introObjectTypeInternal;

    // Originator: 若有可疑模块提示, 则标记为模块; 否则保持 internal。
    pEvent->Originator.Type = introObjectTypeInternal;
    if (NULL != gLixRkOriginatorDriver)
    {
        pEvent->Originator.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(gLixRkOriginatorDriver, &pEvent->Originator.Module);
    }

    //
    // 尽可能填充当前进程信息, 便于在 daemon 侧日志中看到 PID/进程名。
    // 注意: 由于这是一个“全局状态检查”事件, 当前进程并不一定就是篡改者,
    // 仅作为参考上下文供分析使用。
    //
    IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "src=%s anchor '%s' changed: 0x%016llx -> 0x%016llx",
             srcStr, AnchorName, OldValue, NewValue);

    pEvent->ChangeSummary.OldValue = OldValue;
    pEvent->ChangeSummary.NewValue = NewValue;

    INTSTATUS status = IntNotifyIntroEvent(introEventRootkitViolation,
                                           pEvent,
                                           sizeof(*pEvent));
    if (!INT_SUCCESS(status))
    {
        WARNING("[WARNING] IntNotifyIntroEvent(introEventRootkitViolation) failed: 0x%08x\n", status);
    }
}


//
// Inline hook 行为跟踪: 当某个函数前缀哈希发生变化时, 尝试解析其前若干字节,
// 抽取出显式的跳转目标, 并在该目标上设置一个 EPT EXEC hook, 用于后续行为日志。
//
static INTSTATUS
IntLixRkInstallInlineExecHook(
    _Inout_ LIX_RK_CODE_ANCHOR_STATE *Anchor
    )
{
    INTSTATUS status;

    if (NULL == Anchor || 0 == Anchor->FuncGva)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    // 若已为该锚点设置过 exec hook, 不重复安装。
    if (NULL != Anchor->InlineExecRegion)
    {
        return INT_STATUS_SUCCESS;
    }

    BYTE  buf[16] = {0};
    DWORD readLen = 0;

    status = IntKernVirtMemRead(Anchor->FuncGva, sizeof(buf), buf, &readLen);
    if (!INT_SUCCESS(status) || readLen < 2)
    {
        WARNING("[LIX-RK-BL] InlineHook: IntKernVirtMemRead(%s) failed: 0x%08x (len=%u)\n",
                Anchor->AnchorName, status, readLen);
        return status;
    }

    QWORD target = 0;

    // 简单模式: 识别常见的几种 inline hook 跳转形式。
    if (buf[0] == 0xE9 && readLen >= 5)
    {
        // jmp rel32
        INT32 rel = *(INT32 *)&buf[1];
        target = Anchor->FuncGva + 5 + (INT64)rel;
    }
    else if (buf[0] == 0xEB && readLen >= 2)
    {
        // jmp rel8
        INT8 rel = *(INT8 *)&buf[1];
        target = Anchor->FuncGva + 2 + (INT64)rel;
    }
    else if (buf[0] == 0xFF && buf[1] == 0x25 && readLen >= 6)
    {
        // jmp [rip+disp32]
        INT32 disp = *(INT32 *)&buf[2];
        QWORD ptr  = Anchor->FuncGva + 6 + (INT64)disp;

        QWORD tgt = 0;
        status = IntKernVirtMemFetchQword(ptr, &tgt);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] InlineHook: IntKernVirtMemFetchQword(0x%016llx) failed: 0x%08x\n",
                    ptr, status);
        }
        else
        {
            target = tgt;
        }
    }

    if (0 == target || !IS_KERNEL_POINTER_LIX(target))
    {
        WARNING("[LIX-RK-BL] InlineHook: no supported jump pattern for %s; target=0x%016llx\n",
                Anchor->AnchorName, target);
        return INT_STATUS_NOT_NEEDED_HINT;
    }

    // 记录目标地址, 方便后续调试。
    Anchor->InlineTarget = target;
    Anchor->InlineExecLastReportedTarget = 0;

    if (NULL == gLixRkHookObject)
    {
        status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
        if (!INT_SUCCESS(status))
        {
            ERROR("[ERROR] InlineHook: IntHookObjectCreate failed: 0x%08x\n", status);
            return status;
        }
    }

    //
    // 为了最小侵入性, 我们仅设置一个 EXEC hook, 回调中目前不做阻断, 仅依赖
    // 通用的 EPT 事件路径 (若将来扩展专用回调, 可在此处替换)。
    //
    status = IntHookObjectHookRegion(
        gLixRkHookObject,
        0,
        target,
        PAGE_SIZE,              // 先按一页监控, 足以捕获跳入地址的执行
        IG_EPT_HOOK_EXECUTE,
        IntLixRkInlineExecCallback,   // 专用 inline hook EXEC 行为记录回调
        Anchor,
        0,
        &Anchor->InlineExecRegion);
    if (!INT_SUCCESS(status))
    {
        ERROR("[ERROR] InlineHook: IntHookObjectHookRegion(exec) failed for %s target=0x%016llx: 0x%08x\n",
              Anchor->AnchorName, target, status);
        Anchor->InlineExecRegion = NULL;
        return status;
    }

    LOG("[LIX-RK-BL] InlineHook: %s jump target=0x%016llx hooked for EXEC.\n",
        Anchor->AnchorName, target);

    return INT_STATUS_SUCCESS;
}
INTSTATUS
IntLixRkBaselineCaptureT0(
    void
    )
{
    INTSTATUS status = INT_STATUS_SUCCESS;

    //
    // 1) sys_call_table 变量地址 + T0 基址 + 内容哈希
    //
    gSyscallTableVarGva = IntKsymFindByName("sys_call_table", NULL);
    if (0 == gSyscallTableVarGva)
    {
        WARNING("[LIX-RK-BL] Could not resolve 'sys_call_table' symbol; skipping this anchor.\n");
    }
    else
    {
        status = IntKernVirtMemFetchQword(gSyscallTableVarGva, &gSyscallTableBaseT0);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword for sys_call_table failed: 0x%08x\n", status);
            gSyscallTableVarGva = 0;
        }
        else
        {
            gSyscallTableValid = TRUE;
            LOG("[LIX-RK-BL] T0 sys_call_table: var@0x%016llx -> base 0x%016llx\n",
                gSyscallTableVarGva, gSyscallTableBaseT0);

            //
            // 额外：对 sys_call_table 前若干字节做 CRC32，作为内容锚点。
            //
            BYTE buffer[LIX_RK_SYSCALL_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gSyscallTableBaseT0,
                                        LIX_RK_SYSCALL_BYTES,
                                        buffer,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead for sys_call_table contents failed: 0x%08x (len=%u)\n",
                        status, readLen);
            }
            else
            {
                gSyscallTableHashT0 =
                    Crc32ComputeFast(buffer, readLen, INITIAL_CRC_VALUE);
                gSyscallTableHashLast  = gSyscallTableHashT0;
                gSyscallTableHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 sys_call_table hash: 0x%08x (len=%u)\n",
                    gSyscallTableHashT0, readLen);
            }

            //
            // 事件驱动锚点监控: 可选地为 sys_call_table 指针和表内容设置 EPT 写 hook。
            // 出于性能考虑, 默认关闭此路径, 仅依赖周期性的指针/哈希对比来检测篡改。
            //
#if LIX_RK_ENABLE_SYSCALL_EPT_HOOKS
            if (NULL == gLixRkHookObject)
            {
                status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject failed: 0x%08x\n", status);
                }
            }

            if (NULL != gLixRkHookObject)
            {
                // 1) 监控 sys_call_table 变量自身 (指针值)
                if (NULL == gLixRkSyscallBaseRegion)
                {
                    status = IntHookObjectHookRegion(
                        gLixRkHookObject,
                        0,
                        gSyscallTableVarGva,
                        sizeof(QWORD),
                        IG_EPT_HOOK_WRITE,
                        IntLixRkSyscallEptCallback,
                        NULL,
                        0,
                        &gLixRkSyscallBaseRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion for sys_call_table base failed: 0x%08x\n",
                              status);
                        gLixRkSyscallBaseRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on sys_call_table pointer @0x%016llx\n",
                            gSyscallTableVarGva);
                    }
                }

                // 2) 监控 sys_call_table 表内容 (前 LIX_RK_SYSCALL_BYTES 字节)
                if (NULL == gLixRkSyscallTableRegion)
                {
                    status = IntHookObjectHookRegion(
                        gLixRkHookObject,
                        0,
                        gSyscallTableBaseT0,
                        LIX_RK_SYSCALL_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkSyscallEptCallback,
                        NULL,
                        0,
                        &gLixRkSyscallTableRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion for sys_call_table contents failed: 0x%08x\n",
                              status);
                        gLixRkSyscallTableRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on sys_call_table contents @0x%016llx (len=%u)\n",
                            gSyscallTableBaseT0, LIX_RK_SYSCALL_BYTES);
                    }
                }
            }
#endif // LIX_RK_ENABLE_SYSCALL_EPT_HOOKS
        }
    }

    //
    // 1b) modules 链表头锚点: 监控全局 "modules" list_head 的 next 指针。
    //
    gModulesListHeadGva = IntKsymFindByName("modules", NULL);
    if (0 == gModulesListHeadGva)
    {
        WARNING("[LIX-RK-BL] Could not resolve 'modules' symbol; skipping this anchor.\n");
    }
    else
    {
        status = IntKernVirtMemFetchQword(gModulesListHeadGva, &gModulesHeadT0);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword for modules list_head failed: 0x%08x\n", status);
            gModulesListHeadGva = 0;
        }
        else
        {
            gModulesHeadValid = TRUE;

            LOG("[LIX-RK-BL] T0 modules head: list_head@0x%016llx -> next 0x%016llx\n",
                gModulesListHeadGva, gModulesHeadT0);
        }
    }

    //
    // 1c) 进程链表头锚点: init_task.tasks.next 指针。
    //
    {
        QWORD initTask = 0;

        status = IntLixGetInitTask(&initTask);
        if (!INT_SUCCESS(status) || 0 == initTask)
        {
            WARNING("[LIX-RK-BL] IntLixGetInitTask failed: 0x%08x; skipping tasklist_head anchor.\n", status);
        }
        else
        {
            QWORD headNext = 0;

            status = IntKernVirtMemFetchQword(initTask + LIX_FIELD(TaskStruct, Tasks), &headNext);
            if (!INT_SUCCESS(status))
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(init_task.tasks.next) failed: 0x%08x\n", status);
            }
            else
            {
                gInitTaskGva       = initTask;
                gTasklistHeadT0    = headNext;
                gTasklistHeadValid = TRUE;

                LOG("[LIX-RK-BL] T0 tasklist head: init_task@0x%016llx tasks.next=0x%016llx\n",
                    gInitTaskGva, gTasklistHeadT0);
            }
        }
    }

    //
    // 1d) 关键函数前缀锚点: 对若干核心函数前 N 字节机器码做 CRC32, 用于检测 Inline Hook。
    //
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *anchor = &gCodeAnchors[i];

        anchor->FuncGva = IntKsymFindByName(anchor->KsymName, NULL);
        if (0 == anchor->FuncGva)
        {
            WARNING("[LIX-RK-BL] Could not resolve symbol '%s' for anchor '%s'; skipping.\n",
                    anchor->KsymName, anchor->AnchorName);
            anchor->Valid = FALSE;
            continue;
        }

        BYTE  buf[LIX_RK_CODE_PROLOGUE_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(anchor->FuncGva,
                                    LIX_RK_CODE_PROLOGUE_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead for '%s' (%s) failed: 0x%08x (len=%u)\n",
                    anchor->KsymName, anchor->AnchorName, status, readLen);
            anchor->FuncGva = 0;
            anchor->Valid   = FALSE;
            continue;
        }

        anchor->HashT0   =
            Crc32ComputeFast(buf, readLen, INITIAL_CRC_VALUE);
        anchor->HashLast = anchor->HashT0;
        anchor->Valid    = TRUE;

        LOG("[LIX-RK-BL] T0 %s ('%s'): func@0x%016llx hash=0x%08x (len=%u)\n",
            anchor->AnchorName, anchor->KsymName,
            anchor->FuncGva, anchor->HashT0, readLen);

        //
        // 针对函数前缀区域安装 EPT WRITE hook, 一旦这些代码区域被写入, 立即触发一次
        // 锚点检查, 用于“事件驱动”的 inline hook 检测。
        //
        INTSTATUS hstatus = IntLixRkEnsurePrologueWriteHook(anchor);
        if (!INT_SUCCESS(hstatus))
        {
            LOG("[LIX-RK-BL] Failed to install EPT write hook for %s prologue @0x%016llx: 0x%08x\n",
                anchor->AnchorName, anchor->FuncGva, hstatus);
        }
    }

    //
    // 2) IA32_LSTAR T0 值
    //
    QWORD lstar = 0;
    status = IntSyscallRead(IG_CURRENT_VCPU, NULL, &lstar);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK-BL] IntSyscallRead (LSTAR) failed: 0x%08x\n", status);
    }
    else
    {
        gMsrLstarT0    = lstar;
        gMsrLstarValid = TRUE;
        LOG("[LIX-RK-BL] T0 IA32_LSTAR: 0x%016llx\n", gMsrLstarT0);
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineCheckAnchors(
    void
    )
{
    INTSTATUS status;

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_NOT_NEEDED_HINT;
    }

    //
    // 确保运行时锚点 (modules_head / tasklist_head 等) 在 guest 初始化完成后
    // 至少绑定一次符号/GVA。这样无论是通过 CaptureT0 还是通过 T0 文件加载,
    // 后续检查逻辑看到的都是统一的内部视图。
    //
    IntLixRkBaselineEnsureRuntimeAnchors();

    //
    // sys_call_table anchor: 基址 + 内容哈希
    //
    if (gSyscallTableValid && 0 != gSyscallTableVarGva)
    {
        QWORD currentBase = 0;

        status = IntKernVirtMemFetchQword(gSyscallTableVarGva, &currentBase);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(sys_call_table) failed: 0x%08x\n", status);
        }
        else
        {
            if (currentBase != gSyscallTableBaseT0)
            {
                IntLixRkBaselineSendAnchorAlert("sys_call_table_base",
                                                gSyscallTableBaseT0,
                                                currentBase);

                // 一旦发现偏移，可以选择更新 T0 或者继续保持原值；
                // 目前保持原值，让后续周期继续看到异常。
            }

            //
            // 如果有内容哈希，可进一步检查单独 entry 被 Hook 的场景。
            //
            if (gSyscallTableHashValid)
            {
                BYTE buffer[LIX_RK_SYSCALL_BYTES] = {0};
                DWORD readLen = 0;

                status = IntKernVirtMemRead(gSyscallTableBaseT0,
                                            LIX_RK_SYSCALL_BYTES,
                                            buffer,
                                            &readLen);
                if (!INT_SUCCESS(status) || 0 == readLen)
                {
                    WARNING("[LIX-RK-BL] IntKernVirtMemRead(sys_call_table) failed in check: 0x%08x (len=%u)\n",
                            status, readLen);
                }
                else
                {
                    DWORD currentHash =
                        Crc32ComputeFast(buffer, readLen, INITIAL_CRC_VALUE);

                    if (currentHash != gSyscallTableHashLast)
                    {
                        // 只在 hash 相比上一次有变化时告警，避免刷屏。
                        IntLixRkBaselineSendAnchorAlert("sys_call_table_hash",
                                                        gSyscallTableHashT0,
                                                        currentHash);

                        gSyscallTableHashLast = currentHash;
                    }
                }
            }
        }
    }

    //
    // modules 链表头锚点: 监控 "modules" list_head 的 next 指针是否被篡改。
    //
    if (gModulesHeadValid && 0 != gModulesListHeadGva)
    {
        QWORD currentHead = 0;

        status = IntKernVirtMemFetchQword(gModulesListHeadGva, &currentHead);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(modules) failed in check: 0x%08x\n", status);
        }
        else if (currentHead != gModulesHeadT0)
        {
            IntLixRkBaselineSendAnchorAlert("modules_head",
                                            gModulesHeadT0,
                                            currentHead);
        }
    }

    //
    // 进程链表头锚点: init_task.tasks.next 指针。
    //
    if (gTasklistHeadValid && 0 != gInitTaskGva)
    {
        QWORD currentHead = 0;

        status = IntKernVirtMemFetchQword(gInitTaskGva + LIX_FIELD(TaskStruct, Tasks),
                                          &currentHead);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(init_task.tasks.next) failed in check: 0x%08x\n",
                    status);
        }
        else if (currentHead != gTasklistHeadT0)
        {
            IntLixRkBaselineSendAnchorAlert("tasklist_head",
                                            gTasklistHeadT0,
                                            currentHead);
        }
    }

    //
    // IA32_LSTAR anchor
    //
    if (gMsrLstarValid)
    {
        QWORD lstar = 0;

        status = IntSyscallRead(IG_CURRENT_VCPU, NULL, &lstar);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntSyscallRead(LSTAR) failed in check: 0x%08x\n", status);
        }
        else if (lstar != gMsrLstarT0)
        {
            IntLixRkBaselineSendAnchorAlert("IA32_LSTAR", gMsrLstarT0, lstar);
        }
    }

    //
    // 关键函数前缀锚点: 对若干核心函数前缀哈希做对比, 检测 Inline Hook。
    //
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *anchor = &gCodeAnchors[i];

        if (!anchor->Valid || 0 == anchor->FuncGva)
        {
            continue;
        }

        BYTE  buf[LIX_RK_CODE_PROLOGUE_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(anchor->FuncGva,
                                    LIX_RK_CODE_PROLOGUE_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(%s/'%s') failed in check: 0x%08x (len=%u)\n",
                    anchor->AnchorName, anchor->KsymName, status, readLen);
            continue;
        }

        DWORD currentHash =
            Crc32ComputeFast(buf, readLen, INITIAL_CRC_VALUE);

        // 仅在当前 hash 与上一次观测值不同的情况下告警, 避免在同一偏移上重复刷日志。
        if (currentHash != anchor->HashLast)
        {
            IntLixRkBaselineSendAnchorAlert(anchor->AnchorName,
                                            anchor->HashT0,
                                            currentHash);

            anchor->HashLast = currentHash;

            //
            // 尝试在新的前言上解析 inline hook 跳转目标, 并为该目标安装
            // EPT EXEC hook, 以便后续对 hook 代码进行行为跟踪。
            //
            IntLixRkInstallInlineExecHook(anchor);
        }
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineCheckAnchorsSource(
    _In_ LIX_RK_CHECK_SOURCE Source,
    _In_opt_ const KERNEL_DRIVER *OriginatorDriver
    )
///
/// @brief  带来源信息的锚点检查入口。
///
/// 在一次调用范围内设置当前检查来源和可疑模块提示, 供后续 AnchorTamper 事件使用。
///
{
    LIX_RK_CHECK_SOURCE prevSource = gLixRkCurrentCheckSource;
    const KERNEL_DRIVER *prevDrv   = gLixRkOriginatorDriver;

    gLixRkCurrentCheckSource = Source;
    gLixRkOriginatorDriver   = OriginatorDriver;

    INTSTATUS status = IntLixRkBaselineCheckAnchors();

    gLixRkCurrentCheckSource = prevSource;
    gLixRkOriginatorDriver   = prevDrv;

    return status;
}


void
IntLixRkBaselineSetEnabled(
    _In_ BOOLEAN Enabled
    )
{
    BOOLEAN prev = gLixRkAnchorsEnabled;
    INTSTATUS status;
    const char *osName = "unknown";

    switch (gGuest.OSType)
    {
    case introGuestWindows:
        osName = "windows";
        break;
    case introGuestLinux:
        osName = "linux";
        break;
    default:
        osName = "unknown";
        break;
    }

    gLixRkAnchorsEnabled = Enabled ? TRUE : FALSE;

    LOG("[LIX-RK-BL] Static anchor checks %s.\n",
        gLixRkAnchorsEnabled ? "ENABLED" : "DISABLED");

    if (gLixRkAnchorsEnabled && !prev)
    {
        LOG("[LIX-RK-BL] Enable prerequisites: Initialized=%d GuestInitialized=%d OSType=%s(%u)\n",
            gGuest.Initialized,
            gGuest.GuestInitialized,
            osName,
            gGuest.OSType);

        //
        // 启用静态锚点检测时机的选择：
        //  - 之前的实现是仅设置 gLixRkInitialCheckPending 标志，然后等待后续某个
        //    时刻 (例如 IntLixRootkitInit / IntLixRootkitPeriodicCheck) 来触发首次检查。
        //  - 但在实际时序中，rootkit 子系统已经在 NewGuestNotification 期间完成 init，
        //    而 T0 加载和 !rk_bl_enable 是在其之后由 daemon 触发的，这会导致首次检查
        //    延迟到下一次 timer tick，甚至在崩溃/关闭前根本没有执行。
        //
        // 为了在“足够合理且对齐时序”的点上自动启用 inline hook 监控，这里采用折中策略：
        //  1) 仍然设置 gLixRkInitialCheckPending，作为兜底机制；
        //  2) 如果此时 guest 已经完成初始化 (gGuest.Initialized / gGuest.GuestInitialized)，
        //     且是 Linux 来宾，则在当前上下文中直接执行一次完整的基线检查。这会：
        //       - 通过 IntLixRkBaselineEnsureRuntimeAnchors 解析所有 Runtime anchor
        //         (modules_head / tasklist_head / 各个 func_* )；
        //       - 在函数前缀上安装 EPT WRITE hook；
        //       - 记录一次性日志：
        //           [LIX-RK-BL] Runtime anchor 'func_xxx': ... (EPT write hook active)
        //     从而保证在 T0 被加载并执行 !rk_bl_enable 之后，当前 hvmid 会话中立刻开始
        //     进行 inline hook 监控，而不再依赖定时器。
        //
        // 注意：
        //  - 若在 guest 尚未完全初始化前就调用 !rk_bl_enable，则上述条件不满足，
        //    本次不会主动检查，后续仍可由 IntLixRootkitInit/IntLixRootkitPeriodicCheck
        //    通过 gLixRkInitialCheckPending 触发首轮检查，避免时序过早导致崩溃。
        //
        gLixRkInitialCheckPending = TRUE;

        BOOLEAN rootkitReady = IntLixRootkitIsInitialized();
        BOOLEAN guestReady = gGuest.Initialized && gGuest.GuestInitialized;
        BOOLEAN isLinux = (gGuest.OSType == introGuestLinux);

        if (rootkitReady && guestReady && isLinux)
        {
            // 在 guest 完全初始化后的上下文中直接进行首轮检查。
            gLixRkInitialCheckPending = FALSE;

            status = IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourcePeriodic, NULL);
            if (!INT_SUCCESS(status) && status != INT_STATUS_NOT_NEEDED_HINT)
            {
                WARNING("[LIX-RK-BL] Initial baseline check after enable failed: 0x%08x\n",
                        status);
            }
            else
            {
                LOG("[LIX-RK-BL] Initial baseline check after enable completed (status=0x%08x).\n",
                    status);
            }
        }
        else
        {
            LOG("[LIX-RK-BL] Initial baseline check deferred: rootkitReady=%d guestReady=%d isLinux=%d\n",
                rootkitReady, guestReady, isLinux);
        }
    }
    else if (!gLixRkAnchorsEnabled)
    {
        gLixRkInitialCheckPending = FALSE;
    }
}


BOOLEAN
IntLixRkBaselineConsumeInitialCheckPending(
    void
    )
{
    if (!gLixRkInitialCheckPending)
    {
        return FALSE;
    }

    gLixRkInitialCheckPending = FALSE;
    return TRUE;
}

BOOLEAN
IntLixRkBaselineIsEnabled(
    void
    )
{
    return gLixRkAnchorsEnabled;
}


INTSTATUS
IntLixRkBaselineUpdateAnchor(
    _In_z_ const CHAR *AnchorName,
    _In_ QWORD NewValue
    )
{
    if (NULL == AnchorName)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    //
    // 目前支持的锚点名称与发送 Rootkit 事件时使用的一致:
    //  - "sys_call_table_base"
    //  - "sys_call_table_hash"
    //  - "IA32_LSTAR"
    //  - "modules_head"
    //  - "tasklist_head"
    //  - 若干函数前缀锚点 (例如 "func_commit_creds" 等)
    //

    if (0 == strcmp(AnchorName, "sys_call_table_base"))
    {
        QWORD resolvedBase = IntLixRkBaselineDecodePointerValue(NewValue);

        gSyscallTableBaseT0 = resolvedBase;
        gSyscallTableValid  = TRUE;

        //
        // 保证与 CaptureT0 路径一致: 在首次从基线加载时解析 sys_call_table 变量的 GVA,
        // 这样后续检查中可以读取当前指针值并检测偏移。
        //
        if (0 == gSyscallTableVarGva)
        {
            gSyscallTableVarGva = IntKsymFindByName("sys_call_table", NULL);
            if (0 == gSyscallTableVarGva)
            {
                WARNING("[LIX-RK-BL] Baseline update: failed to resolve 'sys_call_table' symbol; "
                        "sys_call_table_base checks will be limited.\n");
            }
        }

        LOG("[LIX-RK-BL] Baseline updated: sys_call_table_base = 0x%016llx\n",
            gSyscallTableBaseT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "sys_call_table_hash"))
    {
        // NewValue 以 64 位传入, 实际上仅使用低 32 位作为 CRC32。
        gSyscallTableHashT0    = (DWORD)NewValue;
        gSyscallTableHashLast  = gSyscallTableHashT0;
        gSyscallTableHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: sys_call_table_hash = 0x%08x\n",
            gSyscallTableHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "IA32_LSTAR"))
    {
        gMsrLstarT0    = NewValue;
        gMsrLstarValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: IA32_LSTAR = 0x%016llx\n",
            gMsrLstarT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "modules_head"))
    {
        QWORD resolved = IntLixRkBaselineDecodePointerValue(NewValue);

        gModulesHeadT0    = resolved;
        gModulesHeadValid = TRUE;

        //
        // 与 CaptureT0 保持一致: 在首次从基线加载时解析全局 "modules" list_head 的 GVA,
        // 这样后续检查中可以直接读取当前 next 指针并检测 DKOM。
        //
        if (0 == gModulesListHeadGva)
        {
            gModulesListHeadGva = IntKsymFindByName("modules", NULL);
            if (0 == gModulesListHeadGva)
            {
                WARNING("[LIX-RK-BL] Baseline update: failed to resolve 'modules' symbol; "
                        "modules_head anchor checks will be limited.\n");
            }
        }

        LOG("[LIX-RK-BL] Baseline updated: modules_head = 0x%016llx\n",
            gModulesHeadT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "tasklist_head"))
    {
        QWORD resolved = IntLixRkBaselineDecodePointerValue(NewValue);

        gTasklistHeadT0    = resolved;
        gTasklistHeadValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: tasklist_head = 0x%016llx\n",
            gTasklistHeadT0);

        return INT_STATUS_SUCCESS;
    }

    // 尝试匹配函数前缀锚点 (func_*)。
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *anchor = &gCodeAnchors[i];

        if (0 == strcmp(AnchorName, anchor->AnchorName))
        {
            // 更新基线 hash; HashLast 用作“上一次观测值”, 仅在 hash 变化时告警。
            anchor->HashT0   = (DWORD)NewValue;
            anchor->HashLast = anchor->HashT0;

            //
            // 此处仅标记“该锚点的基线哈希已知并应被监控”。实际的符号解析以及
            // 前缀 EPT WRITE hook 安装统一由 IntLixRkBaselineEnsureRuntimeAnchors
            // 在运行时完成, 以避免在加载 T0 时因符号解析暂时失败而永久禁用锚点。
            //
            anchor->Valid = TRUE;

            LOG("[LIX-RK-BL] Baseline updated (code anchor): %s hash = 0x%08x\n",
                anchor->AnchorName, anchor->HashT0);

            return INT_STATUS_SUCCESS;
        }
    }

    // 未知锚点名称。
    WARNING("[LIX-RK-BL] IntLixRkBaselineUpdateAnchor: unsupported anchor '%s'\n",
            AnchorName);

    return INT_STATUS_NOT_SUPPORTED;
}


INTSTATUS
IntLixRkBaselineExportT0(
    _Out_ LIX_RK_T0_EXPORT *Export
    )
{
    if (NULL == Export)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    memzero(Export, sizeof(*Export));

    Export->KernelBaseValid = (0 != gGuest.KernelVa);
    Export->KernelBase      = gGuest.KernelVa;

    Export->SyscallTableBaseValid = gSyscallTableValid && (0 != gSyscallTableVarGva);
    Export->SyscallTableBase      = gSyscallTableBaseT0;

    Export->SyscallTableHashValid = gSyscallTableHashValid;
    Export->SyscallTableHash      = gSyscallTableHashT0;

    Export->MsrLstarValid         = gMsrLstarValid;
    Export->MsrLstar              = gMsrLstarT0;

    Export->ModulesHeadValid      = gModulesHeadValid && (0 != gModulesListHeadGva);
    Export->ModulesHead           = gModulesHeadT0;

    Export->TasklistHeadValid     = gTasklistHeadValid && (0 != gInitTaskGva);
    Export->TasklistHead          = gTasklistHeadT0;

    // 将代码前缀锚点映射到导出结构中的字段。
    // 若符号解析失败或尚未初始化, 对应 Valid 字段保持 FALSE。
    Export->FuncCommitCredsValid           = FALSE;
    Export->FuncCommitCredsHash            = 0;
    Export->FuncPrepareKernelCredValid     = FALSE;
    Export->FuncPrepareKernelCredHash      = 0;
    Export->FuncSysGetdents64Valid         = FALSE;
    Export->FuncSysGetdents64Hash          = 0;
    Export->FuncFilldirValid               = FALSE;
    Export->FuncFilldirHash                = 0;

    Export->FuncSysReadValid               = FALSE;
    Export->FuncSysReadHash                = 0;
    Export->FuncSysWriteValid              = FALSE;
    Export->FuncSysWriteHash               = 0;
    Export->FuncSysOpenValid               = FALSE;
    Export->FuncSysOpenHash                = 0;
    Export->FuncSysGetdentsValid           = FALSE;
    Export->FuncSysGetdentsHash            = 0;
    Export->FuncSysKillValid               = FALSE;
    Export->FuncSysKillHash                = 0;

    Export->FuncVfsReadValid               = FALSE;
    Export->FuncVfsReadHash                = 0;
    Export->FuncVfsWriteValid              = FALSE;
    Export->FuncVfsWriteHash               = 0;
    Export->FuncVfsStatxValid              = FALSE;
    Export->FuncVfsStatxHash               = 0;
    Export->FuncDLookupValid               = FALSE;
    Export->FuncDLookupHash                = 0;

    Export->FuncFindTaskByVpidValid        = FALSE;
    Export->FuncFindTaskByVpidHash         = 0;
    Export->FuncDoExitValid                = FALSE;
    Export->FuncDoExitHash                 = 0;
    Export->FuncDoForkValid                = FALSE;
    Export->FuncDoForkHash                 = 0;

    Export->FuncModuleAllocValid           = FALSE;
    Export->FuncModuleAllocHash            = 0;
    Export->FuncDoInitModuleValid          = FALSE;
    Export->FuncDoInitModuleHash           = 0;
    Export->FuncLoadModuleValid            = FALSE;
    Export->FuncLoadModuleHash             = 0;
    Export->FuncSysDeleteModuleValid       = FALSE;
    Export->FuncSysDeleteModuleHash        = 0;
    Export->FuncKallsymsLookupNameValid    = FALSE;
    Export->FuncKallsymsLookupNameHash     = 0;
    Export->FuncLoadElfBinaryValid         = FALSE;
    Export->FuncLoadElfBinaryHash          = 0;

    Export->FuncCopyCredsValid             = FALSE;
    Export->FuncCopyCredsHash              = 0;
    Export->FuncExitCredsValid             = FALSE;
    Export->FuncExitCredsHash              = 0;
    Export->FuncAuditAllocValid            = FALSE;
    Export->FuncAuditAllocHash             = 0;

    Export->FuncFillonedirValid            = FALSE;
    Export->FuncFillonedirHash             = 0;
    Export->FuncFilldir64Valid             = FALSE;
    Export->FuncFilldir64Hash              = 0;

    Export->FuncExt4ReaddirValid           = FALSE;
    Export->FuncExt4ReaddirHash            = 0;
    Export->FuncDcacheReaddirValid         = FALSE;
    Export->FuncDcacheReaddirHash          = 0;
    Export->FuncProcRootReaddirValid       = FALSE;
    Export->FuncProcRootReaddirHash        = 0;
    Export->FuncProcPidReaddirValid        = FALSE;
    Export->FuncProcPidReaddirHash         = 0;

    Export->FuncNextTgidValid              = FALSE;
    Export->FuncNextTgidHash               = 0;
    Export->FuncTcp4SeqShowValid           = FALSE;
    Export->FuncTcp4SeqShowHash            = 0;
    Export->FuncUdp4SeqShowValid           = FALSE;
    Export->FuncUdp4SeqShowHash            = 0;
    Export->FuncIpRcvValid                 = FALSE;
    Export->FuncIpRcvHash                  = 0;
    Export->FuncInetIoctlValid             = FALSE;
    Export->FuncInetIoctlHash              = 0;

    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *anchor = &gCodeAnchors[i];

        if (!anchor->Valid)
        {
            continue;
        }

        if (0 == strcmp(anchor->AnchorName, "func_commit_creds"))
        {
            Export->FuncCommitCredsValid = TRUE;
            Export->FuncCommitCredsHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_prepare_kernel_cred"))
        {
            Export->FuncPrepareKernelCredValid = TRUE;
            Export->FuncPrepareKernelCredHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_sys_getdents64"))
        {
            Export->FuncSysGetdents64Valid = TRUE;
            Export->FuncSysGetdents64Hash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_filldir"))
        {
            Export->FuncFilldirValid = TRUE;
            Export->FuncFilldirHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_sys_read"))
        {
            Export->FuncSysReadValid = TRUE;
            Export->FuncSysReadHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_sys_write"))
        {
            Export->FuncSysWriteValid = TRUE;
            Export->FuncSysWriteHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_sys_open"))
        {
            Export->FuncSysOpenValid = TRUE;
            Export->FuncSysOpenHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_sys_getdents"))
        {
            Export->FuncSysGetdentsValid = TRUE;
            Export->FuncSysGetdentsHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_sys_kill"))
        {
            Export->FuncSysKillValid = TRUE;
            Export->FuncSysKillHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_vfs_read"))
        {
            Export->FuncVfsReadValid = TRUE;
            Export->FuncVfsReadHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_vfs_write"))
        {
            Export->FuncVfsWriteValid = TRUE;
            Export->FuncVfsWriteHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_vfs_statx"))
        {
            Export->FuncVfsStatxValid = TRUE;
            Export->FuncVfsStatxHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func___d_lookup"))
        {
            Export->FuncDLookupValid = TRUE;
            Export->FuncDLookupHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_find_task_by_vpid"))
        {
            Export->FuncFindTaskByVpidValid = TRUE;
            Export->FuncFindTaskByVpidHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_do_exit"))
        {
            Export->FuncDoExitValid = TRUE;
            Export->FuncDoExitHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_do_fork"))
        {
            Export->FuncDoForkValid = TRUE;
            Export->FuncDoForkHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_module_alloc"))
        {
            Export->FuncModuleAllocValid = TRUE;
            Export->FuncModuleAllocHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_do_init_module"))
        {
            Export->FuncDoInitModuleValid = TRUE;
            Export->FuncDoInitModuleHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_load_module"))
        {
            Export->FuncLoadModuleValid = TRUE;
            Export->FuncLoadModuleHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_sys_delete_module"))
        {
            Export->FuncSysDeleteModuleValid = TRUE;
            Export->FuncSysDeleteModuleHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_kallsyms_lookup_name"))
        {
            Export->FuncKallsymsLookupNameValid = TRUE;
            Export->FuncKallsymsLookupNameHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_load_elf_binary"))
        {
            Export->FuncLoadElfBinaryValid = TRUE;
            Export->FuncLoadElfBinaryHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_copy_creds"))
        {
            Export->FuncCopyCredsValid = TRUE;
            Export->FuncCopyCredsHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_exit_creds"))
        {
            Export->FuncExitCredsValid = TRUE;
            Export->FuncExitCredsHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_audit_alloc"))
        {
            Export->FuncAuditAllocValid = TRUE;
            Export->FuncAuditAllocHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_fillonedir"))
        {
            Export->FuncFillonedirValid = TRUE;
            Export->FuncFillonedirHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_filldir64"))
        {
            Export->FuncFilldir64Valid = TRUE;
            Export->FuncFilldir64Hash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_ext4_readdir"))
        {
            Export->FuncExt4ReaddirValid = TRUE;
            Export->FuncExt4ReaddirHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_dcache_readdir"))
        {
            Export->FuncDcacheReaddirValid = TRUE;
            Export->FuncDcacheReaddirHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_proc_root_readdir"))
        {
            Export->FuncProcRootReaddirValid = TRUE;
            Export->FuncProcRootReaddirHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_proc_pid_readdir"))
        {
            Export->FuncProcPidReaddirValid = TRUE;
            Export->FuncProcPidReaddirHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_next_tgid"))
        {
            Export->FuncNextTgidValid = TRUE;
            Export->FuncNextTgidHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_tcp4_seq_show"))
        {
            Export->FuncTcp4SeqShowValid = TRUE;
            Export->FuncTcp4SeqShowHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_udp4_seq_show"))
        {
            Export->FuncUdp4SeqShowValid = TRUE;
            Export->FuncUdp4SeqShowHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_ip_rcv"))
        {
            Export->FuncIpRcvValid = TRUE;
            Export->FuncIpRcvHash  = anchor->HashT0;
        }
        else if (0 == strcmp(anchor->AnchorName, "func_inet_ioctl"))
        {
            Export->FuncInetIoctlValid = TRUE;
            Export->FuncInetIoctlHash  = anchor->HashT0;
        }
    }

    return INT_STATUS_SUCCESS;
}


//
// Diff 导出接口的简单实现。
//

INTSTATUS
IntLixRkBaselineGetDiffCount(
    _Out_ DWORD *Count
    )
{
    if (NULL == Count)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Count = gAnchorDiffCount;

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineEnumDiffs(
    _In_ PFUNC_LixRkBaselineEnumDiffCallback Callback,
    _In_opt_ void *Context
    )
{
    DWORD total;
    DWORD startIndex;
    DWORD i;

    if (NULL == Callback)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    total = gAnchorDiffCount;
    if (0 == total)
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 我们只保存最近 LIX_RK_MAX_ANCHOR_DIFFS 条; 如果总数更大, 从环形缓冲区的
    // "第一个有效" 条目开始枚举。
    //
    if (total > LIX_RK_MAX_ANCHOR_DIFFS)
    {
        startIndex = total - LIX_RK_MAX_ANCHOR_DIFFS;
    }
    else
    {
        startIndex = 0;
    }

    for (i = startIndex; i < total; i++)
    {
        DWORD idx = i % LIX_RK_MAX_ANCHOR_DIFFS;
        INTSTATUS status;

        status = Callback(&gAnchorDiffs[idx], Context);
        if (!INT_SUCCESS(status))
        {
            return status;
        }
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineSetDiffState(
    _In_ QWORD DiffId,
    _In_ LIX_RK_ANCHOR_DIFF_STATE State
    )
///
/// @brief  显式更新某条 diff 的审核状态 (Pending/Approved/Rejected)。
///
/// 由于我们使用环形缓冲区保存最近的若干条 diff, 这里按 Id 在当前缓冲区中
/// 进行一次线性搜索; 如果对应 Id 已经被覆盖, 将返回 #INT_STATUS_NOT_FOUND。
///
{
    DWORD total;
    DWORD startIndex;
    DWORD i;

    if (State != lixRkDiffPending &&
        State != lixRkDiffApproved &&
        State != lixRkDiffRejected)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    total = gAnchorDiffCount;
    if (0 == total)
    {
        return INT_STATUS_NOT_FOUND;
    }

    //
    // 与枚举逻辑保持一致: 只在环形缓冲区范围内搜索, 跳过已经被覆盖的旧条目。
    //
    if (total > LIX_RK_MAX_ANCHOR_DIFFS)
    {
        startIndex = total - LIX_RK_MAX_ANCHOR_DIFFS;
    }
    else
    {
        startIndex = 0;
    }

    for (i = startIndex; i < total; i++)
    {
        DWORD idx = i % LIX_RK_MAX_ANCHOR_DIFFS;
        LIX_RK_ANCHOR_DIFF *diff = &gAnchorDiffs[idx];

        if (diff->Id == DiffId)
        {
            diff->State = State;
            return INT_STATUS_SUCCESS;
        }
    }

    return INT_STATUS_NOT_FOUND;
}
