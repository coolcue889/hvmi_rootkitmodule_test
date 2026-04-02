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
#include "lixrk_evidence.h"
#include "detours.h"
#include "memcloak.h"
#include "memtags.h"
#include "lixeptopt.h"
#include "glue.h"
#include <stdio.h>
#include <errno.h>
#include <sys/stat.h>

#define LIX_RK_POINTER_OFFSET_THRESHOLD   (1ull << 32)
#define LIX_RK_EPT_OPT_INLINE_EXEC_OPEN_WINDOW_MS   200u
#define LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS  100u
// 对 sys_call_table 内容做简单的 CRC32，用于检测单独 entry 被 Hook。
// 为了兼顾性能与覆盖度，当前仅对前 4KB 做校验（约 512 个 entry）。
#define LIX_RK_SYSCALL_BYTES   4096u
#define LIX_RK_SYSCALL_ENTRIES (LIX_RK_SYSCALL_BYTES / sizeof(QWORD))

#define LIX_RK_EPT_OPT_FAMILY_INLINE_EXEC            1U
#define LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS   2U
#define LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS  7U
#define LIX_RK_EPT_OPT_SOURCE_HOT_EXEC               1U
#define LIX_RK_EPT_OPT_SOURCE_HOT_WRITE              2U
#define LIX_RK_EPT_OPT_MODE_STRICT                   0U
#define LIX_RK_EPT_OPT_MODE_ONE_SHOT                 1U
#define LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY          2U
#define LIX_RK_EPT_OPT_MODE_PERIODIC_ONLY            3U

static void
IntLixRkRequestEptOptOpenBestEffort(
    _In_ QWORD Address,
    _In_ BYTE AccessType,
    _In_ DWORD Family,
    _In_ DWORD Source,
    _In_ DWORD WindowMs
    );

// EptOpt-tagged regions are auto-registered/unregistered by the GPA hook layer.
#define LIX_RK_REGISTER_STATIC_WRITE_REGION(_region) UNREFERENCED_PARAMETER(_region)

#define LIX_RK_REMOVE_STATIC_WRITE_REGION(_region)           \
    do                                                       \
    {                                                        \
        INTSTATUS lixRkRemoveStatus =                        \
            IntHookObjectRemoveRegion((_region), 0);         \
        if (!INT_SUCCESS(lixRkRemoveStatus))                 \
        {                                                    \
            ERROR("[ERROR] IntHookObjectRemoveRegion failed: 0x%08x\n", lixRkRemoveStatus); \
        }                                                    \
    } while (0)

// 记录 T0 时的 kernel 基址，用于跨 KASLR 重启进行“相对偏移”对比。
static QWORD   gKernelBaseT0       = 0;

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


//
// 计算 sys_call_table 的“去 KASLR”哈希：读取表内容后，将指向内核的函数指针统一减去
// 当前 KernelVA，使哈希对跨重启的基址变化不敏感。非内核指针保持原值。
//
static INTSTATUS
IntLixRkHashSyscallTableNormalized(
    _In_ QWORD TableBase,
    _Out_ DWORD *OutHash,
    _Out_opt_ DWORD *OutLen
    )
{
    if (NULL == OutHash)
    {
        return INT_STATUS_INVALID_PARAMETER_3;
    }

    BYTE  raw[LIX_RK_SYSCALL_BYTES] = {0};
    DWORD readLen                   = 0;

    INTSTATUS status = IntKernVirtMemRead(TableBase, LIX_RK_SYSCALL_BYTES, raw, &readLen);
    if (!INT_SUCCESS(status) || 0 == readLen)
    {
        return status;
    }

    const QWORD kernelBase = (0 != gGuest.KernelVa) ? gGuest.KernelVa : gKernelBaseT0;
    QWORD norm[LIX_RK_SYSCALL_ENTRIES] = {0};

    DWORD entries = readLen / sizeof(QWORD);
    if (entries > LIX_RK_SYSCALL_ENTRIES)
    {
        entries = LIX_RK_SYSCALL_ENTRIES;
    }

    for (DWORD i = 0; i < entries; i++)
    {
        QWORD val = *(QWORD *)(raw + i * sizeof(QWORD));
        if (0 != kernelBase && IS_KERNEL_POINTER_LIX(val))
        {
            norm[i] = val - kernelBase;
        }
        else
        {
            norm[i] = val;
        }
    }

    DWORD normLen = entries * (DWORD)sizeof(QWORD);
    *OutHash = Crc32ComputeFast((BYTE *)norm, normLen, INITIAL_CRC_VALUE);
    if (NULL != OutLen)
    {
        *OutLen = normLen;
    }

    return INT_STATUS_SUCCESS;
}

//
// 计算 IDT 全表的“去 KASLR”哈希：
//  - 读取 IDT 表原始描述符字节；
//  - 对每个 gate 的 handler 地址做归一化：若为内核地址，则统一减去 KernelVA，
//    使哈希对跨重启/快照的 KASLR 基址变化不敏感；
//  - 保留 gate 中的其它字段（Selector/Type/DPL/IST 等），因此该哈希可覆盖除 handler
//    入口地址之外的 IDT 描述符元数据篡改。
//
static INTSTATUS
IntLixRkHashIdtTableNormalized(
    _In_ DWORD CpuNumber,
    _Out_ DWORD *OutHash,
    _Out_opt_ DWORD *OutLen
    )
{
    if (NULL == OutHash)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    QWORD idtBase  = 0;
    WORD  idtLimit = 0;

    INTSTATUS status = IntIdtFindBase(CpuNumber, &idtBase, &idtLimit);
    if (!INT_SUCCESS(status) || 0 == idtBase)
    {
        return status;
    }

    const DWORD len = (DWORD)idtLimit + 1u;
    if (0 == len)
    {
        return INT_STATUS_NOT_INITIALIZED;
    }

    BYTE *buf = HpAllocWithTag(len, IC_TAG_ALLOC);
    if (NULL == buf)
    {
        return INT_STATUS_INSUFFICIENT_RESOURCES;
    }

    DWORD readLen = 0;
    status = IntKernVirtMemRead(idtBase, len, buf, &readLen);
    if (!INT_SUCCESS(status) || 0 == readLen)
    {
        HpFreeAndNullWithTag(&buf, IC_TAG_ALLOC);
        return status;
    }

    const QWORD kernelBase = (0 != gGuest.KernelVa) ? gGuest.KernelVa : gKernelBaseT0;
    const DWORD descSize   = gGuest.Guest64 ? (DWORD)sizeof(INTERRUPT_GATE) : (DWORD)sizeof(INTERRUPT_GATE32);

    DWORD entries = readLen / descSize;
    for (DWORD i = 0; i < entries; i++)
    {
        BYTE *entry = buf + (SIZE_T)i * descSize;

        if (gGuest.Guest64)
        {
            INTERRUPT_GATE *gate = (INTERRUPT_GATE *)entry;
            QWORD handler = ((QWORD)gate->Offset_63_32 << 32) | ((QWORD)gate->Offset_31_16 << 16) | gate->Offset_15_0;

            if (0 != kernelBase && IS_KERNEL_POINTER_LIX(handler))
            {
                handler -= kernelBase;
            }

            gate->Offset_15_0  = (WORD)(handler & 0xFFFF);
            gate->Offset_31_16 = (WORD)((handler >> 16) & 0xFFFF);
            gate->Offset_63_32 = (DWORD)((handler >> 32) & 0xFFFFFFFF);
        }
        else
        {
            INTERRUPT_GATE32 *gate = (INTERRUPT_GATE32 *)entry;
            QWORD handler = ((QWORD)gate->Offset_31_16 << 16) | gate->Offset_15_0;

            if (0 != kernelBase && IS_KERNEL_POINTER_LIX(handler))
            {
                handler -= kernelBase;
            }

            gate->Offset_15_0  = (WORD)(handler & 0xFFFF);
            gate->Offset_31_16 = (WORD)((handler >> 16) & 0xFFFF);
        }
    }

    *OutHash = Crc32ComputeFast(buf, readLen, INITIAL_CRC_VALUE);
    if (NULL != OutLen)
    {
        *OutLen = readLen;
    }

    HpFreeAndNullWithTag(&buf, IC_TAG_ALLOC);
    return INT_STATUS_SUCCESS;
}

//
// Generic "KASLR-stable" hashing helper:
//  - For QWORD values that look like kernel pointers and belong to a known driver image (kernel/module),
//    replace them with a stable tuple (driver_name_hash, offset_in_image) before hashing.
//  - Non-pointer values are kept as-is.
//
// NOTE: This intentionally avoids normalizing pointers that don't map to a known driver image (e.g., heap/slab),
// because some non-pointer bitmasks could otherwise be misclassified. Anchors that include such pointers should
// explicitly mask them out before hashing (e.g., file_operations::owner).
//
static BOOLEAN
IntLixRkTryNormalizeDriverPointerForHash(
    _In_ QWORD Value,
    _Out_ QWORD *NormalizedValue
    )
{
    if (NULL == NormalizedValue)
    {
        return FALSE;
    }

    if (0 == Value)
    {
        return FALSE;
    }

    if (!IS_KERNEL_POINTER_LIX(Value))
    {
        return FALSE;
    }

    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(Value);
    if (NULL == pDrv || 0 == pDrv->BaseVa || 0 == pDrv->Size)
    {
        return FALSE;
    }

    if (Value < pDrv->BaseVa || Value >= pDrv->BaseVa + pDrv->Size)
    {
        return FALSE;
    }

    const QWORD off = Value - pDrv->BaseVa;
    if (off > 0xffffffffull)
    {
        // Should not happen for kernel/module images; keep raw value to avoid truncation ambiguity.
        return FALSE;
    }

    *NormalizedValue = ((QWORD)pDrv->NameHash << 32) | off;
    return TRUE;
}

static void
IntLixRkNormalizePointerQwordsInPlace(
    _Inout_updates_bytes_(Length) BYTE *Buffer,
    _In_ DWORD Length
    )
{
    if (NULL == Buffer || 0 == Length)
    {
        return;
    }

    for (DWORD off = 0; off + sizeof(QWORD) <= Length; off += (DWORD)sizeof(QWORD))
    {
        QWORD val = *(QWORD *)(Buffer + off);
        QWORD norm = 0;

        if (IntLixRkTryNormalizeDriverPointerForHash(val, &norm))
        {
            *(QWORD *)(Buffer + off) = norm;
        }
    }
}

static DWORD
IntLixRkCrc32ComputeNormalizedPointers(
    _In_reads_bytes_(Length) const BYTE *Buffer,
    _In_ DWORD Length
    )
{
    if (NULL == Buffer || 0 == Length)
    {
        return 0;
    }

    BYTE *tmp = HpAllocWithTag(Length, IC_TAG_ALLOC);
    if (NULL == tmp)
    {
        return Crc32ComputeFast(Buffer, Length, INITIAL_CRC_VALUE);
    }

    memcpy(tmp, Buffer, Length);
    IntLixRkNormalizePointerQwordsInPlace(tmp, Length);

    const DWORD hash = Crc32ComputeFast(tmp, Length, INITIAL_CRC_VALUE);

    HpFreeAndNullWithTag(&tmp, IC_TAG_ALLOC);
    return hash;
}

static DWORD
IntLixRkCrc32ComputeNormalizedFileOperations(
    _Inout_updates_bytes_(Length) BYTE *Buffer,
    _In_ DWORD Length
    )
{
    if (NULL == Buffer || 0 == Length)
    {
        return 0;
    }

    // file_operations::owner is a pointer to struct module (heap), which is not stable across reboot. It is not
    // needed for hook detection (the relevant fields are function pointers), so we mask it out.
    if (Length >= sizeof(QWORD))
    {
        *(QWORD *)(Buffer + 0) = 0;
    }

    return IntLixRkCrc32ComputeNormalizedPointers(Buffer, Length);
}

typedef struct _LIX_RK_CRED_SEMANTIC_HASH
{
    DWORD Uid;
    DWORD Gid;
    DWORD Suid;
    DWORD Sgid;
    DWORD Euid;
    DWORD Egid;
    DWORD Fsuid;
    DWORD Fsgid;
    DWORD SecureBits;
    DWORD Padding;
    QWORD CapInheritable;
    QWORD CapPermitted;
    QWORD CapEffective;
    QWORD CapBset;
    QWORD CapAmbient;
} LIX_RK_CRED_SEMANTIC_HASH;

static INTSTATUS
IntLixRkComputeInitCredSemanticHash(
    _In_ QWORD CredGva,
    _Out_ DWORD *OutHash
    )
{
    if (0 == CredGva || NULL == OutHash)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    const DWORD credSize = LIX_FIELD(Cred, Sizeof);
    if (0 == credSize || credSize > PAGE_SIZE)
    {
        return INT_STATUS_NOT_SUPPORTED;
    }

    // Mandatory offsets: without these, the anchor is not meaningful.
    const DWORD offUid   = LIX_FIELD(Cred, Uid);
    const DWORD offGid   = LIX_FIELD(Cred, Gid);
    const DWORD offSuid  = LIX_FIELD(Cred, Suid);
    const DWORD offSgid  = LIX_FIELD(Cred, Sgid);
    const DWORD offEuid  = LIX_FIELD(Cred, Euid);
    const DWORD offEgid  = LIX_FIELD(Cred, Egid);
    const DWORD offFsuid = LIX_FIELD(Cred, Fsuid);
    const DWORD offFsgid = LIX_FIELD(Cred, Fsgid);

    if (0 == offUid || 0 == offEuid || 0 == offFsuid || 0 == offSuid ||
        0 == offGid || 0 == offEgid || 0 == offFsgid || 0 == offSgid)
    {
        return INT_STATUS_NOT_SUPPORTED;
    }

    LIX_RK_CRED_SEMANTIC_HASH h;
    memzero(&h, sizeof(h));

    // IDs.
    (void)IntKernVirtMemFetchDword(CredGva + offUid,   &h.Uid);
    (void)IntKernVirtMemFetchDword(CredGva + offGid,   &h.Gid);
    (void)IntKernVirtMemFetchDword(CredGva + offSuid,  &h.Suid);
    (void)IntKernVirtMemFetchDword(CredGva + offSgid,  &h.Sgid);
    (void)IntKernVirtMemFetchDword(CredGva + offEuid,  &h.Euid);
    (void)IntKernVirtMemFetchDword(CredGva + offEgid,  &h.Egid);
    (void)IntKernVirtMemFetchDword(CredGva + offFsuid, &h.Fsuid);
    (void)IntKernVirtMemFetchDword(CredGva + offFsgid, &h.Fsgid);

    // Securebits & capabilities.
    const DWORD offSecureBits = LIX_FIELD(Cred, SecureBits);
    if (0 != offSecureBits && offSecureBits + sizeof(DWORD) <= credSize)
    {
        (void)IntKernVirtMemFetchDword(CredGva + offSecureBits, &h.SecureBits);
    }

    const DWORD offCapInh = LIX_FIELD(Cred, CapInheritable);
    if (0 != offCapInh && offCapInh + sizeof(QWORD) <= credSize)
    {
        (void)IntKernVirtMemFetchQword(CredGva + offCapInh, &h.CapInheritable);
    }

    const DWORD offCapPerm = LIX_FIELD(Cred, CapPermitted);
    if (0 != offCapPerm && offCapPerm + sizeof(QWORD) <= credSize)
    {
        (void)IntKernVirtMemFetchQword(CredGva + offCapPerm, &h.CapPermitted);
    }

    const DWORD offCapEff = LIX_FIELD(Cred, CapEffective);
    if (0 != offCapEff && offCapEff + sizeof(QWORD) <= credSize)
    {
        (void)IntKernVirtMemFetchQword(CredGva + offCapEff, &h.CapEffective);
    }

    const DWORD offCapBset = LIX_FIELD(Cred, CapBset);
    if (0 != offCapBset && offCapBset + sizeof(QWORD) <= credSize)
    {
        (void)IntKernVirtMemFetchQword(CredGva + offCapBset, &h.CapBset);
    }

    const DWORD offCapAmb = LIX_FIELD(Cred, CapAmbient);
    if (0 != offCapAmb && offCapAmb + sizeof(QWORD) <= credSize)
    {
        (void)IntKernVirtMemFetchQword(CredGva + offCapAmb, &h.CapAmbient);
    }

    *OutHash = Crc32ComputeFast((BYTE *)&h, (DWORD)sizeof(h), INITIAL_CRC_VALUE);
    return INT_STATUS_SUCCESS;
}


//
// 辅助: 将任意长度的 src 拷贝到固定大小的 dst 中, 保证以 '\0' 结尾并避免 Fortify
// 对 strncpy 的截断告警。最多拷贝 dstSize-1 个字节。
//
static void
IntLixRkSafeCopyTrunc(
    _Out_writes_(DstSize) char *Dst,
    size_t DstSize,
    _In_opt_z_ const char *Src
    )
{
    if (NULL == Dst || 0 == DstSize)
    {
        return;
    }

    if (NULL == Src)
    {
        Dst[0] = '\0';
        return;
    }

    size_t n = strnlen(Src, DstSize - 1);
    if (n > 0)
    {
        memcpy(Dst, Src, n);
    }
    Dst[n] = '\0';
}


// Minimal anchor state: sys_call_table location/contents and MSR_LSTAR.
// NOTE:
//  - On modern x86_64 Linux, 'sys_call_table' is exported as a fixed array in
//    .rodata, so the symbol value itself is the table base.
//  - Older kernels used a pointer variable; the previous implementation
//    treated the first entry (__x64_sys_read) as the table base on array-style
//    layouts, which effectively turned the sys_call_table anchor into a code
//    prologue anchor.
//  - To keep semantics simple and correct for current targets, we now treat
//    gSyscallTableBaseT0 as “the table base address” and use it as the start
//    of the hashed region; gSyscallTableVarGva keeps the symbol address (which
//    coincides with the base on array layouts).
static QWORD   gSyscallTableVarGva = 0;   // GVA: sys_call_table symbol address
static QWORD   gSyscallTableBaseT0 = 0;   // T0 时 sys_call_table 表基址
static QWORD   gSyscallTableBaseOff= 0;   // 相对 kernel 基址的偏移 (T0)
static BOOLEAN gSyscallTableBaseOffValid = FALSE;
static BOOLEAN gSyscallTableValid  = FALSE;

static DWORD   gSyscallTableHashT0    = 0;
static DWORD   gSyscallTableHashLast  = 0;
static BOOLEAN gSyscallTableHashValid = FALSE;

static QWORD   gMsrLstarT0         = 0;   // T0 时的 IA32_LSTAR 值
static QWORD   gMsrLstarOff        = 0;   // 相对 kernel 基址的偏移 (T0)
static BOOLEAN gMsrLstarOffValid   = FALSE;
static BOOLEAN gMsrLstarValid      = FALSE;

//
// 全局 cred 模板锚点:
//  - init_cred 是内核在启动阶段构造的“root 凭据模板”, 用于后续 prepare_kernel_cred
//    等路径生成特权 cred；正常情况下该结构在运行期不会频繁变化；
//  - 一旦 rootkit 直接篡改 init_cred 中的 UID/GID/capabilities 等字段, 等价于重写
//    “root 的定义”, 可以作为强信号的静态策略级锚点。
//
// 这里我们对完整 struct cred (以 LIX_FIELD(Cred, Sizeof) 为界) 做 CRC32, 作为 T0 指纹。
//
static QWORD   gInitCredGva        = 0;   // init_cred 全局变量的 GVA
static DWORD   gInitCredHashT0     = 0;
static DWORD   gInitCredHashLast   = 0;
static BOOLEAN gInitCredHashValid  = FALSE;

//
// IDT 关键向量锚点:
//  - Linux 在 x86_64 上通常仍然保留 0x80 号中断向量作为 sysenter/syscall 的兼容路径,
//    很多早期 rootkit 会直接 Hook int 0x80 入口;
//  - page fault (#PF, 向量 14) 是另一条高价值攻击路径, 可以通过 Hook PF handler
//    实现隐藏/绕过内核检查。
//
// 我们提供两层静态锚点：
//  - 关键向量锚点：只记录若干关键向量对应 handler 的入口地址（更易解释）；
//  - 全表哈希锚点：对整个 IDT 表做“去 KASLR”归一化后 CRC32（覆盖所有 vector 的
//    handler + gate 元数据字段）。
//
static QWORD   gIdtInt80HandlerT0     = 0;   // IDT[0x80] handler GVA at T0
static QWORD   gIdtInt80HandlerOff    = 0;
static BOOLEAN gIdtInt80HandlerOffValid = FALSE;
static BOOLEAN gIdtInt80HandlerValid  = FALSE;

static QWORD   gIdtPageFaultHandlerT0    = 0;   // IDT[14] (#PF) handler GVA at T0
static QWORD   gIdtPageFaultHandlerOff   = 0;
static BOOLEAN gIdtPageFaultHandlerOffValid = FALSE;
static BOOLEAN gIdtPageFaultHandlerValid = FALSE;

static DWORD   gIdtTableHashT0     = 0;
static DWORD   gIdtTableHashLast   = 0;
static BOOLEAN gIdtTableHashValid  = FALSE;

//
// LSM security_hook_heads 钩子表锚点:
//  - security_hook_heads 是一大组 LSM 回调链表的头部集合, 现代 rootkit 会通过
//    在这些 hook 链表中插入/替换回调实现隐藏/绕过访问控制;
//  - 这些指针链在正常系统中演进频率极低, 且集中存在于一个全局结构中, 适合作为
//    静态指纹 (我们对其前若干字节做 CRC32)。
//
// 出于兼容性考虑, 这里不依赖 CAMI 中的具体 sizeof(security_hook_heads), 而是仅
// 对前 LIX_RK_LSM_HEAD_BYTES 进行哈希; 该值足以覆盖绝大部分 hook 链表头指针。
//
#define LIX_RK_LSM_HEAD_BYTES   512u

static QWORD   gLsmHookHeadsGva        = 0;   // security_hook_heads 全局变量的 GVA
static DWORD   gLsmHookHeadsHashT0     = 0;
static DWORD   gLsmHookHeadsHashLast   = 0;
static BOOLEAN gLsmHookHeadsHashValid  = FALSE;

//
// Netfilter nf_hooks_needed 静态开关矩阵锚点:
//  - nf_hooks_needed[proto][hooknum] 是一组 static_key, 表示每个协议/每个 hook 点
//    是否存在任何 Netfilter hook; 现代内核会基于该矩阵选择 fast‑path / slow‑path;
//  - 正常系统中该矩阵的演进频率极低, 但一旦 rootkit 插入/移除大量 Netfilter hook,
//    对应 static_key 会发生改变, 适合作为网络侧的静态锚点；
//  - 这里不依赖精确的维度/sizeof(static_key), 而是简单对以 nf_hooks_needed 为起点
//    的一个页面做 CRC32, 在 T0 捕获与后续检查间做对比。
//
// 如果后续需要更细粒度的 Netfilter 视图 (例如精确到 hook_entries 中的函数指针),
// 可以基于 init_net.nf.hooks_ipv4/ipv6 等结构另行扩展。
//
#define LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES   PAGE_SIZE

static QWORD   gNfHooksNeededGva        = 0;   // nf_hooks_needed 全局变量的 GVA
static QWORD   gNfHooksNeededOff        = 0;   // 相对 kernel 基址的偏移
static BOOLEAN gNfHooksNeededOffValid   = FALSE;
static BOOLEAN gNfHooksNeededAddrValid  = FALSE;
static DWORD   gNfHooksNeededHashT0     = 0;
static DWORD   gNfHooksNeededHashLast   = 0;
static BOOLEAN gNfHooksNeededHashValid  = FALSE;
static BOOLEAN gNfHooksNeededWarmupDone = FALSE; // 首次“合法变化”容忍（避免晚初始化误报）
static DWORD   gNfHooksNeededBytes      = 0;   // 实际参与哈希的字节数 (<= PAGE_SIZE)
static BOOLEAN gNfHooksNeededBindTried  = FALSE;

//
// /proc 及 /proc/net 关键接口静态锚点:
//  - /proc/modules           -> static const struct file_operations proc_modules_operations;
//  - /proc 根目录           -> static const struct file_operations proc_root_operations;
//  - /proc/net/tcp* / udp*  -> 各种 struct seq_operations (tcp4_seq_ops/tcp6_seq_ops/
//                               udp_seq_ops/udp6_seq_ops);
// 这些对象通常位于只读数据段 (const 结构), 正常运行期不会被写入, 适合作为 ro‑data
// 静态指纹; 若有写入, 我们通过 EPT WRITE hook 立刻触发一次锚点检查。
//
#define LIX_RK_SEQ_OPS_BYTES   32u    // 覆盖 struct seq_operations 中前若干函数指针
#define LIX_RK_FOPS_BYTES      128u   // 覆盖 struct file_operations 中前若干函数指针

static QWORD   gProcModulesFopsGva         = 0;
static DWORD   gProcModulesFopsHashT0      = 0;
static DWORD   gProcModulesFopsHashLast    = 0;
static BOOLEAN gProcModulesFopsHashValid   = FALSE;

static QWORD   gProcRootFopsGva            = 0;
static DWORD   gProcRootFopsHashT0         = 0;
static DWORD   gProcRootFopsHashLast       = 0;
static BOOLEAN gProcRootFopsHashValid      = FALSE;

//
// ext4 目录 file_operations 静态锚点:
//  - 现代 rootkit 除了 hook /proc 外，也可能直接 hook rootfs/ext4 目录读取路径，通过
//    替换 ext4_dir_operations.iterate_shared/iterate 回调来过滤输出；
//  - ext4_dir_operations 是 const struct file_operations，正常运行中不应被写入，
//    适合作为只读数据指纹锚点。
//
static QWORD   gExt4DirFopsGva            = 0;
static DWORD   gExt4DirFopsHashT0         = 0;
static DWORD   gExt4DirFopsHashLast       = 0;
static BOOLEAN gExt4DirFopsHashValid      = FALSE;
static BOOLEAN gExt4DirFopsBindTried      = FALSE;

static QWORD   gTcp4SeqOpsGva              = 0;
static DWORD   gTcp4SeqOpsHashT0           = 0;
static DWORD   gTcp4SeqOpsHashLast         = 0;
static BOOLEAN gTcp4SeqOpsHashValid        = FALSE;

static QWORD   gTcp6SeqOpsGva              = 0;
static DWORD   gTcp6SeqOpsHashT0           = 0;
static DWORD   gTcp6SeqOpsHashLast         = 0;
static BOOLEAN gTcp6SeqOpsHashValid        = FALSE;

static QWORD   gUdpSeqOpsGva               = 0;
static DWORD   gUdpSeqOpsHashT0            = 0;
static DWORD   gUdpSeqOpsHashLast          = 0;
static BOOLEAN gUdpSeqOpsHashValid         = FALSE;

static QWORD   gUdp6SeqOpsGva              = 0;
static DWORD   gUdp6SeqOpsHashT0           = 0;
static DWORD   gUdp6SeqOpsHashLast         = 0;
static BOOLEAN gUdp6SeqOpsHashValid        = FALSE;

//
// Netfilter 精细化 hook 表锚点 (第一阶段: IPv4 LOCAL_IN / LOCAL_OUT 链):
//  - 基于 init_net.nf.hooks_ipv4[hooknum] 指向的 struct nf_hook_entries 结构, 对其中
//    每个 nf_hook_entry.hook 指针序列做哈希, 作为每条链上的“真实 hook 内容”指纹;
//  - 当前实现仅覆盖 IPv4 的 LOCAL_IN / LOCAL_OUT 两条链, 对应典型入站/出站路径;
//  - 若后续需要, 可以在同一框架下扩展到其他 hook 点 (PREROUTING/FORWARD/POSTROUTING)
//    以及 IPv6/ARP/BRIDGE 等协议族。
//
typedef struct _LIX_RK_NF_CHAIN_STATE
{
    const CHAR *AnchorName;      // 锚点名称, 例如 "nf_ipv4_local_in_chain"

    BYTE        HookIndex;       // 在 hooks_ipv4[] 数组中的索引 (0..4)

    QWORD       EntriesPtrGva;   // 此链条对应的 struct nf_hook_entries * 指针本身的 GVA
                                 // (即 hooks_ipv4[HookIndex] 元素地址)

    QWORD       EntriesGvaT0;    // T0 时的 struct nf_hook_entries 结构 GVA (可为 0 表示无 hook)
    DWORD       HashT0;          // T0 时针对该链上所有 hook 函数指针计算的哈希
    DWORD       HashLast;        // 最近一次检查得到的哈希
    BOOLEAN     Valid;           // 是否成功捕获过 T0 基线
} LIX_RK_NF_CHAIN_STATE;

// 针对 IPv4/IPv6/ARP/BRIDGE 各 hook 链做精细监控。索引值与内核定义的 NF_* 枚举
// 一致, 但在此处直接用常量, 避免引入内核头文件。
//
// IPv4 & IPv6: NF_INET_* 枚举顺序:
//   0: PRE_ROUTING, 1: LOCAL_IN, 2: FORWARD, 3: LOCAL_OUT, 4: POST_ROUTING
static LIX_RK_NF_CHAIN_STATE gNfIpv4Chains[] =
{
    { "nf_ipv4_prerouting_chain",  0, 0, 0, 0, 0, FALSE },
    { "nf_ipv4_local_in_chain",    1, 0, 0, 0, 0, FALSE },
    { "nf_ipv4_forward_chain",     2, 0, 0, 0, 0, FALSE },
    { "nf_ipv4_local_out_chain",   3, 0, 0, 0, 0, FALSE },
    { "nf_ipv4_postrouting_chain", 4, 0, 0, 0, 0, FALSE },
};

static LIX_RK_NF_CHAIN_STATE gNfIpv6Chains[] =
{
    { "nf_ipv6_prerouting_chain",  0, 0, 0, 0, 0, FALSE },
    { "nf_ipv6_local_in_chain",    1, 0, 0, 0, 0, FALSE },
    { "nf_ipv6_forward_chain",     2, 0, 0, 0, 0, FALSE },
    { "nf_ipv6_local_out_chain",   3, 0, 0, 0, 0, FALSE },
    { "nf_ipv6_postrouting_chain", 4, 0, 0, 0, 0, FALSE },
};

// ARP: NF_ARP_* 枚举顺序通常为 IN/OUT/FORWARD, 数组大小为 3。
static LIX_RK_NF_CHAIN_STATE gNfArpChains[] =
{
    { "nf_arp_in_chain",      0, 0, 0, 0, 0, FALSE },
    { "nf_arp_out_chain",     1, 0, 0, 0, 0, FALSE },
    { "nf_arp_forward_chain", 2, 0, 0, 0, 0, FALSE },
};

// Bridge: NF_BR_* 枚举顺序:
//   0: PRE_ROUTING, 1: LOCAL_IN, 2: FORWARD, 3: LOCAL_OUT, 4: POST_ROUTING
static LIX_RK_NF_CHAIN_STATE gNfBridgeChains[] =
{
    { "nf_bridge_prerouting_chain",  0, 0, 0, 0, 0, FALSE },
    { "nf_bridge_local_in_chain",    1, 0, 0, 0, 0, FALSE },
    { "nf_bridge_forward_chain",     2, 0, 0, 0, 0, FALSE },
    { "nf_bridge_local_out_chain",   3, 0, 0, 0, 0, FALSE },
    { "nf_bridge_postrouting_chain", 4, 0, 0, 0, 0, FALSE },
};

//
// GDT 关键描述符锚点:
//  - 以内核代码段描述符 (通常 selector = 0x10) 作为代表性锚点, 记录其原始描述符值;
//  - 若 rootkit 通过篡改 GDT 描述符改变代码段基址/权限, 可以通过该锚点发现。
//
#define LIX_RK_GDT_KERNEL_CS_SELECTOR   0x10u   // 64 位 Linux 上常见的 __KERNEL_CS 选择子

static QWORD   gGdtKernelCsDescT0     = 0;     // T0 时 kernel CS 描述符原始 QWORD
static BOOLEAN gGdtKernelCsDescValid  = FALSE;
static QWORD   gGdtKernelCsDescGva    = 0;     // 对应描述符所在 GDT 表中的 guest VA (用于 EPT hook)

// modules 链表头锚点: "modules" list_head 的 next 指针。
static QWORD   gModulesListHeadGva  = 0;  // GVA: &modules (struct list_head)
static QWORD   gModulesHeadT0       = 0;  // T0 时 modules.next 的值
static QWORD   gModulesHeadOff      = 0;  // 相对 kernel 基址的偏移
static BOOLEAN gModulesHeadOffValid = FALSE;
static BOOLEAN gModulesHeadValid    = FALSE;
static BOOLEAN gModulesListHeadBindTried = FALSE;  // 是否已尝试解析 "modules" 符号

// 进程链表头锚点: init_task.tasks 的 next 指针。
static QWORD   gInitTaskGva         = 0;  // GVA: init_task (struct task_struct)
static QWORD   gTasklistHeadT0      = 0;  // T0 时 init_task.tasks.next 的值
static QWORD   gTasklistHeadOff     = 0;  // 相对 kernel 基址的偏移
static BOOLEAN gTasklistHeadOffValid = FALSE;
static BOOLEAN gTasklistHeadValid   = FALSE;
static BOOLEAN gTasklistHeadBindTried = FALSE; // 是否已尝试解析 init_task

// 通用代码前缀锚点: 若干关键函数起始若干字节的 CRC32, 用于检测 Inline Hook 等。
#define LIX_RK_CODE_PROLOGUE_BYTES   32u

// 是否为 sys_call_table 指针与内容启用 EPT 写监控。
// 0: 仅通过周期性 hash/指针对比进行检测, 不再对 sys_call_table 做写时 hook，
//    以减少 EPT 事件风暴。
// 1: 保持原有行为, 对 sys_call_table 指针 + 前若干字节内容设置 EPT WRITE hook。
#define LIX_RK_ENABLE_SYSCALL_EPT_HOOKS   1u

// 是否启用 modules 链表头 (modules.next) 的严格锚点检查。
// 在真实系统中, 合法的模块加载/卸载也会重排 modules 链表头, 将其视为“必须等于 T0”
// 容易产生噪声; 模块隐藏检测推荐优先依赖 CV‑4 cross‑view。默认关闭该锚点, 仅在
// 明确需要时再启用。
#define LIX_RK_ENABLE_MODULES_HEAD_ANCHOR 0u
// 是否启用 tasklist_head 静态锚点检查 (init_task.tasks.next)。
// 该指针随着进程插入/删除会合法变化，并且跨重启时 init_task.next 指向的第一个进程
// 位置也会不同，容易产生噪声。进程隐藏检测推荐依赖 CV‑1 cross‑view，默认关闭此锚点。
#define LIX_RK_ENABLE_TASKLIST_HEAD_ANCHOR 0u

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
    QWORD                       InlineExecHookSetTick; // EXEC hook 安装时刻 (gGuest.TimerCalls)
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
    { "func_commit_creds",        "commit_creds",         0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_prepare_kernel_cred", "prepare_kernel_cred",  0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_copy_creds",          "copy_creds",           0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_exit_creds",          "exit_creds",           0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_audit_alloc",         "audit_alloc",          0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },

    //
    // 系统调用层
    //
    { "func_sys_read",            "__x64_sys_read",       0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_sys_write",           "__x64_sys_write",      0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_sys_open",            "__x64_sys_open",       0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_sys_getdents",        "__x64_sys_getdents",   0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_sys_getdents64",      "__x64_sys_getdents64", 0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_sys_kill",            "__x64_sys_kill",       0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },

    //
    // VFS 内部实现
    //
    { "func_vfs_read",            "vfs_read",             0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_vfs_write",           "vfs_write",            0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_iterate_dir",         "iterate_dir",          0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_filldir",             "filldir",              0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_vfs_statx",           "vfs_statx",            0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func___d_lookup",          "__d_lookup",           0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_fillonedir",          "fillonedir",           0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_filldir64",           "filldir64",            0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },

    //
    // 文件系统具体实现 (ext4 / procfs)
    //
    { "func_ext4_readdir",        "ext4_readdir",         0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_dcache_readdir",      "dcache_readdir",       0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_proc_root_readdir",   "proc_root_readdir",    0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_proc_pid_readdir",    "proc_pid_readdir",     0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },

    //
    // 进程管理
    //
    { "func_find_task_by_vpid",   "find_task_by_vpid",    0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_do_exit",             "do_exit",              0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_do_fork",             "_do_fork",             0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_next_tgid",           "next_tgid",            0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },

    //
    // 模块/符号管理
    //
    { "func_module_alloc",        "module_alloc",         0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_do_init_module",      "do_init_module",       0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_load_module",         "load_module",          0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_sys_delete_module",   "__x64_sys_delete_module", 0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_kallsyms_lookup_name","kallsyms_lookup_name", 0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },

    //
    // 网络/控制相关
    //
    { "func_tcp4_seq_show",       "tcp4_seq_show",        0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_udp4_seq_show",       "udp4_seq_show",        0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_ip_rcv",              "ip_rcv",               0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_inet_ioctl",          "inet_ioctl",           0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    // Netfilter 核心热路径 (用于补足“只 inline hook 现有 hook 函数本体/不改指针序列”的场景)。
    { "func_nf_hook_slow",        "nf_hook_slow",         0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_ipt_do_table",        "ipt_do_table",         0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
    { "func_nft_do_chain",        "nft_do_chain",         0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },

    //
    // 执行装载路径
    //
    { "func_load_elf_binary",     "load_elf_binary",      0, 0, 0, FALSE, 0, NULL, 0, NULL, 0 },
};

static const DWORD gCodeAnchorsCount = (DWORD)(sizeof(gCodeAnchors) / sizeof(gCodeAnchors[0]));

// 前缀 EPT WRITE hook 安装辅助的前向声明, 便于在运行时绑定/捕获 T0 时复用。
static INTSTATUS
IntLixRkEnsurePrologueWriteHook(
    _Inout_ LIX_RK_CODE_ANCHOR_STATE *Anchor
    );

//
// 针对 inline 目标 EXEC hook 的“冷热函数”划分:
//  - 高频路径 (hot)：例如 do_exit / do_fork / 各类 sys_* / vfs_* / readdir / tcp4_seq_show /
//    udp4_seq_show / __d_lookup 等, 在正常系统中被频繁调用。一旦被 inline hook, 我们
//    只需要捕获第一次执行(或目标变化)进行定位, 随后立即摘掉 EXEC hook, 以避免每次
//    正常调用都产生 VMEXIT 带来明显性能开销。
//  - 低频路径 (cold)：例如 inet_ioctl / ip_rcv 控制/后门入口, commit_creds 等。它们
//    在干净系统中调用频率有限。对于这些函数的 inline 目标, 可以长期保留 EXEC hook,
//    以便多次观察行为, 即使每次执行都会 VMEXIT, 整体开销仍然可接受。
//
static BOOLEAN
IntLixRkIsHighFreqExecAnchor(
    _In_ const LIX_RK_CODE_ANCHOR_STATE *Anchor
    )
{
    if (NULL == Anchor || NULL == Anchor->AnchorName)
    {
        return FALSE;
    }

    //
    // 归类为“高频执行路径”的函数 – 对这些函数的 inline 目标仅做“一次性 EXEC 监控”。
    //
    if (0 == strcmp(Anchor->AnchorName, "func_do_exit")           ||
        0 == strcmp(Anchor->AnchorName, "func_do_fork")           ||
        0 == strcmp(Anchor->AnchorName, "func_sys_read")          ||
        0 == strcmp(Anchor->AnchorName, "func_sys_write")         ||
        0 == strcmp(Anchor->AnchorName, "func_sys_open")          ||
        0 == strcmp(Anchor->AnchorName, "func_sys_getdents")      ||
        0 == strcmp(Anchor->AnchorName, "func_sys_getdents64")    ||
        0 == strcmp(Anchor->AnchorName, "func_vfs_read")          ||
        0 == strcmp(Anchor->AnchorName, "func_vfs_write")         ||
        0 == strcmp(Anchor->AnchorName, "func_iterate_dir")       ||
        0 == strcmp(Anchor->AnchorName, "func_vfs_statx")         ||
        0 == strcmp(Anchor->AnchorName, "func_ext4_readdir")      ||
        0 == strcmp(Anchor->AnchorName, "func_dcache_readdir")    ||
        0 == strcmp(Anchor->AnchorName, "func_proc_root_readdir") ||
        0 == strcmp(Anchor->AnchorName, "func_proc_pid_readdir")  ||
        0 == strcmp(Anchor->AnchorName, "func_filldir")           ||
        0 == strcmp(Anchor->AnchorName, "func_fillonedir")        ||
        0 == strcmp(Anchor->AnchorName, "func_filldir64")         ||
        0 == strcmp(Anchor->AnchorName, "func___d_lookup")        ||
        0 == strcmp(Anchor->AnchorName, "func_tcp4_seq_show")     ||
        0 == strcmp(Anchor->AnchorName, "func_udp4_seq_show")     ||
        0 == strcmp(Anchor->AnchorName, "func_ip_rcv")             ||
        0 == strcmp(Anchor->AnchorName, "func_nf_hook_slow")       ||
        0 == strcmp(Anchor->AnchorName, "func_ipt_do_table")       ||
        0 == strcmp(Anchor->AnchorName, "func_nft_do_chain"))
    {
        return TRUE;
    }

    return FALSE;
}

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
    //  - 权限/凭据相关: func_commit_creds / func_copy_creds / func_exit_creds;
    //  - 进程可见性相关: func_proc_pid_readdir / func_find_task_by_vpid / func_next_tgid;
    //  - 文件/网络隐藏相关: func_vfs_read / func_tcp4_seq_show / func_udp4_seq_show /
    //    func_inet_ioctl / func_ip_rcv;
    //  - 执行/模块加载路径: func_load_elf_binary / func_module_alloc / func_do_init_module /
    //    func_load_module。
    //
    if (0 == strcmp(Anchor->AnchorName, "func_commit_creds")        ||
        0 == strcmp(Anchor->AnchorName, "func_copy_creds")          ||
        0 == strcmp(Anchor->AnchorName, "func_exit_creds")          ||
        0 == strcmp(Anchor->AnchorName, "func_proc_pid_readdir")    ||
        0 == strcmp(Anchor->AnchorName, "func_find_task_by_vpid")   ||
        0 == strcmp(Anchor->AnchorName, "func_next_tgid")           ||
        0 == strcmp(Anchor->AnchorName, "func_vfs_read")            ||
        0 == strcmp(Anchor->AnchorName, "func_tcp4_seq_show")       ||
        0 == strcmp(Anchor->AnchorName, "func_udp4_seq_show")       ||
        0 == strcmp(Anchor->AnchorName, "func_inet_ioctl")          ||
        0 == strcmp(Anchor->AnchorName, "func_ip_rcv")              ||
        0 == strcmp(Anchor->AnchorName, "func_load_elf_binary")     ||
        0 == strcmp(Anchor->AnchorName, "func_module_alloc")        ||
        0 == strcmp(Anchor->AnchorName, "func_do_init_module")      ||
        0 == strcmp(Anchor->AnchorName, "func_load_module"))
    {
        return TRUE;
    }

    return FALSE;
}

//
// 辅助: 判断某个代码锚点对应的函数是否已经被 introcore 的 detour 机制 hook。
// 若是, 则静态前缀 hash 与 T0 的差异很可能只是“自家 detour 前缀重新打补丁”所致,
// 不应在静态锚点检查中被视为 rootkit tamper。
//
static BOOLEAN
IntLixRkIsIntroDetourForAnchor(
    _In_ const LIX_RK_CODE_ANCHOR_STATE *Anchor
    )
{
    if (NULL == Anchor || 0 == Anchor->FuncGva)
    {
        return FALSE;
    }

    QWORD handler = 0;

    return IntDetIsLixDetourForFunction(Anchor->FuncGva, &handler);
}

//
// 辅助: 针对给定函数入口 GVA 计算“detour 之前”的前缀哈希。
//
// 实现思路:
//  - 首选使用 memcloak 提供的 IntMemClkHashRegion: 它会在存在 cloaked 区域时用
//    OriginalData 覆盖掉被我们 detour 修改的那几字节, 从而得到“未打补丁”的视图;
//  - 若当前地址不在任何 cloaked 区域中, IntMemClkHashRegion 退化为对物理页内容
//    的直接 CRC32, 等价于 IntKernVirtMemRead 之后自行 Crc32ComputeFast;
//  - 若 translation / hash 失败, 则回退到 IntKernVirtMemRead + Crc32ComputeFast。
//
// 注意: IntMemClkHashRegion 要求哈希范围不跨页, 因此这里会根据 PAGE_REMAINING
// 动态调整实际使用的长度, 并通过 UsedLength (如非 NULL) 返回。
//
static INTSTATUS
IntLixRkComputeCleanPrologueHash(
    _In_ QWORD FuncGva,
    _Out_ DWORD *Hash,
    _Out_opt_ DWORD *UsedLength
    )
{
    if (0 == FuncGva || NULL == Hash)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    INTSTATUS status;
    QWORD gpa = 0;

    // 将函数入口 GVA 翻译为 GPA, 以便 IntMemClkHashRegion 使用。
    status = IntTranslateVirtualAddress(FuncGva, gGuest.Mm.SystemCr3, &gpa);
    if (!INT_SUCCESS(status))
    {
        return status;
    }

    DWORD maxLen = LIX_RK_CODE_PROLOGUE_BYTES;
    DWORD pageRemaining = (DWORD)PAGE_REMAINING(FuncGva);
    DWORD len = (maxLen <= pageRemaining) ? maxLen : pageRemaining;

    if (0 == len)
    {
        return INT_STATUS_INVALID_INTERNAL_STATE;
    }

    status = IntMemClkHashRegion(FuncGva, gpa, len, Hash);
    if (!INT_SUCCESS(status))
    {
        //
        // 理论上 IntMemClkHashRegion 只会在参数非法或内部读失败时返回错误。
        // 为了健壮性, 这里退化到传统路径: 直接从 guest 虚拟内存读出前缀并计算 CRC。
        //
        BYTE  buf[LIX_RK_CODE_PROLOGUE_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(FuncGva, maxLen, buf, &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            return status;
        }

        *Hash = Crc32ComputeFast(buf, readLen, INITIAL_CRC_VALUE);

        if (UsedLength != NULL)
        {
            *UsedLength = readLen;
        }

        return INT_STATUS_SUCCESS;
    }

    if (UsedLength != NULL)
    {
        *UsedLength = len;
    }

    return INT_STATUS_SUCCESS;
}

//
// 辅助: 判断给定函数前缀是否匹配 introcore 为该函数安装的 detour 形式。
//
// 这里实现的是一个“严格”的 detour‑aware 检查:
//  1) 函数必须已经被 introcore detour (存在 DETOUR 且 FunctionAddress == FuncGva);
//  2) 当前前缀必须是 'jmp rel32' 形式 (0xE9 + rel32);
//  3) 解析出的跳转目标必须精确等于该 DETOUR 的 HandlerAddress。
//
// 只有同时满足以上条件, 才将当前前缀视为“合法的自家 detour 状态”, 从而在静态
// 锚点检查中不视为 tamper。任何其它形式的前缀修改 (包括 jmp 到 introcore 其它位置)
// 都会落入异常路径, 由上层逻辑按 anchor_tamper / inline hook 处理。
//
static BOOLEAN
IntLixRkIsIntroDetourPatternForAnchor(
    _In_ const LIX_RK_CODE_ANCHOR_STATE *Anchor,
    _In_reads_bytes_(PrologueLength) const BYTE *Prologue,
    _In_ DWORD PrologueLength
    )
{
    if (NULL == Anchor || 0 == Anchor->FuncGva || NULL == Prologue || PrologueLength < 5)
    {
        return FALSE;
    }

    QWORD handler = 0;

    if (!IntDetIsLixDetourForFunction(Anchor->FuncGva, &handler) || 0 == handler)
    {
        // 该函数当前没有被 introcore detour。
        return FALSE;
    }

    //
    // 当前实现仅使用 5 字节的 'jmp rel32 handler' 作为 detour 形式, 与
    // IntDetPatchFunction 中的实现保持一致。
    //
    if (Prologue[0] != 0xE9)
    {
        return FALSE;
    }

    INT32 rel = *(const INT32 *)&Prologue[1];
    QWORD target = Anchor->FuncGva + 5 + (INT64)rel;

    if (target != handler)
    {
        return FALSE;
    }

    return TRUE;
}

// 控制是否启用静态锚点检测 (T0 基线 vs 当前值)。当被禁用时, 所有检查函数
// 将直接返回, 不再产生 rkEventAnchorTamper 事件。默认关闭, 由 daemon/命令显式启用。
static BOOLEAN gLixRkAnchorsEnabled = FALSE;
static BOOLEAN gLixRkInitialCheckPending = FALSE;
// 当前基线版本号（单机递增）。
static QWORD   gLixRkBaselineVersion = 0;
// 由代码前缀 EPT WRITE 回调设置的“需要尽快做一次锚点检查”标志, 用于将重型
// IntLixRkBaselineCheckAnchors() 从 EPT 回调路径中移出, 降低 EPT 风暴时的开销。
static volatile BOOLEAN gLixRkCodeCheckPending = FALSE;
static INTRO_CPUCTX     gLixRkCodeCheckPendingCpuCtx;

// Optional inline-hook execution tracking. This installs short-lived EPT EXEC hooks on parsed inline jump targets
// when a code anchor tamper is detected. Enabled by default so that inline hook behavior is captured without
// requiring an explicit debug command; can be disabled at runtime via !rk_inline_exec_disable if needed.
static BOOLEAN gLixRkInlineExecEnabled = TRUE;

// 针对 sys_call_table 的 EPT 写监控 (事件驱动): 用一个专用 hook object 管理。
static HOOK_OBJECT_DESCRIPTOR *gLixRkHookObject        = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkSyscallBaseRegion = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkSyscallTableRegion = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkIdtInt80Region       = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkIdtPageFaultRegion   = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkIdtTableRegion       = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkLsmHeadsRegion    = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkGdtKernelCsRegion = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkNfHooksNeededRegion = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkInitCredRegion    = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkProcModulesFopsRegion = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkProcRootFopsRegion    = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkExt4DirFopsRegion     = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkTcp4SeqOpsRegion      = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkTcp6SeqOpsRegion      = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkUdpSeqOpsRegion       = NULL;
static HOOK_REGION_DESCRIPTOR *gLixRkUdp6SeqOpsRegion      = NULL;

typedef struct _LIX_RK_ANCHOR_MONITOR_CONTROL
{
    const CHAR *AnchorName;
    BOOLEAN Enabled;
    HOOK_REGION_DESCRIPTOR **Region;
} LIX_RK_ANCHOR_MONITOR_CONTROL;

static LIX_RK_ANCHOR_MONITOR_CONTROL gLixRkAnchorMonitorControls[] =
{
    { "sys_call_table_hash", TRUE, &gLixRkSyscallTableRegion },
    { "idt_int80", TRUE, &gLixRkIdtInt80Region },
    { "idt_page_fault", TRUE, &gLixRkIdtPageFaultRegion },
    { "idt_table_hash", TRUE, &gLixRkIdtTableRegion },
    { "gdt_kernel_cs", TRUE, &gLixRkGdtKernelCsRegion },
    { "lsm_hook_heads_hash", TRUE, &gLixRkLsmHeadsRegion },
    { "nf_hooks_needed_hash", TRUE, &gLixRkNfHooksNeededRegion },
    { "init_cred_hash", TRUE, &gLixRkInitCredRegion },
    { "proc_modules_fops_hash", TRUE, &gLixRkProcModulesFopsRegion },
    { "proc_root_fops_hash", TRUE, &gLixRkProcRootFopsRegion },
    { "ext4_dir_fops_hash", TRUE, &gLixRkExt4DirFopsRegion },
    { "proc_net_tcp4_seq_ops_hash", TRUE, &gLixRkTcp4SeqOpsRegion },
    { "proc_net_tcp6_seq_ops_hash", TRUE, &gLixRkTcp6SeqOpsRegion },
    { "proc_net_udp_seq_ops_hash", TRUE, &gLixRkUdpSeqOpsRegion },
    { "proc_net_udp6_seq_ops_hash", TRUE, &gLixRkUdp6SeqOpsRegion },
};

static LIX_RK_ANCHOR_MONITOR_CONTROL *
IntLixRkBaselineFindAnchorMonitorControl(
    _In_opt_z_ const CHAR *AnchorName
    )
{
    if (NULL == AnchorName || '\0' == AnchorName[0])
    {
        return NULL;
    }

    for (DWORD i = 0; i < ARRAYSIZE(gLixRkAnchorMonitorControls); i++)
    {
        if (0 == strcmp(gLixRkAnchorMonitorControls[i].AnchorName, AnchorName))
        {
            return &gLixRkAnchorMonitorControls[i];
        }
    }

    return NULL;
}

static BOOLEAN
IntLixRkBaselineIsAnchorMonitorEnabledInternal(
    _In_opt_z_ const CHAR *AnchorName
    )
{
    LIX_RK_ANCHOR_MONITOR_CONTROL *ctrl = IntLixRkBaselineFindAnchorMonitorControl(AnchorName);
    if (NULL == ctrl)
    {
        // Unknown anchors are not monitor-managed and should keep legacy behavior.
        return TRUE;
    }

    return ctrl->Enabled ? TRUE : FALSE;
}

static void
IntLixRkBaselineResetAnchorMonitorControls(
    void
    )
{
    for (DWORD i = 0; i < ARRAYSIZE(gLixRkAnchorMonitorControls); i++)
    {
        gLixRkAnchorMonitorControls[i].Enabled = TRUE;
    }
}

// 当前一次锚点检查的来源 & 可疑模块提示 (由 EPT/MSR 路径设置, 由 Anchor 事件消费)。
static LIX_RK_CHECK_SOURCE   gLixRkCurrentCheckSource = lixRkCheckSourceUnknown;
static const KERNEL_DRIVER  *gLixRkOriginatorDriver   = NULL;
static INTRO_CPUCTX          gLixRkCurrentCheckCpuCtx;

// Forward declarations for EPT callbacks used before their definitions.
static INTSTATUS
IntLixRkSyscallEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    );

static INTSTATUS
IntLixRkIdtEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    );

static INTSTATUS
IntLixRkGdtKernelCsEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    );

//
// “修改者”与信任链视图:
//  - 这些全局表会在锚点 diff 归因时被更新，并被信任链辅助逻辑引用；
//  - 必须在首次使用前声明（C 需要先声明后使用）。
//
#define LIX_RK_MAX_MODIFIERS      256u
static LIX_RK_MODIFIER gModifiers[LIX_RK_MAX_MODIFIERS];
static DWORD           gModifierCount;        // 当前有效修改者数量
static QWORD           gModifierNextId;       // 用于生成递增 Id

#define LIX_RK_MAX_TRUST_CHAINS   128u
static LIX_RK_ANCHOR_TRUST_CHAIN gAnchorChains[LIX_RK_MAX_TRUST_CHAINS];
static DWORD                     gAnchorChainCount;

#define LIX_RK_MAX_MOD_TRUST_CHAINS 128u
static LIX_RK_MOD_TRUST_CHAIN gModChains[LIX_RK_MAX_MOD_TRUST_CHAINS];
static DWORD                  gModChainCount;

#define LIX_RK_TRUST_MAX_STATS   LIX_RK_MAX_MODIFIERS
// Runtime-tunable trust parameters (persisted in baseline.json as "trust_config").
static DWORD   gLixRkTrustWindowSec        = 600u;  // 10 min
static DWORD   gLixRkTrustDownHigh         = 3u;    // high events threshold
static DWORD   gLixRkTrustUpSec            = 600u;  // 10 min (demo-friendly; adjust as needed)
static DWORD   gLixRkTrustPendingMax       = 10u;
static DWORD   gLixRkTrustPendingDup       = 2u;
static DWORD   gLixRkTrustSymEnumHighStep  = 16u;
static BOOLEAN gLixRkTrustAutoUpgradeBenign = TRUE;

static void
IntLixRkTrustResetConfigToDefaults(
    void
    )
{
    gLixRkTrustWindowSec        = 600u;
    gLixRkTrustDownHigh         = 3u;
    gLixRkTrustUpSec            = 600u;
    gLixRkTrustPendingMax       = 10u;
    gLixRkTrustPendingDup       = 2u;
    gLixRkTrustSymEnumHighStep  = 16u;
    gLixRkTrustAutoUpgradeBenign = TRUE;
}

void
IntLixRkTrustGetConfig(
    _Out_ LIX_RK_TRUST_CONFIG *Cfg
    )
{
    if (NULL == Cfg)
    {
        return;
    }

    Cfg->WindowSec         = gLixRkTrustWindowSec;
    Cfg->DownHigh          = gLixRkTrustDownHigh;
    Cfg->UpSec             = gLixRkTrustUpSec;
    Cfg->PendingMax        = gLixRkTrustPendingMax;
    Cfg->PendingDup        = gLixRkTrustPendingDup;
    Cfg->SymEnumHighStep   = gLixRkTrustSymEnumHighStep;
    Cfg->AutoUpgradeBenign = gLixRkTrustAutoUpgradeBenign;
}

void
IntLixRkTrustSetConfig(
    _In_ const LIX_RK_TRUST_CONFIG *Cfg
    )
{
    if (NULL == Cfg)
    {
        return;
    }

    // Clamp values to sane ranges; 0 is never meaningful for these parameters.
    DWORD windowSec = Cfg->WindowSec;
    if (windowSec < 1u) windowSec = 1u;
    if (windowSec > 24u * 3600u) windowSec = 24u * 3600u;

    DWORD downHigh = Cfg->DownHigh;
    if (downHigh < 1u) downHigh = 1u;
    if (downHigh > 64u) downHigh = 64u;

    DWORD upSec = Cfg->UpSec;
    if (upSec < 1u) upSec = 1u;
    if (upSec > 7u * 24u * 3600u) upSec = 7u * 24u * 3600u;

    DWORD pendingMax = Cfg->PendingMax;
    if (pendingMax < 1u) pendingMax = 1u;
    if (pendingMax > 4096u) pendingMax = 4096u;

    DWORD pendingDup = Cfg->PendingDup;
    if (pendingDup < 1u) pendingDup = 1u;
    if (pendingDup > 4096u) pendingDup = 4096u;

    DWORD symEnumStep = Cfg->SymEnumHighStep;
    if (symEnumStep < 1u) symEnumStep = 1u;
    if (symEnumStep > 4096u) symEnumStep = 4096u;

    gLixRkTrustWindowSec        = windowSec;
    gLixRkTrustDownHigh         = downHigh;
    gLixRkTrustUpSec            = upSec;
    gLixRkTrustPendingMax       = pendingMax;
    gLixRkTrustPendingDup       = pendingDup;
    gLixRkTrustSymEnumHighStep  = symEnumStep;
    gLixRkTrustAutoUpgradeBenign = Cfg->AutoUpgradeBenign ? TRUE : FALSE;
}

typedef struct _LIX_RK_TRUST_STAT
{
    QWORD   ModifierId;
    QWORD   WindowStartTick;
    DWORD   HighCount;
    DWORD   EventMask;
    DWORD   SymEnumCount;
    DWORD   TracePatchCount;

    // First time we saw this modifier (trust window start is sliding; this is absolute).
    QWORD   FirstSeenTick;

    // Last time a "high" trust event was observed (used by auto-upgrade logic).
    QWORD   LastHighTick;

    // Last time any trust event was observed (debug/telemetry only).
    QWORD   LastEventTick;
    BOOLEAN Valid;
} LIX_RK_TRUST_STAT;

static LIX_RK_TRUST_STAT gLixRkTrustStats[LIX_RK_TRUST_MAX_STATS];

#define LIX_RK_BASELINE_DEFAULT_DIR    "/var/lib/hvmi/baseline"
#define LIX_RK_TRUST_LINK_DEFAULT_DIR  "/var/lib/hvmi/sec_link"

//
// Baseline version helpers.
//
QWORD
IntLixRkBaselineGetVersion(
    void
    )
{
    return gLixRkBaselineVersion;
}

void
IntLixRkBaselineSetVersion(
    _In_ QWORD Version
    )
{
    gLixRkBaselineVersion = Version;
}

// 查找或创建指定锚点的信任链条目。
static LIX_RK_ANCHOR_TRUST_CHAIN *
IntLixRkBaselineGetOrCreateTrustChain(
    _In_z_ const CHAR *AnchorName
    )
{
    if (NULL == AnchorName || '\0' == AnchorName[0])
    {
        return NULL;
    }

    for (DWORD i = 0; i < gAnchorChainCount; i++)
    {
        if (0 == strncmp(gAnchorChains[i].AnchorName, AnchorName, sizeof(gAnchorChains[i].AnchorName)))
        {
            return &gAnchorChains[i];
        }
    }

    if (gAnchorChainCount >= LIX_RK_MAX_TRUST_CHAINS)
    {
        static BOOLEAN logged = FALSE;
        if (!logged)
        {
            logged = TRUE;
            WARNING("[LIX-RK-BL] Trust chain table full; new chains will be dropped.\n");
        }
        return NULL;
    }

    LIX_RK_ANCHOR_TRUST_CHAIN *chain = &gAnchorChains[gAnchorChainCount++];
    memzero(chain, sizeof(*chain));
    strncpy(chain->AnchorName, AnchorName, sizeof(chain->AnchorName) - 1);
    chain->LinkCount = 0;

    return chain;
}

// 根据修改者 Id 查找/创建修改者视角的信任链。
static LIX_RK_MOD_TRUST_CHAIN *
IntLixRkBaselineGetOrCreateModChain(
    _In_ QWORD ModifierId
    );

// 在信任链中追加一条 (modifierId, baselineVer)。
static void
IntLixRkBaselineAppendTrustLink(
    _In_z_ const CHAR *AnchorName,
    _In_ QWORD ModifierId,
    _In_ QWORD BaselineVer
    )
{
    LIX_RK_ANCHOR_TRUST_CHAIN *chain = IntLixRkBaselineGetOrCreateTrustChain(AnchorName);
    if (NULL == chain)
    {
        return;
    }

    if (chain->LinkCount >= LIX_RK_MAX_TRUST_CHAIN_LEN)
    {
        // 简单截断，避免写越界；后续可改为淘汰最旧条目。
        return;
    }

    chain->Links[chain->LinkCount].ModifierId  = ModifierId;
    chain->Links[chain->LinkCount].BaselineVer = BaselineVer;
    chain->LinkCount++;

    // 同时更新修改者视角的信任链。
    LIX_RK_MOD_TRUST_CHAIN *modChain = IntLixRkBaselineGetOrCreateModChain(ModifierId);
    if (NULL != modChain && modChain->LinkCount < LIX_RK_MAX_MOD_TRUST_LINKS)
    {
        LIX_RK_MOD_TRUST_LINK *ln = &modChain->Links[modChain->LinkCount];
        memzero(ln, sizeof(*ln));
        strlcpy(ln->AnchorName, AnchorName, sizeof(ln->AnchorName));
        ln->BaselineVer = BaselineVer;
        modChain->LinkCount++;
    }
}

// 根据修改者 Id 查找/创建修改者视角的信任链。
static LIX_RK_MOD_TRUST_CHAIN *
IntLixRkBaselineGetOrCreateModChain(
    _In_ QWORD ModifierId
    )
{
    if (0 == ModifierId)
    {
        return NULL;
    }

    for (DWORD i = 0; i < gModChainCount; i++)
    {
        if (gModChains[i].ModifierId == ModifierId)
        {
            return &gModChains[i];
        }
    }

    if (gModChainCount >= LIX_RK_MAX_MOD_TRUST_CHAINS)
    {
        static BOOLEAN logged = FALSE;
        if (!logged)
        {
            logged = TRUE;
            WARNING("[LIX-RK-BL] Mod trust chain table full; new modifier chains will be dropped.\n");
        }
        return NULL;
    }

    LIX_RK_MOD_TRUST_CHAIN *chain = &gModChains[gModChainCount++];
    memzero(chain, sizeof(*chain));
    chain->ModifierId = ModifierId;
    chain->LinkCount  = 0;
    return chain;
}

// 根据 Id 查找当前会话中的修改者。
static const LIX_RK_MODIFIER *
IntLixRkBaselineFindModifierById(
    _In_ QWORD ModifierId
    )
{
    if (0 == ModifierId)
    {
        return NULL;
    }

    for (DWORD i = 0; i < gModifierCount; i++)
    {
        const LIX_RK_MODIFIER *mod = &gModifiers[i];
        if (mod->Id == ModifierId)
        {
            return mod;
        }
    }

    return NULL;
}

// 根据 Id 查找当前会话中的修改者（可修改）。
static LIX_RK_MODIFIER *
IntLixRkBaselineFindModifierByIdMutable(
    _In_ QWORD ModifierId
    )
{
    if (0 == ModifierId)
    {
        return NULL;
    }

    for (DWORD i = 0; i < gModifierCount; i++)
    {
        LIX_RK_MODIFIER *mod = &gModifiers[i];
        if (mod->Id == ModifierId)
        {
            return mod;
        }
    }

    return NULL;
}


//
// 简单的锚点 diff 日志与“修改者”视图:
//  - gAnchorDiffs: 使用一个固定大小的环形缓冲区保存在内存中的变化记录;
//  - gModifiers:   按 NameHash 维度聚合修改者, 记录“谁做了多少次修改”。
// 后续可以在 daemon 侧增加命令用于导出/审核, 并基于修改者视图实现信任演化。
//

// 保留最近若干条锚点变化记录用于调试/在线查询；真正的持久化由 daemon 负责。
// 如果后续需要，可以进一步增大或改成动态数组。
#define LIX_RK_MAX_ANCHOR_DIFFS   1024u

static LIX_RK_ANCHOR_DIFF gAnchorDiffs[LIX_RK_MAX_ANCHOR_DIFFS];
static DWORD              gAnchorDiffCount;      // 总共写入过多少条 (单调递增, 可能大于数组长度)
static QWORD              gAnchorDiffNextId;     // 用于生成递增 Id

// 当前会话内可识别的修改者集合; 元素数量通常远小于内核模块总数。
// 针对函数前缀锚点, 记录是否已经尝试过在运行时解析符号, 避免重复日志刷屏。
static BOOLEAN            gCodeAnchorsBindTried[sizeof(gCodeAnchors) / sizeof(gCodeAnchors[0])];
static BOOLEAN            gLsmHookHeadsBindTried;   // security_hook_heads: avoid repeated resolve attempts/log spam
static BOOLEAN            gInitCredBindTried;       // init_cred: avoid repeated resolve attempts/log spam

// /proc & /proc/net ops anchors are resolved via CAMI offsets; keep one-time warnings per anchor.
#define LIX_RK_PROC_BIND_MOD_FOPS   (1u << 0)
#define LIX_RK_PROC_BIND_ROOT_FOPS  (1u << 1)
#define LIX_RK_PROC_BIND_TCP4_SEQ   (1u << 2)
#define LIX_RK_PROC_BIND_TCP6_SEQ   (1u << 3)
#define LIX_RK_PROC_BIND_UDP_SEQ    (1u << 4)
#define LIX_RK_PROC_BIND_UDP6_SEQ   (1u << 5)
static DWORD              gProcOpsBindTriedMask;

// Forward declarations for callbacks used before their definitions.
static INTSTATUS
IntLixRkNfHooksNeededEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    );

static INTSTATUS
IntLixRkLsmEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    );

static INTSTATUS
IntLixRkInitCredEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    );

static INTSTATUS
IntLixRkRuntimeOpsEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    );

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
    //
    // 若之前基线是以“纯偏移”形式加载、但当时 KernelVa 未就绪，需在此处补偿成绝对值并回填 Off。
    //
    if (0 != gGuest.KernelVa)
    {
        // IA32_LSTAR
        if (gMsrLstarValid)
        {
            if (gMsrLstarT0 < LIX_RK_POINTER_OFFSET_THRESHOLD && gMsrLstarT0 < gGuest.KernelVa)
            {
                gMsrLstarOff = gMsrLstarT0;
                gMsrLstarT0  = gGuest.KernelVa + gMsrLstarOff;
                gMsrLstarOffValid = TRUE;
            }
            else if (!gMsrLstarOffValid)
            {
                gMsrLstarOff = gMsrLstarT0 - gGuest.KernelVa;
                gMsrLstarOffValid = TRUE;
            }
        }

        // sys_call_table 基址 (按 T0 偏移重新定位到当前 KASLR 基址)。
        if (gSyscallTableValid && 0 != gSyscallTableBaseT0 && 0 != gGuest.KernelVa)
        {
            if (!gSyscallTableBaseOffValid)
            {
                gSyscallTableBaseOff     = gSyscallTableBaseT0 - gGuest.KernelVa;
                gSyscallTableBaseOffValid = TRUE;
            }
            else
            {
                // 保持 Off 不变，只在 KernelVa 变化时重新定位绝对地址。
                gSyscallTableBaseT0 = gGuest.KernelVa + gSyscallTableBaseOff;
            }
        }

#if LIX_RK_ENABLE_SYSCALL_EPT_HOOKS
        //
        // 在外部加载基线后，若尚未设置 sys_call_table 的 EPT 写监控，这里补齐一次。
        // 这里仅监控表内容本身，而不再尝试将 sys_call_table 视为“指向表的指针”。
        //
        if (gLixRkAnchorsEnabled && gSyscallTableValid && 0 != gSyscallTableBaseT0)
        {
            if (NULL == gLixRkHookObject)
            {
                INTSTATUS hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                if (!INT_SUCCESS(hstatus))
                {
                    ERROR("[ERROR] EnsureRuntimeAnchors: IntHookObjectCreate failed: 0x%08x\n", hstatus);
                }
            }

            if (NULL != gLixRkHookObject &&
                IntLixRkBaselineIsAnchorMonitorEnabledInternal("sys_call_table_hash") &&
                NULL == gLixRkSyscallTableRegion)
            {
                INTSTATUS hstatus = IntHookObjectHookRegionEptOpt(
                    gLixRkHookObject,
                    0,
                    gSyscallTableBaseT0,
                    LIX_RK_SYSCALL_BYTES,
                    IG_EPT_HOOK_WRITE,
                    IntLixRkSyscallEptCallback,
                    NULL,
                    0,
                    LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                    LIX_RK_EPT_OPT_MODE_STRICT,
                    &gLixRkSyscallTableRegion);
                if (!INT_SUCCESS(hstatus))
                {
                    ERROR("[ERROR] EnsureRuntimeAnchors: Hook sys_call_table contents failed: 0x%08x\n", hstatus);
                    gLixRkSyscallTableRegion = NULL;
                }
                else
                {
                    LOG("[LIX-RK-BL] EPT write hook set on sys_call_table contents @0x%016llx (len=%u)\n",
                        gSyscallTableBaseT0, LIX_RK_SYSCALL_BYTES);
                    LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkSyscallTableRegion);
                }
            }
        }
#endif

        // IDT 向量
        if (gIdtInt80HandlerValid)
        {
            if (gIdtInt80HandlerT0 < LIX_RK_POINTER_OFFSET_THRESHOLD && gIdtInt80HandlerT0 < gGuest.KernelVa)
            {
                gIdtInt80HandlerOff = gIdtInt80HandlerT0;
                gIdtInt80HandlerT0  = gGuest.KernelVa + gIdtInt80HandlerOff;
                gIdtInt80HandlerOffValid = TRUE;
            }
            else if (!gIdtInt80HandlerOffValid)
            {
                gIdtInt80HandlerOff = gIdtInt80HandlerT0 - gGuest.KernelVa;
                gIdtInt80HandlerOffValid = TRUE;
            }
        }

        if (gIdtPageFaultHandlerValid)
        {
            if (gIdtPageFaultHandlerT0 < LIX_RK_POINTER_OFFSET_THRESHOLD && gIdtPageFaultHandlerT0 < gGuest.KernelVa)
            {
                gIdtPageFaultHandlerOff = gIdtPageFaultHandlerT0;
                gIdtPageFaultHandlerT0  = gGuest.KernelVa + gIdtPageFaultHandlerOff;
                gIdtPageFaultHandlerOffValid = TRUE;
            }
            else if (!gIdtPageFaultHandlerOffValid)
            {
                gIdtPageFaultHandlerOff = gIdtPageFaultHandlerT0 - gGuest.KernelVa;
                gIdtPageFaultHandlerOffValid = TRUE;
            }
        }

        //
        // 若当前会话已启用静态锚点检测，则为 IDT 关键向量安装 EPT WRITE hook：
        //  - idt_int80: 0x80
        //  - idt_page_fault: 14/#PF
        // 这样一旦对应 IDT 描述符发生写入，就会以事件驱动触发一次锚点检查。
        //
        if (gLixRkAnchorsEnabled && (gIdtInt80HandlerValid || gIdtPageFaultHandlerValid) &&
            (NULL == gLixRkIdtInt80Region || NULL == gLixRkIdtPageFaultRegion))
        {
            QWORD idtBase = 0;
            WORD  idtLimit = 0;
            INTSTATUS istatus = IntIdtFindBase(0, &idtBase, &idtLimit);
            if (!INT_SUCCESS(istatus) || 0 == idtBase)
            {
                WARNING("[LIX-RK-BL] EnsureRuntimeAnchors: IntIdtFindBase(cpu=0) failed: 0x%08x; skipping IDT EPT hooks.\n",
                        istatus);
            }
            else
            {
                const QWORD idtDescSize = gGuest.Guest64 ? sizeof(INTERRUPT_GATE) : sizeof(INTERRUPT_GATE32);

                if (NULL == gLixRkHookObject)
                {
                    INTSTATUS hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(hstatus))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (idt anchors) failed: 0x%08x\n",
                              hstatus);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject)
                {
                    // IDT vector 0x80
                    if (gIdtInt80HandlerValid &&
                        IntLixRkBaselineIsAnchorMonitorEnabledInternal("idt_int80") &&
                        NULL == gLixRkIdtInt80Region)
                    {
                        const DWORD vec = 0x80;
                        const QWORD lastByteOff = (QWORD)vec * idtDescSize + idtDescSize - 1;
                        if (lastByteOff > idtLimit)
                        {
                            WARNING("[LIX-RK-BL] EnsureRuntimeAnchors: IDT limit (0x%x) too small for vector 0x%02x; "
                                    "skipping idt_int80 EPT hook.\n",
                                    idtLimit, vec);
                        }
                        else
                        {
                            const QWORD descGva = idtBase + (QWORD)vec * idtDescSize;
                            INTSTATUS hstatus = IntHookObjectHookRegionEptOpt(
                                gLixRkHookObject,
                                0,
                                descGva,
                                idtDescSize,
                                IG_EPT_HOOK_WRITE,
                                IntLixRkIdtEptCallback,
                                (void *)"idt_int80",
                                0,
                                LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                                LIX_RK_EPT_OPT_MODE_STRICT,
                                &gLixRkIdtInt80Region);
                            if (!INT_SUCCESS(hstatus))
                            {
                                ERROR("[ERROR] EnsureRuntimeAnchors: Hook idt_int80 desc @0x%016llx failed: 0x%08x\n",
                                      descGva, hstatus);
                                gLixRkIdtInt80Region = NULL;
                            }
                            else
                            {
                                LOG("[LIX-RK-BL] EPT write hook set on idt_int80 desc @0x%016llx\n", descGva);
                                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkIdtInt80Region);
                            }
                        }
                    }

                    // IDT vector 14/#PF
                    if (gIdtPageFaultHandlerValid &&
                        IntLixRkBaselineIsAnchorMonitorEnabledInternal("idt_page_fault") &&
                        NULL == gLixRkIdtPageFaultRegion)
                    {
                        const DWORD vec = 14;
                        const QWORD lastByteOff = (QWORD)vec * idtDescSize + idtDescSize - 1;
                        if (lastByteOff > idtLimit)
                        {
                            WARNING("[LIX-RK-BL] EnsureRuntimeAnchors: IDT limit (0x%x) too small for vector %u/#PF; "
                                    "skipping idt_page_fault EPT hook.\n",
                                    idtLimit, vec);
                        }
                        else
                        {
                            const QWORD descGva = idtBase + (QWORD)vec * idtDescSize;
                            INTSTATUS hstatus = IntHookObjectHookRegionEptOpt(
                                gLixRkHookObject,
                                0,
                                descGva,
                                idtDescSize,
                                IG_EPT_HOOK_WRITE,
                                IntLixRkIdtEptCallback,
                                (void *)"idt_page_fault",
                                0,
                                LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                                LIX_RK_EPT_OPT_MODE_STRICT,
                                &gLixRkIdtPageFaultRegion);
                            if (!INT_SUCCESS(hstatus))
                            {
                                ERROR("[ERROR] EnsureRuntimeAnchors: Hook idt_page_fault desc @0x%016llx failed: 0x%08x\n",
                                      descGva, hstatus);
                                gLixRkIdtPageFaultRegion = NULL;
                            }
                            else
                            {
                                LOG("[LIX-RK-BL] EPT write hook set on idt_page_fault desc @0x%016llx\n", descGva);
                                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkIdtPageFaultRegion);
                            }
                        }
                    }
                }
            }
        }

        //
        // IDT 全表 hash 锚点的事件驱动触发：对整个 IDT 表范围安装 EPT WRITE hook。
        // 一旦任意 vector 的描述符被写入，将触发一次锚点检查（从而缩短检测延迟）。
        //
        if (gLixRkAnchorsEnabled && gIdtTableHashValid &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("idt_table_hash") &&
            NULL == gLixRkIdtTableRegion)
        {
            QWORD idtBase = 0;
            WORD  idtLimit = 0;
            INTSTATUS istatus = IntIdtFindBase(0, &idtBase, &idtLimit);
            if (!INT_SUCCESS(istatus) || 0 == idtBase)
            {
                WARNING("[LIX-RK-BL] EnsureRuntimeAnchors: IntIdtFindBase(cpu=0) failed: 0x%08x; skipping idt_table_hash EPT hook.\n",
                        istatus);
            }
            else
            {
                const QWORD idtLen = (QWORD)idtLimit + 1u;
                if (0 == idtLen)
                {
                    WARNING("[LIX-RK-BL] EnsureRuntimeAnchors: IDT limit invalid (0x%x); skipping idt_table_hash EPT hook.\n",
                            idtLimit);
                }
                else
                {
                    if (NULL == gLixRkHookObject)
                    {
                        INTSTATUS hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                        if (!INT_SUCCESS(hstatus))
                        {
                            ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (idt_table_hash) failed: 0x%08x\n",
                                  hstatus);
                            gLixRkHookObject = NULL;
                        }
                    }

                    if (NULL != gLixRkHookObject)
                    {
                        INTSTATUS hstatus = IntHookObjectHookRegionEptOpt(
                            gLixRkHookObject,
                            0,
                            idtBase,
                            (SIZE_T)idtLen,
                            IG_EPT_HOOK_WRITE,
                            IntLixRkIdtEptCallback,
                            (void *)"idt_table_hash",
                            0,
                            LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                            LIX_RK_EPT_OPT_MODE_STRICT,
                            &gLixRkIdtTableRegion);
                        if (!INT_SUCCESS(hstatus))
                        {
                            ERROR("[ERROR] EnsureRuntimeAnchors: Hook IDT table @0x%016llx (len=%llu) failed: 0x%08x\n",
                                  idtBase, idtLen, hstatus);
                            gLixRkIdtTableRegion = NULL;
                        }
                        else
                        {
                            LOG("[LIX-RK-BL] EPT write hook set on IDT table @0x%016llx (len=%llu) for idt_table_hash\n",
                                idtBase, idtLen);
                            LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkIdtTableRegion);
                        }
                    }
                }
            }
        }

        //
        // GDT 关键描述符锚点的事件驱动触发：对 __KERNEL_CS (selector=0x10) 对应的 8 字节描述符
        // 安装 EPT WRITE hook。这样在外部基线 !rk_bl_load 后也能通过“写事件”缩短检测延迟。
        //
        if (gLixRkAnchorsEnabled && gGdtKernelCsDescValid &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("gdt_kernel_cs") &&
            NULL == gLixRkGdtKernelCsRegion)
        {
            QWORD gdtBase = 0;
            WORD  gdtLimit = 0;
            INTSTATUS gstatus = IntGdtFindBase(0, &gdtBase, &gdtLimit);
            if (!INT_SUCCESS(gstatus) || 0 == gdtBase)
            {
                WARNING("[LIX-RK-BL] EnsureRuntimeAnchors: IntGdtFindBase(cpu=0) failed: 0x%08x; skipping gdt_kernel_cs EPT hook.\n",
                        gstatus);
            }
            else if ((LIX_RK_GDT_KERNEL_CS_SELECTOR + sizeof(QWORD)) > gdtLimit)
            {
                WARNING("[LIX-RK-BL] EnsureRuntimeAnchors: GDT limit (0x%x) too small for selector 0x%02x; "
                        "skipping gdt_kernel_cs EPT hook.\n",
                        gdtLimit, LIX_RK_GDT_KERNEL_CS_SELECTOR);
            }
            else
            {
                const QWORD descGva = gdtBase + LIX_RK_GDT_KERNEL_CS_SELECTOR;

                if (NULL == gLixRkHookObject)
                {
                    INTSTATUS hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(hstatus))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (gdt anchors) failed: 0x%08x\n",
                              hstatus);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject)
                {
                    INTSTATUS hstatus = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        descGva,
                        sizeof(QWORD),
                        IG_EPT_HOOK_WRITE,
                        IntLixRkGdtKernelCsEptCallback,
                        (void *)"gdt_kernel_cs",
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkGdtKernelCsRegion);
                    if (!INT_SUCCESS(hstatus))
                    {
                        ERROR("[ERROR] EnsureRuntimeAnchors: Hook gdt_kernel_cs desc @0x%016llx failed: 0x%08x\n",
                              descGva, hstatus);
                        gLixRkGdtKernelCsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on gdt_kernel_cs desc @0x%016llx\n",
                            descGva);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkGdtKernelCsRegion);
                    }
                }
            }
        }

        // modules / tasklist 头指针
        if (gModulesHeadValid)
        {
            if (gModulesHeadT0 < LIX_RK_POINTER_OFFSET_THRESHOLD && gModulesHeadT0 < gGuest.KernelVa)
            {
                gModulesHeadOff = gModulesHeadT0;
                gModulesHeadT0  = gGuest.KernelVa + gModulesHeadOff;
                gModulesHeadOffValid = TRUE;
            }
            else if (!gModulesHeadOffValid)
            {
                gModulesHeadOff = gModulesHeadT0 - gGuest.KernelVa;
                gModulesHeadOffValid = TRUE;
            }
        }

        if (gTasklistHeadValid)
        {
            if (gTasklistHeadT0 < LIX_RK_POINTER_OFFSET_THRESHOLD && gTasklistHeadT0 < gGuest.KernelVa)
            {
                gTasklistHeadOff = gTasklistHeadT0;
                gTasklistHeadT0  = gGuest.KernelVa + gTasklistHeadOff;
                gTasklistHeadOffValid = TRUE;
            }
            else if (!gTasklistHeadOffValid)
            {
                gTasklistHeadOff = gTasklistHeadT0 - gGuest.KernelVa;
                gTasklistHeadOffValid = TRUE;
            }
        }

        // 记录 kernel 基址
        if (0 == gKernelBaseT0)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
    }

    // 1) modules_head: 解析全局 "modules" 符号, 并在当前会话内学习一次性基线。
    if (!gModulesHeadValid && !gModulesListHeadBindTried)
    {
        gModulesListHeadBindTried = TRUE;

        QWORD listHead = IntKsymFindByName("modules", NULL);
        if (0 != listHead)
        {
            gModulesListHeadGva = listHead;

            QWORD headNext = 0;
            INTSTATUS status = IntKernVirtMemFetchQword(gModulesListHeadGva, &headNext);
            if (!INT_SUCCESS(status))
            {
                WARNING("[LIX-RK-BL] Runtime anchor 'modules_head': IntKernVirtMemFetchQword(modules.next) "
                        "failed: 0x%08x; checks will be limited.\n", status);
            }
            else
            {
                gModulesHeadT0    = headNext;
                gKernelBaseT0     = gKernelBaseT0 ? gKernelBaseT0 : gGuest.KernelVa;
                gModulesHeadOff   = gModulesHeadT0 - gGuest.KernelVa;
                gModulesHeadOffValid = TRUE;
                gModulesHeadValid = TRUE;

                LOG("[LIX-RK-BL] Session baseline 'modules_head': list_head@0x%016llx -> next 0x%016llx\n",
                    gModulesListHeadGva, gModulesHeadT0);
            }
        }
        else
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'modules_head': failed to resolve 'modules' symbol; "
                    "checks will be limited.\n");
        }
    }

    // 2) tasklist_head: 解析 init_task 的 GVA, 并在当前会话内学习一次性基线。
    if (!gTasklistHeadValid && !gTasklistHeadBindTried)
    {
        gTasklistHeadBindTried = TRUE;

        QWORD initTask = 0;
        INTSTATUS status = IntLixGetInitTask(&initTask);
        if (INT_SUCCESS(status) && 0 != initTask)
        {
            gInitTaskGva = initTask;

            QWORD headNext = 0;
            status = IntKernVirtMemFetchQword(gInitTaskGva + LIX_FIELD(TaskStruct, Tasks), &headNext);
            if (!INT_SUCCESS(status))
            {
                WARNING("[LIX-RK-BL] Runtime anchor 'tasklist_head': IntKernVirtMemFetchQword(init_task.tasks.next) "
                        "failed: 0x%08x; checks will be limited.\n", status);
            }
            else
            {
                gTasklistHeadT0    = headNext;
                gKernelBaseT0      = gKernelBaseT0 ? gKernelBaseT0 : gGuest.KernelVa;
                gTasklistHeadOff   = gTasklistHeadT0 - gGuest.KernelVa;
                gTasklistHeadOffValid = TRUE;
                gTasklistHeadValid = TRUE;

                LOG("[LIX-RK-BL] Session baseline 'tasklist_head': init_task@0x%016llx tasks.next=0x%016llx\n",
                    gInitTaskGva, gTasklistHeadT0);
            }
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

    //
    // 3b) LSM security_hook_heads: 当基线中包含 lsm_hook_heads_hash 时, 在运行时解析
    //     security_hook_heads 的 GVA, 以便跨重启只加载 hash 也能做周期性检查。
    //
    if (gLsmHookHeadsHashValid && 0 == gLsmHookHeadsGva && !gLsmHookHeadsBindTried)
    {
        gLsmHookHeadsBindTried = TRUE;

        QWORD headsGva = IntKsymFindByName("security_hook_heads", NULL);
        if (0 == headsGva)
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'lsm_hook_heads_hash': failed to resolve 'security_hook_heads'; "
                    "checks will be skipped.\n");
        }
        else
        {
            gLsmHookHeadsGva = headsGva;

            LOG("[LIX-RK-BL] Runtime anchor 'lsm_hook_heads_hash': resolved 'security_hook_heads' @ 0x%016llx\n",
                gLsmHookHeadsGva);

            // Enable event-driven detection: EPT WRITE hook on security_hook_heads region.
            if (gLixRkAnchorsEnabled &&
                IntLixRkBaselineIsAnchorMonitorEnabledInternal("lsm_hook_heads_hash") &&
                NULL == gLixRkLsmHeadsRegion)
            {
                INTSTATUS hstatus;

                if (NULL == gLixRkHookObject)
                {
                    hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(hstatus))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (lsm runtime anchor) failed: 0x%08x\n",
                              hstatus);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject)
                {
                    hstatus = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gLsmHookHeadsGva,
                        LIX_RK_LSM_HEAD_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkLsmEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                        &gLixRkLsmHeadsRegion);
                    if (!INT_SUCCESS(hstatus))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for security_hook_heads @0x%016llx: 0x%08x\n",
                              gLsmHookHeadsGva, hstatus);
                        gLixRkLsmHeadsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on security_hook_heads @0x%016llx (len=%u)\n",
                            gLsmHookHeadsGva, LIX_RK_LSM_HEAD_BYTES);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkLsmHeadsRegion);
                    }
                }
            }
        }
    }

    //
    // 3c) init_cred: 当基线中包含 init_cred_hash 时, 在运行时解析 init_cred 的 GVA,
    //     以便跨重启只加载 hash 也能做周期性检查/事件驱动检查。
    //
    if (gInitCredHashValid && 0 == gInitCredGva && !gInitCredBindTried)
    {
        gInitCredBindTried = TRUE;

        QWORD credGva = IntKsymFindByName("init_cred", NULL);
        if (0 == credGva)
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'init_cred_hash': failed to resolve 'init_cred'; checks will be skipped.\n");
        }
        else
        {
            gInitCredGva = credGva;
            LOG("[LIX-RK-BL] Runtime anchor 'init_cred_hash': resolved 'init_cred' @ 0x%016llx\n", gInitCredGva);
        }
    }

    if (gLixRkAnchorsEnabled && gInitCredHashValid && 0 != gInitCredGva &&
        IntLixRkBaselineIsAnchorMonitorEnabledInternal("init_cred_hash") &&
        NULL == gLixRkInitCredRegion)
    {
        DWORD credSize = LIX_FIELD(Cred, Sizeof);
        if (0 == credSize || credSize > PAGE_SIZE)
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'init_cred_hash': unexpected Cred.Sizeof (%u); skipping EPT hook.\n",
                    credSize);
        }
        else
        {
            INTSTATUS hstatus;

            if (NULL == gLixRkHookObject)
            {
                hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                if (!INT_SUCCESS(hstatus))
                {
                    ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (init_cred runtime anchor) failed: 0x%08x\n",
                          hstatus);
                    gLixRkHookObject = NULL;
                }
            }

            if (NULL != gLixRkHookObject)
            {
                hstatus = IntHookObjectHookRegionEptOpt(
                    gLixRkHookObject,
                    0,
                    gInitCredGva,
                    credSize,
                    IG_EPT_HOOK_WRITE,
                    IntLixRkInitCredEptCallback,
                    NULL,
                    0,
                    LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                    LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                    &gLixRkInitCredRegion);
                if (!INT_SUCCESS(hstatus))
                {
                    ERROR("[ERROR] IntHookObjectHookRegion(write) failed for init_cred @0x%016llx: 0x%08x\n",
                          gInitCredGva, hstatus);
                    gLixRkInitCredRegion = NULL;
                }
                else
                {
                    LOG("[LIX-RK-BL] EPT write hook set on init_cred @0x%016llx (len=%u)\n", gInitCredGva, credSize);
                    LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkInitCredRegion);
                }
            }
        }
    }

    //
    // 3d) ext4_dir_operations fops: 当基线中包含 ext4_dir_fops_hash 时, 在运行时解析
    //     ext4_dir_operations 的 GVA, 以便跨重启只加载 hash 也能做周期性检查/事件驱动检查。
    //
    if (gExt4DirFopsHashValid && 0 == gExt4DirFopsGva && !gExt4DirFopsBindTried)
    {
        gExt4DirFopsBindTried = TRUE;

        QWORD fopsGva = IntKsymFindByName("ext4_dir_operations", NULL);
        if (0 == fopsGva)
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'ext4_dir_fops_hash': failed to resolve 'ext4_dir_operations'; "
                    "checks will be skipped.\n");
        }
        else
        {
            gExt4DirFopsGva = fopsGva;
            LOG("[LIX-RK-BL] Runtime anchor 'ext4_dir_fops_hash': resolved 'ext4_dir_operations' @ 0x%016llx\n",
                gExt4DirFopsGva);
        }
    }

    //
    // 3e) /proc 与 /proc/net ops/seq_ops: 当基线中包含对应 hash 时, 通过 CAMI 偏移
    //     在运行时重建其 GVA, 以便跨重启只加载 hash 也能做周期性检查/事件驱动检查。
    //
    if (0 != gGuest.KernelVa)
    {
        // /proc/modules
        if (gProcModulesFopsHashValid && 0 == gProcModulesFopsGva)
        {
            DWORD off = LIX_FIELD(Ungrouped, ProcModulesFopsOffset);
            if (0 == off)
            {
                if (0 == (gProcOpsBindTriedMask & LIX_RK_PROC_BIND_MOD_FOPS))
                {
                    gProcOpsBindTriedMask |= LIX_RK_PROC_BIND_MOD_FOPS;
                    WARNING("[LIX-RK-BL] Runtime anchor 'proc_modules_fops_hash': missing CAMI ProcModulesFopsOffset; "
                            "checks will be skipped.\n");
                }
            }
            else
            {
                gProcModulesFopsGva = gGuest.KernelVa + off;
                LOG("[LIX-RK-BL] Runtime anchor 'proc_modules_fops_hash': GVA @ 0x%016llx\n", gProcModulesFopsGva);
            }
        }

        // /proc root
        if (gProcRootFopsHashValid && 0 == gProcRootFopsGva)
        {
            DWORD off = LIX_FIELD(Ungrouped, ProcRootFopsOffset);
            if (0 == off)
            {
                if (0 == (gProcOpsBindTriedMask & LIX_RK_PROC_BIND_ROOT_FOPS))
                {
                    gProcOpsBindTriedMask |= LIX_RK_PROC_BIND_ROOT_FOPS;
                    WARNING("[LIX-RK-BL] Runtime anchor 'proc_root_fops_hash': missing CAMI ProcRootFopsOffset; "
                            "checks will be skipped.\n");
                }
            }
            else
            {
                gProcRootFopsGva = gGuest.KernelVa + off;
                LOG("[LIX-RK-BL] Runtime anchor 'proc_root_fops_hash': GVA @ 0x%016llx\n", gProcRootFopsGva);
            }
        }

        // /proc/net/tcp
        if (gTcp4SeqOpsHashValid && 0 == gTcp4SeqOpsGva)
        {
            DWORD off = LIX_FIELD(Ungrouped, Tcp4SeqOpsOffset);
            if (0 == off)
            {
                if (0 == (gProcOpsBindTriedMask & LIX_RK_PROC_BIND_TCP4_SEQ))
                {
                    gProcOpsBindTriedMask |= LIX_RK_PROC_BIND_TCP4_SEQ;
                    WARNING("[LIX-RK-BL] Runtime anchor 'proc_net_tcp4_seq_ops_hash': missing CAMI Tcp4SeqOpsOffset; "
                            "checks will be skipped.\n");
                }
            }
            else
            {
                gTcp4SeqOpsGva = gGuest.KernelVa + off;
                LOG("[LIX-RK-BL] Runtime anchor 'proc_net_tcp4_seq_ops_hash': GVA @ 0x%016llx\n", gTcp4SeqOpsGva);
            }
        }

        // /proc/net/tcp6
        if (gTcp6SeqOpsHashValid && 0 == gTcp6SeqOpsGva)
        {
            DWORD off = LIX_FIELD(Ungrouped, Tcp6SeqOpsOffset);
            if (0 == off)
            {
                if (0 == (gProcOpsBindTriedMask & LIX_RK_PROC_BIND_TCP6_SEQ))
                {
                    gProcOpsBindTriedMask |= LIX_RK_PROC_BIND_TCP6_SEQ;
                    WARNING("[LIX-RK-BL] Runtime anchor 'proc_net_tcp6_seq_ops_hash': missing CAMI Tcp6SeqOpsOffset; "
                            "checks will be skipped.\n");
                }
            }
            else
            {
                gTcp6SeqOpsGva = gGuest.KernelVa + off;
                LOG("[LIX-RK-BL] Runtime anchor 'proc_net_tcp6_seq_ops_hash': GVA @ 0x%016llx\n", gTcp6SeqOpsGva);
            }
        }

        // /proc/net/udp
        if (gUdpSeqOpsHashValid && 0 == gUdpSeqOpsGva)
        {
            DWORD off = LIX_FIELD(Ungrouped, UdpSeqOpsOffset);
            if (0 == off)
            {
                if (0 == (gProcOpsBindTriedMask & LIX_RK_PROC_BIND_UDP_SEQ))
                {
                    gProcOpsBindTriedMask |= LIX_RK_PROC_BIND_UDP_SEQ;
                    WARNING("[LIX-RK-BL] Runtime anchor 'proc_net_udp_seq_ops_hash': missing CAMI UdpSeqOpsOffset; "
                            "checks will be skipped.\n");
                }
            }
            else
            {
                gUdpSeqOpsGva = gGuest.KernelVa + off;
                LOG("[LIX-RK-BL] Runtime anchor 'proc_net_udp_seq_ops_hash': GVA @ 0x%016llx\n", gUdpSeqOpsGva);
            }
        }

        // /proc/net/udp6
        if (gUdp6SeqOpsHashValid && 0 == gUdp6SeqOpsGva)
        {
            DWORD off = LIX_FIELD(Ungrouped, Udp6SeqOpsOffset);
            if (0 == off)
            {
                if (0 == (gProcOpsBindTriedMask & LIX_RK_PROC_BIND_UDP6_SEQ))
                {
                    gProcOpsBindTriedMask |= LIX_RK_PROC_BIND_UDP6_SEQ;
                    WARNING("[LIX-RK-BL] Runtime anchor 'proc_net_udp6_seq_ops_hash': missing CAMI Udp6SeqOpsOffset; "
                            "checks will be skipped.\n");
                }
            }
            else
            {
                gUdp6SeqOpsGva = gGuest.KernelVa + off;
                LOG("[LIX-RK-BL] Runtime anchor 'proc_net_udp6_seq_ops_hash': GVA @ 0x%016llx\n", gUdp6SeqOpsGva);
            }
        }
    }

    if (gLixRkAnchorsEnabled)
    {
        INTSTATUS hstatus;

        // Helper: ensure we have a hook object when we need to install any EPT region.
        if (NULL == gLixRkHookObject &&
            ( (gProcModulesFopsHashValid && 0 != gProcModulesFopsGva &&
               IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_modules_fops_hash") &&
               NULL == gLixRkProcModulesFopsRegion) ||
              (gProcRootFopsHashValid    && 0 != gProcRootFopsGva &&
               IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_root_fops_hash") &&
               NULL == gLixRkProcRootFopsRegion) ||
              (gExt4DirFopsHashValid     && 0 != gExt4DirFopsGva &&
               IntLixRkBaselineIsAnchorMonitorEnabledInternal("ext4_dir_fops_hash") &&
               NULL == gLixRkExt4DirFopsRegion) ||
              (gTcp4SeqOpsHashValid      && 0 != gTcp4SeqOpsGva &&
               IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_tcp4_seq_ops_hash") &&
               NULL == gLixRkTcp4SeqOpsRegion) ||
              (gTcp6SeqOpsHashValid      && 0 != gTcp6SeqOpsGva &&
               IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_tcp6_seq_ops_hash") &&
               NULL == gLixRkTcp6SeqOpsRegion) ||
              (gUdpSeqOpsHashValid       && 0 != gUdpSeqOpsGva &&
               IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_udp_seq_ops_hash") &&
               NULL == gLixRkUdpSeqOpsRegion) ||
              (gUdp6SeqOpsHashValid      && 0 != gUdp6SeqOpsGva &&
               IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_udp6_seq_ops_hash") &&
               NULL == gLixRkUdp6SeqOpsRegion) ))
        {
            hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (proc runtime anchors) failed: 0x%08x\n",
                      hstatus);
                gLixRkHookObject = NULL;
            }
        }

        // /proc/modules fops
        if (NULL != gLixRkHookObject && gProcModulesFopsHashValid && 0 != gProcModulesFopsGva &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_modules_fops_hash") &&
            NULL == gLixRkProcModulesFopsRegion)
        {
            hstatus = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gProcModulesFopsGva,
                LIX_RK_FOPS_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkRuntimeOpsEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                &gLixRkProcModulesFopsRegion);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectHookRegion(write) failed for proc_modules_operations @0x%016llx: 0x%08x\n",
                      gProcModulesFopsGva, hstatus);
                gLixRkProcModulesFopsRegion = NULL;
            }
            else
            {
                LOG("[LIX-RK-BL] EPT write hook set on proc_modules_operations @0x%016llx (len=%u)\n",
                    gProcModulesFopsGva, LIX_RK_FOPS_BYTES);
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkProcModulesFopsRegion);
            }
        }

        // /proc root fops
        if (NULL != gLixRkHookObject && gProcRootFopsHashValid && 0 != gProcRootFopsGva &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_root_fops_hash") &&
            NULL == gLixRkProcRootFopsRegion)
        {
            hstatus = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gProcRootFopsGva,
                LIX_RK_FOPS_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkRuntimeOpsEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                &gLixRkProcRootFopsRegion);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectHookRegion(write) failed for proc_root_operations @0x%016llx: 0x%08x\n",
                      gProcRootFopsGva, hstatus);
                gLixRkProcRootFopsRegion = NULL;
            }
            else
            {
                LOG("[LIX-RK-BL] EPT write hook set on proc_root_operations @0x%016llx (len=%u)\n",
                    gProcRootFopsGva, LIX_RK_FOPS_BYTES);
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkProcRootFopsRegion);
            }
        }

        // ext4_dir_operations fops
        if (NULL != gLixRkHookObject && gExt4DirFopsHashValid && 0 != gExt4DirFopsGva &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("ext4_dir_fops_hash") &&
            NULL == gLixRkExt4DirFopsRegion)
        {
            hstatus = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gExt4DirFopsGva,
                LIX_RK_FOPS_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkRuntimeOpsEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                &gLixRkExt4DirFopsRegion);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectHookRegion(write) failed for ext4_dir_operations @0x%016llx: 0x%08x\n",
                      gExt4DirFopsGva, hstatus);
                gLixRkExt4DirFopsRegion = NULL;
            }
            else
            {
                LOG("[LIX-RK-BL] EPT write hook set on ext4_dir_operations @0x%016llx (len=%u)\n",
                    gExt4DirFopsGva, LIX_RK_FOPS_BYTES);
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkExt4DirFopsRegion);
            }
        }

        // tcp4_seq_ops
        if (NULL != gLixRkHookObject && gTcp4SeqOpsHashValid && 0 != gTcp4SeqOpsGva &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_tcp4_seq_ops_hash") &&
            NULL == gLixRkTcp4SeqOpsRegion)
        {
            hstatus = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gTcp4SeqOpsGva,
                LIX_RK_SEQ_OPS_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkRuntimeOpsEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                &gLixRkTcp4SeqOpsRegion);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectHookRegion(write) failed for tcp4_seq_ops @0x%016llx: 0x%08x\n",
                      gTcp4SeqOpsGva, hstatus);
                gLixRkTcp4SeqOpsRegion = NULL;
            }
            else
            {
                LOG("[LIX-RK-BL] EPT write hook set on tcp4_seq_ops @0x%016llx (len=%u)\n",
                    gTcp4SeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkTcp4SeqOpsRegion);
            }
        }

        // tcp6_seq_ops
        if (NULL != gLixRkHookObject && gTcp6SeqOpsHashValid && 0 != gTcp6SeqOpsGva &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_tcp6_seq_ops_hash") &&
            NULL == gLixRkTcp6SeqOpsRegion)
        {
            hstatus = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gTcp6SeqOpsGva,
                LIX_RK_SEQ_OPS_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkRuntimeOpsEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                &gLixRkTcp6SeqOpsRegion);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectHookRegion(write) failed for tcp6_seq_ops @0x%016llx: 0x%08x\n",
                      gTcp6SeqOpsGva, hstatus);
                gLixRkTcp6SeqOpsRegion = NULL;
            }
            else
            {
                LOG("[LIX-RK-BL] EPT write hook set on tcp6_seq_ops @0x%016llx (len=%u)\n",
                    gTcp6SeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkTcp6SeqOpsRegion);
            }
        }

        // udp_seq_ops
        if (NULL != gLixRkHookObject && gUdpSeqOpsHashValid && 0 != gUdpSeqOpsGva &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_udp_seq_ops_hash") &&
            NULL == gLixRkUdpSeqOpsRegion)
        {
            hstatus = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gUdpSeqOpsGva,
                LIX_RK_SEQ_OPS_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkRuntimeOpsEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                &gLixRkUdpSeqOpsRegion);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectHookRegion(write) failed for udp_seq_ops @0x%016llx: 0x%08x\n",
                      gUdpSeqOpsGva, hstatus);
                gLixRkUdpSeqOpsRegion = NULL;
            }
            else
            {
                LOG("[LIX-RK-BL] EPT write hook set on udp_seq_ops @0x%016llx (len=%u)\n",
                    gUdpSeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkUdpSeqOpsRegion);
            }
        }

        // udp6_seq_ops
        if (NULL != gLixRkHookObject && gUdp6SeqOpsHashValid && 0 != gUdp6SeqOpsGva &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_udp6_seq_ops_hash") &&
            NULL == gLixRkUdp6SeqOpsRegion)
        {
            hstatus = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gUdp6SeqOpsGva,
                LIX_RK_SEQ_OPS_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkRuntimeOpsEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                &gLixRkUdp6SeqOpsRegion);
            if (!INT_SUCCESS(hstatus))
            {
                ERROR("[ERROR] IntHookObjectHookRegion(write) failed for udp6_seq_ops @0x%016llx: 0x%08x\n",
                      gUdp6SeqOpsGva, hstatus);
                gLixRkUdp6SeqOpsRegion = NULL;
            }
            else
            {
                LOG("[LIX-RK-BL] EPT write hook set on udp6_seq_ops @0x%016llx (len=%u)\n",
                    gUdp6SeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkUdp6SeqOpsRegion);
            }
        }
    }

    //
    // 4) nf_hooks_needed: 仅当该锚点基线有效时, 在运行时解析符号并准备读/哈希长度。
    //    这样在跨重启加载 T0 基线文件时无需持久化绝对地址, 只需要持久化 hash 即可。
    //
    if (gNfHooksNeededHashValid && 0 == gNfHooksNeededGva && !gNfHooksNeededBindTried)
    {
        // 若已有偏移且 KernelVa 已就绪，先用偏移快速定位。
        if (gNfHooksNeededOffValid && 0 != gGuest.KernelVa)
        {
            gNfHooksNeededGva       = gGuest.KernelVa + gNfHooksNeededOff;
            gNfHooksNeededAddrValid = TRUE;
        }

        gNfHooksNeededBindTried = TRUE;

        QWORD symEnd = 0;
        QWORD gva = IntKsymFindByName("nf_hooks_needed", &symEnd);

        if (0 == gva)
        {
            WARNING("[LIX-RK-BL] Runtime anchor 'nf_hooks_needed_hash': failed to resolve 'nf_hooks_needed' symbol; "
                    "checks will be limited.\n");
        }
        else
        {
            DWORD len = 0;

            if (0 != symEnd && symEnd > gva)
            {
                QWORD raw = symEnd - gva;
                if (raw > 0 && raw <= LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES)
                {
                    len = (DWORD)raw;
                }
            }

            if (0 == len)
            {
                len = LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES;
            }

            gNfHooksNeededGva   = gva;
            gNfHooksNeededBytes = len;
            gNfHooksNeededAddrValid = TRUE;
            if (0 != gGuest.KernelVa)
            {
                gNfHooksNeededOff      = gNfHooksNeededGva - gGuest.KernelVa;
                gNfHooksNeededOffValid = TRUE;
            }

            LOG("[LIX-RK-BL] Runtime anchor 'nf_hooks_needed_hash': resolved 'nf_hooks_needed' @ 0x%016llx (len=%u)\n",
                gNfHooksNeededGva, gNfHooksNeededBytes);

            //
            // 若当前会话已启用静态锚点检测, 则一并为 nf_hooks_needed 安装 EPT WRITE hook,
            // 以便在 hook 配置变化时以事件驱动的方式触发一次检查并给出来源模块提示。
            //
            if (gLixRkAnchorsEnabled &&
                IntLixRkBaselineIsAnchorMonitorEnabledInternal("nf_hooks_needed_hash") &&
                NULL == gLixRkNfHooksNeededRegion)
            {
                INTSTATUS hstatus;

                if (NULL == gLixRkHookObject)
                {
                    hstatus = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(hstatus))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (nf runtime anchor) failed: 0x%08x\n",
                              hstatus);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject)
                {
                    hstatus = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gNfHooksNeededGva,
                        gNfHooksNeededBytes,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkNfHooksNeededEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
                        &gLixRkNfHooksNeededRegion);
                    if (!INT_SUCCESS(hstatus))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for nf_hooks_needed @0x%016llx: 0x%08x\n",
                              gNfHooksNeededGva, hstatus);
                        gLixRkNfHooksNeededRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on nf_hooks_needed @0x%016llx (len=%u)\n",
                            gNfHooksNeededGva, gNfHooksNeededBytes);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkNfHooksNeededRegion);
                    }
                }
            }
        }
    }
}

//
// 内部辅助: 根据当前 OriginatorDriver 获取或创建一个修改者记录。
//
static LIX_RK_MODIFIER *
IntLixRkBaselineGetOrCreateModifierForDriver(
    _In_opt_ const KERNEL_DRIVER *Drv
    )
{
    DWORD       nameHash = 0;
    const CHAR *namePtr  = NULL;
    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;

    if (NULL != Drv)
    {
        nameHash = Drv->NameHash;
        namePtr  = (const CHAR *)Drv->Name;

        //
        // 粗粒度地将 vmlinux 本体视为 Kernel 类修改者, 其它模块默认视为 Monitored
        //（受监测）。后续阶段可以在 daemon 侧基于策略/人工审核将部分模块升级为
        // Benign，或根据告警降级为 Suspect。
        //
        if (Drv->BaseVa == gGuest.KernelVa)
        {
            trust = lixRkModifierTrustKernel;
        }
        else
        {
            trust = lixRkModifierTrustMonitored;
        }
    }

    // 先尝试按 NameHash 在现有修改者中查找。
    for (DWORD i = 0; i < gModifierCount; i++)
    {
        LIX_RK_MODIFIER *mod = &gModifiers[i];

        if (0 == mod->Id)
        {
            continue;
        }

        if (mod->NameHash == nameHash)
        {
            return mod;
        }
    }

    //
    // 未找到现有条目时, 在容量允许的情况下创建一个新的修改者。
    // 为了保证 Id 的稳定性, 当前实现不回收旧条目, 而是在容量耗尽时放弃新建并返回 NULL。
    //
    if (gModifierCount >= LIX_RK_MAX_MODIFIERS)
    {
        static BOOLEAN logged = FALSE;

        if (!logged)
        {
            logged = TRUE;
            WARNING("[LIX-RK-BL] Modifier table full (%u entries); "
                    "new anchor diffs will not be attributed to modifiers.\n",
                    LIX_RK_MAX_MODIFIERS);
        }

        return NULL;
    }

    LIX_RK_MODIFIER *mod = &gModifiers[gModifierCount];

    memzero(mod, sizeof(*mod));

    mod->Id         = ++gModifierNextId;
    mod->NameHash   = nameHash;
    mod->TrustState = trust;
    mod->DiffCount  = 0;

    if (NULL != namePtr)
    {
        //
        // NameLength 为字符个数; 这里做一个尽力而为的截断拷贝, 以便调试/日志使用。
        //
        SIZE_T len = 0;

        if (NULL != Drv)
        {
            len = Drv->NameLength;
        }

        if (0 == len)
        {
            len = strnlen(namePtr, sizeof(mod->Name) - 1);
        }

        if (len >= sizeof(mod->Name))
        {
            len = sizeof(mod->Name) - 1;
        }

        if (len > 0)
        {
            memcpy(mod->Name, namePtr, len);
            mod->Name[len] = '\0';
        }
    }
    else
    {
        // 没有名称信息时, 给一个简单的占位字符串, 便于在调试输出中区分。
        strncpy(mod->Name, "<unknown>", sizeof(mod->Name) - 1);
    }

    gModifierCount++;

    return mod;
}

//
// Internal helper: attribute a behavior-only event to a user-space task.
// This creates a synthetic "proc:<comm>:<pid>" modifier entry so the trust state
// can evolve even when the kernel callsite resolves to vmlinux ("kernel").
//
static LIX_RK_MODIFIER *
IntLixRkBaselineGetOrCreateModifierForTask(
    _In_opt_ const LIX_TASK_OBJECT *Task
    )
{
    if (NULL == Task)
    {
        return NULL;
    }

    // Prefer the stable process name/path (Task->ProcName) so repeated runs of the same tool share the same
    // modifier entry/trust state. Fall back to Comm if ProcName is unavailable.
    const char *srcName = NULL;
    SIZE_T srcLen = 0;

    if (NULL != Task->ProcName && 0 != Task->ProcNameLength)
    {
        srcName = Task->ProcName;
        srcLen = Task->ProcNameLength;
    }
    else
    {
        srcName = Task->Comm;
        srcLen = strnlen(Task->Comm, LIX_COMM_SIZE);
    }

    // Hash uses a larger buffer than the stored display name (32 bytes) to reduce accidental collisions.
    char idBuf[128];
    const SIZE_T prefixLen = 5; // "proc:"
    memcpy(idBuf, "proc:", prefixLen);
    if (srcLen > sizeof(idBuf) - prefixLen - 1)
    {
        srcLen = sizeof(idBuf) - prefixLen - 1;
    }
    if (0 != srcLen && NULL != srcName)
    {
        memcpy(idBuf + prefixLen, srcName, srcLen);
    }
    idBuf[prefixLen + srcLen] = '\0';

    const DWORD nameHash = Crc32String(idBuf, INITIAL_CRC_VALUE);

    for (DWORD i = 0; i < gModifierCount; i++)
    {
        LIX_RK_MODIFIER *mod = &gModifiers[i];

        if (0 == mod->Id)
        {
            continue;
        }

        if (mod->NameHash == nameHash)
        {
            return mod;
        }
    }

    if (gModifierCount >= LIX_RK_MAX_MODIFIERS)
    {
        return NULL;
    }

    LIX_RK_MODIFIER *mod = &gModifiers[gModifierCount];
    memzero(mod, sizeof(*mod));

    mod->Id         = ++gModifierNextId;
    mod->NameHash   = nameHash;
    mod->TrustState = lixRkModifierTrustMonitored;
    mod->DiffCount  = 0;

    strlcpy(mod->Name, idBuf, sizeof(mod->Name));

    gModifierCount++;

    return mod;
}

static BOOLEAN
IntLixRkBaselineModifierHasTrustLinks(
    _In_ QWORD ModifierId
    )
{
    if (0 == ModifierId)
    {
        return FALSE;
    }

    for (DWORD i = 0; i < gModChainCount; i++)
    {
        if (gModChains[i].ModifierId == ModifierId && gModChains[i].LinkCount > 0)
        {
            return TRUE;
        }
    }

    return FALSE;
}

INTSTATUS
IntLixRkBaselineGetModifierInfoForDriver(
    _In_opt_ const KERNEL_DRIVER *Drv,
    _Out_opt_ QWORD *ModifierId,
    _Out_opt_ LIX_RK_MODIFIER_TRUST_STATE *TrustState,
    _Out_opt_ BOOLEAN *HasTrustLinks
    )
{
    const LIX_RK_MODIFIER *mod = IntLixRkBaselineGetOrCreateModifierForDriver(Drv);

    if (NULL != ModifierId)
    {
        *ModifierId = (NULL != mod) ? mod->Id : 0;
    }

    if (NULL != TrustState)
    {
        *TrustState = (NULL != mod) ? mod->TrustState : lixRkModifierTrustUnknown;
    }

    if (NULL != HasTrustLinks)
    {
        *HasTrustLinks = (NULL != mod) ? IntLixRkBaselineModifierHasTrustLinks(mod->Id) : FALSE;
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineGetModifierInfoForTask(
    _In_opt_ const LIX_TASK_OBJECT *Task,
    _Out_opt_ QWORD *ModifierId,
    _Out_opt_ LIX_RK_MODIFIER_TRUST_STATE *TrustState,
    _Out_opt_ BOOLEAN *HasTrustLinks
    )
{
    const LIX_RK_MODIFIER *mod = IntLixRkBaselineGetOrCreateModifierForTask(Task);

    if (NULL != ModifierId)
    {
        *ModifierId = (NULL != mod) ? mod->Id : 0;
    }

    if (NULL != TrustState)
    {
        *TrustState = (NULL != mod) ? mod->TrustState : lixRkModifierTrustUnknown;
    }

    if (NULL != HasTrustLinks)
    {
        *HasTrustLinks = (NULL != mod) ? IntLixRkBaselineModifierHasTrustLinks(mod->Id) : FALSE;
    }

    return INT_STATUS_SUCCESS;
}

//
// Path A-min helper: best-effort OPEN request from introcore policy points.
// If glue/API is unavailable, keep legacy behavior.
//
static void
IntLixRkRequestEptOptOpenBestEffort(
    _In_ QWORD Address,
    _In_ BYTE AccessType,
    _In_ DWORD Family,
    _In_ DWORD Source,
    _In_ DWORD WindowMs
    )
{
    IntLixEptOptRequestOpenBestEffort(Address,
                                      AccessType,
                                      WindowMs,
                                      Family,
                                      Source,
                                      "LIX-RK-BL");
}

//
// EPT 写回调: 针对 IDT 关键向量描述符所在区域。一旦有写入发生, 说明 IDT 被修改。
// 这里不阻断写入, 仅作为检测信号, 触发一次锚点检查。
//
static INTSTATUS
IntLixRkIdtEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    *Action = introGuestAllowed;

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    // 使用当前 RIP 对应的模块作为可疑来源提示。
    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);

    INTRO_CPUCTX cpuCtx;
    memzero(&cpuCtx, sizeof(cpuCtx));
    cpuCtx.Valid = TRUE;
    cpuCtx.Rip   = gVcpu->Regs.Rip;
    cpuCtx.Cr3   = gVcpu->Regs.Cr3;
    cpuCtx.Cpu   = gVcpu->Index;

    // IDT 描述符写入属于 EPT 写事件触发的锚点检查。
    (void)IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceSyscallEpt, pDrv, &cpuCtx);

    return INT_STATUS_SUCCESS;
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

    // 记录该 diff 产生时参考的基线版本；合入后填充 MergedBaselineVer。
    pDiff->FromBaselineVer   = gLixRkBaselineVersion;
    pDiff->MergedBaselineVer = 0;

    //
    // 尽量记录触发本次锚点变化的模块/修改者身份: 在带来源信息的检查路径中,
    // gLixRkOriginatorDriver 会被设置为当前可疑模块; 这里复用其 NameHash 作为
    // 模块标识, 同时在内部维护一个 LIX_RK_MODIFIER 实例便于后续聚合与信任评估。
    //
    LIX_RK_MODIFIER *mod = IntLixRkBaselineGetOrCreateModifierForDriver(gLixRkOriginatorDriver);

    if (NULL != gLixRkOriginatorDriver)
    {
        pDiff->ModuleNameHash = gLixRkOriginatorDriver->NameHash;
    }
    else
    {
        pDiff->ModuleNameHash = 0;
    }

    // Best-effort context (only reliable for event-driven checks with a CpuContextHint).
    if (gLixRkCurrentCheckCpuCtx.Valid)
    {
        pDiff->Cpu = gLixRkCurrentCheckCpuCtx.Cpu;
        pDiff->Rip = gLixRkCurrentCheckCpuCtx.Rip;
        pDiff->Cr3 = gLixRkCurrentCheckCpuCtx.Cr3;
    }
    else
    {
        pDiff->Cpu = 0;
        pDiff->Rip = 0;
        pDiff->Cr3 = 0;
    }

    // Optional call path digest is not available in the initial implementation.
    pDiff->CtxDigest = 0;

    pDiff->ModifierId = (NULL != mod) ? mod->Id : 0;

    pDiff->OldValue = OldValue;
    pDiff->NewValue = NewValue;

    pDiff->State = lixRkDiffPending;

    gAnchorDiffCount++;

    if (NULL != mod)
    {
        mod->DiffCount++;
    }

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
    UNREFERENCED_PARAMETER(Hook);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    // 不阻断写入, 仅作为检测信号。
    *Action = introGuestAllowed;

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 这里不再在 EPT 回调上下文中直接调用 IntLixRkBaselineCheckAnchors, 以避免在
    // EPT 风暴期间反复执行重型的全局锚点扫描, 造成 guest 明显卡顿。
    //
    // 取而代之的是, 简单设置一个全局 pending 标志, 由定时器路径
    // (IntLixRootkitPeriodicCheck) 在合适的时机集中消化这些请求。
    //
    memzero(&gLixRkCodeCheckPendingCpuCtx, sizeof(gLixRkCodeCheckPendingCpuCtx));
    gLixRkCodeCheckPendingCpuCtx.Valid = TRUE;
    gLixRkCodeCheckPendingCpuCtx.Rip   = gVcpu->Regs.Rip;
    gLixRkCodeCheckPendingCpuCtx.Cr3   = gVcpu->Regs.Cr3;
    gLixRkCodeCheckPendingCpuCtx.Cpu   = gVcpu->Index;

    gLixRkCodeCheckPending = TRUE;

    //
    // 同时, 根据触发写入的具体代码锚点类型, 请求一次针对性的交叉视图:
    //  - 进程可见性相关函数 (proc_pid_readdir / find_task_by_vpid / next_tgid)
    //    写入时, 触发一次 CV‑1 (进程可见性) 检查;
    //  - 内核代码/模块加载路径 (load_elf_binary / module_alloc / do_init_module /
    //    load_module) 被修改时, 触发一次 CV‑2 (kernel ghost code) 检查。
    //
    BOOLEAN allowForceCrossView = TRUE;
    {
        QWORD modId = 0;
        LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
        KERNEL_DRIVER *writerDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);

        (void)IntLixRkBaselineGetModifierInfoForDriver(writerDrv, &modId, &trust, NULL);

        // 对已确认为 benign/kernel 的修改者，不强制触发额外 cross-view，以减少桌面场景下的抖动。
        // 若该修改者持续出现高危事件，会通过信任统计被降级为 Suspect，届时再触发更强的证据链。
        if (trust == lixRkModifierTrustKernel || trust == lixRkModifierTrustBenign)
        {
            allowForceCrossView = FALSE;
        }
    }

    if (Context != NULL && allowForceCrossView)
    {
        const LIX_RK_CODE_ANCHOR_STATE *anchor = (const LIX_RK_CODE_ANCHOR_STATE *)Context;

        if (anchor->AnchorName != NULL)
        {
            //
            // CV‑1 触发: 与进程枚举 / PID 可见性相关的函数。
            //
            if (0 == strcmp(anchor->AnchorName, "func_proc_pid_readdir") ||
                0 == strcmp(anchor->AnchorName, "func_find_task_by_vpid") ||
                0 == strcmp(anchor->AnchorName, "func_next_tgid"))
            {
                IntLixRootkitRequestProcessCrossView(rkTriggerEptWrite);
            }

            //
            // CV‑2 触发: 与内核代码/模块装载路径相关的函数。
            //
            if (0 == strcmp(anchor->AnchorName, "func_load_elf_binary") ||
                0 == strcmp(anchor->AnchorName, "func_module_alloc") ||
                0 == strcmp(anchor->AnchorName, "func_do_init_module") ||
                0 == strcmp(anchor->AnchorName, "func_load_module"))
            {
                //
                // 优先做一次“模块 CV‑4”的 scoped 检查：如果修改者本身就是一个内核模块，
                // 则只针对该模块构建 module views 并做差集，作为快速证据链补充。
                //
                KERNEL_DRIVER *writerDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);
                if (NULL != writerDrv && writerDrv != gGuest.KernelDriver)
                {
                    QWORD modId = 0;
                    LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
                    (void)IntLixRkBaselineGetModifierInfoForDriver(writerDrv, &modId, &trust, NULL);

                    LIX_RK_SCAN_SCOPE modScope;
                    memzero(&modScope, sizeof(modScope));

                    modScope.Version    = LIX_RK_SCAN_SCOPE_VERSION;
                    modScope.Type       = lixRkScopeModule;
                    modScope.ModifierId = modId;

                    modScope.Module.ModuleGva = writerDrv->ObjectGva;
                    modScope.Module.CoreBase  = writerDrv->Lix.CoreLayout.Base;
                    modScope.Module.CoreSize  = (DWORD)writerDrv->Lix.CoreLayout.Size;
                    IntLixRkSafeCopyTrunc(modScope.Module.Name,
                                          sizeof(modScope.Module.Name),
                                          (const char *)writerDrv->Name);

                    IntLixRootkitRequestModuleCrossViewScoped(&modScope, rkTriggerEptWrite);
                }

                IntLixRootkitRequestKernelGhostCrossView(rkTriggerEptWrite);
            }
        }
    }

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

    status = IntHookObjectHookRegionEptOpt(
        gLixRkHookObject,
        0,
        Anchor->FuncGva,
        LIX_RK_CODE_PROLOGUE_BYTES,
        IG_EPT_HOOK_WRITE,
        IntLixRkCodeEptCallback,
        Anchor,
        0,
        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
        LIX_RK_EPT_OPT_MODE_STRICT,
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

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_EXECUTE,
                                        LIX_RK_EPT_OPT_FAMILY_INLINE_EXEC,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_EXEC,
                                        LIX_RK_EPT_OPT_INLINE_EXEC_OPEN_WINDOW_MS);

    const QWORD pageStart = (0 != anchor->InlineTarget) ? (anchor->InlineTarget & PAGE_MASK)
                                                        : (gVcpu ? (gVcpu->Regs.Rip & PAGE_MASK) : 0);

    //
    // Helper: remove all inline EXEC hooks that target the same 4K page.
    // This is important because EPT EXEC hooks are page-granular: if multiple inline targets land in the same
    // trampoline page (common with ftrace/kprobe), keeping any hook on that page will keep generating VMEXITs
    // even after the specific target hook is removed.
    //
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *a = &gCodeAnchors[i];

        if (NULL == a->InlineExecRegion)
        {
            continue;
        }

        if (0 == a->InlineTarget)
        {
            continue;
        }

        if ((a->InlineTarget & PAGE_MASK) != pageStart)
        {
            continue;
        }

        INTSTATUS status = IntHookObjectRemoveRegion(&a->InlineExecRegion, 0);
        if (!INT_SUCCESS(status))
        {
            ERROR("[ERROR] InlineHook: IntHookObjectRemoveRegion failed: 0x%08x\n", status);
        }
        a->InlineExecRegion = NULL;
        a->InlineExecHookSetTick = 0;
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

    // 采集当前 CPU 上下文, 包括 RIP/CR3 以及触发指令的反汇编文本, 便于后续分析。
    IntAlertFillCpuContext(TRUE, &pEvent->Header.CpuContext);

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

    //
    // 为了在 daemon 侧快速判断新落点是否真的是跳转到“陌生代码”，附带导出一小段
    // 目标代码字节（最多 16B，hex）。若需要完整反汇编，可在外部结合 vmlinux+模块
    // 符号做深入分析。
    //
    CHAR bytesHex[48] = {0};   // 16 字节 => 32 hex + 间隔 + 终止符
    BYTE codeBuf[16] = {0};
    DWORD codeRead = 0;

    INTSTATUS statusRead = IntKernVirtMemRead(anchor->InlineTarget,
                                              sizeof(codeBuf),
                                              codeBuf,
                                              &codeRead);
    if (INT_SUCCESS(statusRead) && codeRead > 0)
    {
        DWORD out = 0;
        for (DWORD i = 0; i < codeRead && out + 2 < sizeof(bytesHex); i++)
        {
            out += (DWORD)snprintf(bytesHex + out, sizeof(bytesHex) - out, "%02x", codeBuf[i]);
            if (out + 1 < sizeof(bytesHex) && i + 1 < codeRead)
            {
                bytesHex[out++] = ' ';
                bytesHex[out] = '\0';
            }
        }
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "inline hook exec: anchor=%s orig_func=0x%016llx inline_target=0x%016llx "
             "current_rip=0x%016llx target_bytes=[%s]",
             anchor->AnchorName,
             anchor->FuncGva,
             anchor->InlineTarget,
             gVcpu->Regs.Rip,
             bytesHex);

    // 将原始函数地址与 inline 目标地址放入 ChangeSummary, 方便后续分析。
    pEvent->ChangeSummary.OldValue = anchor->FuncGva;
    pEvent->ChangeSummary.NewValue = anchor->InlineTarget;

    // 附带基线/修改者信息，便于 daemon/UI 侧聚合/展示。
    {
        QWORD modId = 0;
        LIX_RK_MODIFIER_TRUST_STATE trust = lixRkModifierTrustUnknown;
        (void)IntLixRkBaselineGetModifierInfoForDriver(pOrigDrv, &modId, &trust, NULL);

        const CHAR *modName = (NULL != pOrigDrv && NULL != pOrigDrv->Name)
                              ? (const CHAR *)pOrigDrv->Name
                              : "unknown";

        pEvent->BaselineVersion = IntLixRkBaselineGetVersion();
        pEvent->ModifierId      = modId;
        pEvent->ModifierTrust   = (DWORD)trust;
        IntLixRkSafeCopyTrunc(pEvent->ModifierName, sizeof(pEvent->ModifierName), modName);
    }

    //
    // Scoped CV‑2: 如果 inline target 落在“模块映射区”的可执行页上，我们希望尽快确认
    // 该落点是否属于已知 kernel/module exec 区间；若不属于，则可作为 ghost code 证据
    // (RK-GHOST-VMA-PT) 输出。这里仅请求扫描目标页所在的一个页范围，避免全量 CV‑2 的开销。
    //
    if (IS_KERNEL_POINTER_LIX(anchor->InlineTarget))
    {
        LIX_RK_SCAN_SCOPE scope;
        memzero(&scope, sizeof(scope));

        scope.Version = LIX_RK_SCAN_SCOPE_VERSION;
        scope.Type    = lixRkScopeKernelVaRange;

        // 复用当前事件的 modifierId（若可用），便于后续在调度层做归因/统计。
        scope.ModifierId = pEvent->ModifierId;

        const QWORD targetPageStart = anchor->InlineTarget & PAGE_MASK;
        scope.KernelVa.Start  = targetPageStart;
        scope.KernelVa.End    = targetPageStart + PAGE_SIZE;

        IntLixRootkitRequestKernelGhostCrossViewScoped(&scope, rkTriggerEptExec);
    }

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassBehavior,
                         rkEvidenceValidBehavior,
                         rkTriggerEptExec);
    pEvent->Evidence.Behavior.Operation        = rkBehaviorInlineHookExec;
    pEvent->Evidence.Behavior.CallerRip        = (pEvent->Header.CpuContext.Valid) ? pEvent->Header.CpuContext.Rip : 0;
    pEvent->Evidence.Behavior.CallerModuleBase = (NULL != pOrigDrv) ? pOrigDrv->BaseVa : 0;
    pEvent->Evidence.Behavior.Arg0             = anchor->FuncGva;
    pEvent->Evidence.Behavior.Arg1             = anchor->InlineTarget;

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

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    //
    // 事件驱动实现: 在静态锚点检测启用时做一次完整检查, 不阻断写入。
    // 同时, 尝试通过当前 RIP 解析出可疑模块, 后续在 AnchorTamper 事件中抄录为 Originator.Module。
    //
    *Action = introGuestAllowed;

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (gLixRkAnchorsEnabled)
    {
        KERNEL_DRIVER *pDriver = IntDriverFindByAddress(gVcpu->Regs.Rip);
        INTRO_CPUCTX cpuCtx;

        memzero(&cpuCtx, sizeof(cpuCtx));
        cpuCtx.Valid = TRUE;
        cpuCtx.Rip   = gVcpu->Regs.Rip;
        cpuCtx.Cr3   = gVcpu->Regs.Cr3;
        cpuCtx.Cpu   = gVcpu->Index;

        // 标记来源为 EPT, 并将可疑模块提示传给检查逻辑。
        IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceSyscallEpt, pDriver, &cpuCtx);
    }

    return INT_STATUS_SUCCESS;
}

//
// EPT 写回调: 针对 LSM security_hook_heads 结构所在区域。一旦有写入发生, 说明
// 有 LSM hook 被注册/变更/卸载。这里不阻断写入, 仅用作检测信号:
//  - 对于安全策略是否允许某些 LSM 变更, 仍建议通过异常/策略体系单独建模;
//  - 基线侧仅在后续锚点检查中将偏离 T0 的 LSM hook 表视为 anchor_tamper 记录。
//
static INTSTATUS
IntLixRkLsmEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    // 对 LSM hook 表的写入当前阶段仅做监控, 不阻断。
    *Action = introGuestAllowed;

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 与函数前缀 EPT WRITE 不同, LSM hook 表的写入频率极低, 因此可以选择立即触发
    // 一次锚点检查, 以缩短检测延迟。这里直接带上当前 RIP 对应的模块作为 hint。
    //
    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);

    INTRO_CPUCTX cpuCtx;
    memzero(&cpuCtx, sizeof(cpuCtx));
    cpuCtx.Valid = TRUE;
    cpuCtx.Rip   = gVcpu->Regs.Rip;
    cpuCtx.Cr3   = gVcpu->Regs.Cr3;
    cpuCtx.Cpu   = gVcpu->Index;

    (void)IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceCodeEpt, pDrv, &cpuCtx);

    return INT_STATUS_SUCCESS;
}

//
// EPT 写回调: 针对 nf_hooks_needed 静态开关矩阵所在区域。一旦有写入发生, 说明
// 某个 Netfilter hook 点的 static_key 状态被切换 (hook 被添加/移除)。这里同样不
// 阻断写入, 仅触发一次锚点检查, 将 Netfilter 视作网络侧静态配置锚点。
//
static INTSTATUS
IntLixRkNfHooksNeededEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    *Action = introGuestAllowed;

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);

    INTRO_CPUCTX cpuCtx;
    memzero(&cpuCtx, sizeof(cpuCtx));
    cpuCtx.Valid = TRUE;
    cpuCtx.Rip   = gVcpu->Regs.Rip;
    cpuCtx.Cr3   = gVcpu->Regs.Cr3;
    cpuCtx.Cpu   = gVcpu->Index;

    (void)IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceCodeEpt, pDrv, &cpuCtx);

    return INT_STATUS_SUCCESS;
}

//
// EPT 写回调: 针对 init_cred 所在区域。该锚点仍保留后验复核,
// 但会先跳过 usage/rcu 这类高频合法字段, 避免把引用计数更新直接放大成一次
// 完整锚点检查。
//
static INTSTATUS
IntLixRkInitCredEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    *Action = introGuestAllowed;

    //
    // init_cred 结构内部包含 usage/rcu 等频繁变化的字段。为避免这些字段的合法写入
    // 反复触发一次完整锚点检查, 对落在这些区域内的写入直接忽略（不影响我们对
    // UID/GID/caps 等关键字段的篡改检测）。
    //
    if (0 != gInitCredGva)
    {
        const DWORD credSize = LIX_FIELD(Cred, Sizeof);
        if (0 != credSize && credSize <= PAGE_SIZE)
        {
            const QWORD end = gInitCredGva + (QWORD)credSize;
            if (Address >= gInitCredGva && Address < end)
            {
                const DWORD usageOff = LIX_FIELD(Cred, Usage);
                if (usageOff < credSize)
                {
                    const QWORD usageStart = gInitCredGva + (QWORD)usageOff;
                    const QWORD usageEnd   = usageStart + 4ull;   // sizeof(atomic_t)
                    if (Address >= usageStart && Address < usageEnd)
                    {
                        return INT_STATUS_SUCCESS;
                    }
                }

                const DWORD rcuOff = LIX_FIELD(Cred, Rcu);
                if (rcuOff < credSize)
                {
                    const QWORD rcuStart = gInitCredGva + (QWORD)rcuOff;
                    const QWORD rcuEnd   = rcuStart + 16ull;      // sizeof(struct rcu_head)
                    if (Address >= rcuStart && Address < rcuEnd)
                    {
                        return INT_STATUS_SUCCESS;
                    }
                }
            }
        }
    }

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);

    INTRO_CPUCTX cpuCtx;
    memzero(&cpuCtx, sizeof(cpuCtx));
    cpuCtx.Valid = TRUE;
    cpuCtx.Rip   = gVcpu->Regs.Rip;
    cpuCtx.Cr3   = gVcpu->Regs.Cr3;
    cpuCtx.Cpu   = gVcpu->Index;

    (void)IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceCodeEpt, pDrv, &cpuCtx);

    return INT_STATUS_SUCCESS;
}

//
// EPT 写回调: 针对运行期可被合法更新、同时又是 Rootkit 常见落点的静态接口锚点,
// 例如 /proc fops、/proc/net seq_ops 等。此类页面默认转入 deferred-verify family,
// 以便在保留窗口后复核线索的同时, 降低热点页长期停留在 strict 上的代价。
//
static INTSTATUS
IntLixRkRuntimeOpsEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    *Action = introGuestAllowed;

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_RUNTIME_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);

    INTRO_CPUCTX cpuCtx;
    memzero(&cpuCtx, sizeof(cpuCtx));
    cpuCtx.Valid = TRUE;
    cpuCtx.Rip   = gVcpu->Regs.Rip;
    cpuCtx.Cr3   = gVcpu->Regs.Cr3;
    cpuCtx.Cpu   = gVcpu->Index;

    (void)IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceCodeEpt, pDrv, &cpuCtx);

    return INT_STATUS_SUCCESS;
}

//
// 计算单条 Netfilter 链 (struct nf_hook_entries) 上所有 hook 函数指针的哈希。
//
static INTSTATUS
IntLixRkHashNfHookEntriesChain(
    _In_ QWORD EntriesGva,
    _Out_ DWORD *Hash
    )
{
    if (NULL == Hash)
    {
        return INT_STATUS_INVALID_PARAMETER_2;
    }

    *Hash = 0;

    if (0 == EntriesGva)
    {
        // 空链, 使用固定哈希 0, 但仍视为“有效”状态。
        return INT_STATUS_SUCCESS;
    }

    // 目前仅支持 64 位 Linux。
    if (!gGuest.Guest64)
    {
        return INT_STATUS_NOT_SUPPORTED;
    }

    INTSTATUS status;

    // 读取 num_hook_entries (u16)。
    WORD numEntries = 0;
    status = IntKernVirtMemRead(EntriesGva, sizeof(numEntries), &numEntries, NULL);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK-BL] IntKernVirtMemRead(nf_hook_entries.num_hook_entries) failed: 0x%08x\n",
                status);
        return status;
    }

    if (0 == numEntries)
    {
        *Hash = 0;
        return INT_STATUS_SUCCESS;
    }

    // 做一个上限防御, 避免在异常情况下遍历无限多的 entry。
    const WORD maxEntries = 64;
    if (numEntries > maxEntries)
    {
        numEntries = maxEntries;
    }

    DWORD hooksArrayOffset   = LIX_FIELD(Ungrouped, NfHookEntriesHooksOffset);
    DWORD entrySize          = LIX_FIELD(Ungrouped, NfHookEntrySize);
    DWORD entryHookOffset    = LIX_FIELD(Ungrouped, NfHookEntryHookOffset);

    if (0 == entrySize || entryHookOffset >= entrySize)
    {
        WARNING("[LIX-RK-BL] Invalid nf_hook_entry layout from CAMI (size=0x%x, hookOff=0x%x); "
                "skipping fine-grained Netfilter hashing.\n",
                entrySize, entryHookOffset);
        return INT_STATUS_NOT_SUPPORTED;
    }

    QWORD hookPtrs[64] = {0};

    for (WORD i = 0; i < numEntries; i++)
    {
        QWORD hookPtr = 0;
        QWORD hookGva = EntriesGva + hooksArrayOffset + (QWORD)i * entrySize + entryHookOffset;

        status = IntKernVirtMemFetchQword(hookGva, &hookPtr);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(nf_hook_entry[%u].hook @ 0x%016llx) "
                    "failed: 0x%08x\n",
                    i, hookGva, status);
            return status;
        }

        hookPtrs[i] = hookPtr;
    }

    // Normalize hook pointers so the chain hash is stable across guest reboot/KASLR/module relocation.
    IntLixRkNormalizePointerQwordsInPlace((BYTE *)hookPtrs, numEntries * sizeof(QWORD));

    DWORD crc = INITIAL_CRC_VALUE;

    crc = Crc32ComputeFast(&numEntries, sizeof(numEntries), crc);
    crc = Crc32ComputeFast(hookPtrs, numEntries * sizeof(QWORD), crc);

    *Hash = crc;

    return INT_STATUS_SUCCESS;
}

//
// EPT 写回调: 针对 GDT 中内核代码段描述符所在的 8 字节区域。一旦有写入发生,
// 说明 GDT 描述符被修改。这里不阻断写入, 仅作为检测信号, 触发一次锚点检查。
//
static INTSTATUS
IntLixRkGdtKernelCsEptCallback(
    _In_opt_ void *Context,
    _In_ void *Hook,
    _In_ QWORD Address,
    _Out_ INTRO_ACTION *Action
    )
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Hook);

    if (NULL == Action)
    {
        return INT_STATUS_INVALID_PARAMETER_4;
    }

    *Action = introGuestAllowed;

    IntLixRkRequestEptOptOpenBestEffort(Address,
                                        IG_EPT_HOOK_WRITE,
                                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                                        LIX_RK_EPT_OPT_SOURCE_HOT_WRITE,
                                        LIX_RK_EPT_OPT_STATIC_WRITE_OPEN_WINDOW_MS);

    if (!gLixRkAnchorsEnabled)
    {
        return INT_STATUS_SUCCESS;
    }

    // 使用当前 RIP 对应的模块作为可疑来源提示。
    KERNEL_DRIVER *pDrv = IntDriverFindByAddress(gVcpu->Regs.Rip);

    INTRO_CPUCTX cpuCtx;
    memzero(&cpuCtx, sizeof(cpuCtx));
    cpuCtx.Valid = TRUE;
    cpuCtx.Rip   = gVcpu->Regs.Rip;
    cpuCtx.Cr3   = gVcpu->Regs.Cr3;
    cpuCtx.Cpu   = gVcpu->Index;

    (void)IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourceCodeEpt, pDrv, &cpuCtx);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineInit(
    void
    )
{
    IntLixRkBaselineResetAnchorMonitorControls();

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

    if (gSyscallTableValid          ||
        gSyscallTableHashValid      ||
        gMsrLstarValid              ||
        gIdtTableHashValid          ||
        gGdtKernelCsDescValid       ||
        gLsmHookHeadsHashValid      ||
        gInitCredHashValid          ||
        gProcModulesFopsHashValid   ||
        gProcRootFopsHashValid      ||
        gTcp4SeqOpsHashValid        ||
        gTcp6SeqOpsHashValid        ||
        gUdpSeqOpsHashValid         ||
        gUdp6SeqOpsHashValid        ||
        gExt4DirFopsHashValid       ||
        gModulesHeadValid           ||
        gTasklistHeadValid          ||
        gNfHooksNeededHashValid)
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
        gLixRkBaselineVersion = 0;
        gKernelBaseT0       = 0;
        gSyscallTableVarGva = 0;
        gSyscallTableBaseT0 = 0;
        gSyscallTableBaseOff= 0;
        gSyscallTableBaseOffValid = FALSE;
        gSyscallTableValid  = FALSE;

        gSyscallTableHashT0    = 0;
        gSyscallTableHashLast  = 0;
        gSyscallTableHashValid = FALSE;

        gMsrLstarT0    = 0;
        gMsrLstarOff   = 0;
        gMsrLstarOffValid = FALSE;
        gMsrLstarValid = FALSE;

        gIdtInt80HandlerT0        = 0;
        gIdtInt80HandlerOff       = 0;
        gIdtInt80HandlerOffValid  = FALSE;
        gIdtInt80HandlerValid     = FALSE;
        gIdtPageFaultHandlerT0    = 0;
        gIdtPageFaultHandlerOff   = 0;
        gIdtPageFaultHandlerOffValid = FALSE;
        gIdtPageFaultHandlerValid = FALSE;

        gIdtTableHashT0    = 0;
        gIdtTableHashLast  = 0;
        gIdtTableHashValid = FALSE;

        gLsmHookHeadsGva        = 0;
        gLsmHookHeadsHashT0     = 0;
        gLsmHookHeadsHashLast   = 0;
        gLsmHookHeadsHashValid  = FALSE;

        gNfHooksNeededGva       = 0;
        gNfHooksNeededOff       = 0;
        gNfHooksNeededOffValid  = FALSE;
        gNfHooksNeededAddrValid = FALSE;
        gNfHooksNeededHashT0    = 0;
        gNfHooksNeededHashLast  = 0;
        gNfHooksNeededHashValid = FALSE;
        gNfHooksNeededBytes     = 0;
        gNfHooksNeededBindTried = FALSE;
        gNfHooksNeededWarmupDone = FALSE;

        gLsmHookHeadsBindTried = FALSE;
        gInitCredBindTried     = FALSE;
        gProcOpsBindTriedMask  = 0;
        gExt4DirFopsGva        = 0;
        gExt4DirFopsHashT0     = 0;
        gExt4DirFopsHashLast   = 0;
        gExt4DirFopsHashValid  = FALSE;
        gExt4DirFopsBindTried  = FALSE;

        for (DWORD i = 0; i < ARRAYSIZE(gNfIpv4Chains); i++)
        {
            gNfIpv4Chains[i].EntriesPtrGva = 0;
            gNfIpv4Chains[i].EntriesGvaT0  = 0;
            gNfIpv4Chains[i].HashT0        = 0;
            gNfIpv4Chains[i].HashLast      = 0;
            gNfIpv4Chains[i].Valid         = FALSE;
        }

        for (DWORD i = 0; i < ARRAYSIZE(gNfIpv6Chains); i++)
        {
            gNfIpv6Chains[i].EntriesPtrGva = 0;
            gNfIpv6Chains[i].EntriesGvaT0  = 0;
            gNfIpv6Chains[i].HashT0        = 0;
            gNfIpv6Chains[i].HashLast      = 0;
            gNfIpv6Chains[i].Valid         = FALSE;
        }

        for (DWORD i = 0; i < ARRAYSIZE(gNfArpChains); i++)
        {
            gNfArpChains[i].EntriesPtrGva = 0;
            gNfArpChains[i].EntriesGvaT0  = 0;
            gNfArpChains[i].HashT0        = 0;
            gNfArpChains[i].HashLast      = 0;
            gNfArpChains[i].Valid         = FALSE;
        }

        for (DWORD i = 0; i < ARRAYSIZE(gNfBridgeChains); i++)
        {
            gNfBridgeChains[i].EntriesPtrGva = 0;
            gNfBridgeChains[i].EntriesGvaT0  = 0;
            gNfBridgeChains[i].HashT0        = 0;
            gNfBridgeChains[i].HashLast      = 0;
            gNfBridgeChains[i].Valid         = FALSE;
        }

        gGdtKernelCsDescT0      = 0;
        gGdtKernelCsDescValid   = FALSE;
        gGdtKernelCsDescGva     = 0;

        gModulesListHeadGva = 0;
        gModulesHeadT0      = 0;
        gModulesHeadOff     = 0;
        gModulesHeadOffValid = FALSE;
        gModulesHeadValid   = FALSE;
        gModulesListHeadBindTried = FALSE;

        gInitTaskGva       = 0;
        gTasklistHeadT0    = 0;
        gTasklistHeadOff   = 0;
        gTasklistHeadOffValid = FALSE;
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
        gNfHooksNeededBindTried   = FALSE;
        gExt4DirFopsBindTried     = FALSE;

        gLsmHookHeadsBindTried = FALSE;
        gInitCredBindTried     = FALSE;
        gProcOpsBindTriedMask  = 0;
    }

    // 初始化 diff 日志与修改者视图状态 (无论是否已有基线, 它们总是按当前会话重新记录)。
    memzero(gAnchorDiffs, sizeof(gAnchorDiffs));
    gAnchorDiffCount  = 0;
    gAnchorDiffNextId = 0;
    memzero(gModifiers, sizeof(gModifiers));
    gModifierCount  = 0;
    gModifierNextId = 0;
    memzero(gCodeAnchorsBindTried, sizeof(gCodeAnchorsBindTried));
    gLsmHookHeadsBindTried = FALSE;
    gInitCredBindTried     = FALSE;
    gProcOpsBindTriedMask  = 0;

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
    IntLixRkTrustResetConfigToDefaults();
    IntLixRkBaselineResetAnchorMonitorControls();

    gKernelBaseT0 = 0;

    gSyscallTableVarGva = 0;
    gSyscallTableBaseT0 = 0;
    gSyscallTableBaseOff= 0;
    gSyscallTableBaseOffValid = FALSE;
    gSyscallTableValid  = FALSE;

    gSyscallTableHashT0    = 0;
    gSyscallTableHashLast  = 0;
    gSyscallTableHashValid = FALSE;

    gMsrLstarT0    = 0;
    gMsrLstarOff   = 0;
    gMsrLstarOffValid = FALSE;
    gMsrLstarValid = FALSE;

    gIdtInt80HandlerT0        = 0;
    gIdtInt80HandlerOff       = 0;
    gIdtInt80HandlerOffValid  = FALSE;
    gIdtInt80HandlerValid     = FALSE;
    gIdtPageFaultHandlerT0    = 0;
    gIdtPageFaultHandlerOff   = 0;
    gIdtPageFaultHandlerOffValid = FALSE;
    gIdtPageFaultHandlerValid = FALSE;

    gIdtTableHashT0    = 0;
    gIdtTableHashLast  = 0;
    gIdtTableHashValid = FALSE;

    gLsmHookHeadsGva        = 0;
    gLsmHookHeadsHashT0     = 0;
    gLsmHookHeadsHashLast   = 0;
    gLsmHookHeadsHashValid  = FALSE;

    gInitCredGva        = 0;
    gInitCredHashT0     = 0;
    gInitCredHashLast   = 0;
    gInitCredHashValid  = FALSE;

    gProcModulesFopsGva       = 0;
    gProcModulesFopsHashT0    = 0;
    gProcModulesFopsHashLast  = 0;
    gProcModulesFopsHashValid = FALSE;

    gProcRootFopsGva          = 0;
    gProcRootFopsHashT0       = 0;
    gProcRootFopsHashLast     = 0;
    gProcRootFopsHashValid    = FALSE;

    gExt4DirFopsGva           = 0;
    gExt4DirFopsHashT0        = 0;
    gExt4DirFopsHashLast      = 0;
    gExt4DirFopsHashValid     = FALSE;
    gExt4DirFopsBindTried     = FALSE;

    gTcp4SeqOpsGva            = 0;
    gTcp4SeqOpsHashT0         = 0;
    gTcp4SeqOpsHashLast       = 0;
    gTcp4SeqOpsHashValid      = FALSE;

    gTcp6SeqOpsGva            = 0;
    gTcp6SeqOpsHashT0         = 0;
    gTcp6SeqOpsHashLast       = 0;
    gTcp6SeqOpsHashValid      = FALSE;

    gUdpSeqOpsGva             = 0;
    gUdpSeqOpsHashT0          = 0;
    gUdpSeqOpsHashLast        = 0;
    gUdpSeqOpsHashValid       = FALSE;

    gUdp6SeqOpsGva            = 0;
    gUdp6SeqOpsHashT0         = 0;
    gUdp6SeqOpsHashLast       = 0;
    gUdp6SeqOpsHashValid      = FALSE;

    gNfHooksNeededGva       = 0;
    gNfHooksNeededOff       = 0;
    gNfHooksNeededOffValid  = FALSE;
    gNfHooksNeededAddrValid = FALSE;
    gNfHooksNeededHashT0    = 0;
    gNfHooksNeededHashLast  = 0;
    gNfHooksNeededHashValid = FALSE;
    gNfHooksNeededWarmupDone = FALSE;
    gNfHooksNeededBytes      = 0;
    gNfHooksNeededBindTried  = FALSE;

    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv4Chains); i++)
    {
        gNfIpv4Chains[i].EntriesPtrGva = 0;
        gNfIpv4Chains[i].EntriesGvaT0  = 0;
        gNfIpv4Chains[i].HashT0        = 0;
        gNfIpv4Chains[i].HashLast      = 0;
        gNfIpv4Chains[i].Valid         = FALSE;
    }

    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv6Chains); i++)
    {
        gNfIpv6Chains[i].EntriesPtrGva = 0;
        gNfIpv6Chains[i].EntriesGvaT0  = 0;
        gNfIpv6Chains[i].HashT0        = 0;
        gNfIpv6Chains[i].HashLast      = 0;
        gNfIpv6Chains[i].Valid         = FALSE;
    }

    for (DWORD i = 0; i < ARRAYSIZE(gNfArpChains); i++)
    {
        gNfArpChains[i].EntriesPtrGva = 0;
        gNfArpChains[i].EntriesGvaT0  = 0;
        gNfArpChains[i].HashT0        = 0;
        gNfArpChains[i].HashLast      = 0;
        gNfArpChains[i].Valid         = FALSE;
    }

    for (DWORD i = 0; i < ARRAYSIZE(gNfBridgeChains); i++)
    {
        gNfBridgeChains[i].EntriesPtrGva = 0;
        gNfBridgeChains[i].EntriesGvaT0  = 0;
        gNfBridgeChains[i].HashT0        = 0;
        gNfBridgeChains[i].HashLast      = 0;
        gNfBridgeChains[i].Valid         = FALSE;
    }

    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv4Chains); i++)
    {
        gNfIpv4Chains[i].EntriesPtrGva = 0;
        gNfIpv4Chains[i].EntriesGvaT0  = 0;
        gNfIpv4Chains[i].HashT0        = 0;
        gNfIpv4Chains[i].HashLast      = 0;
        gNfIpv4Chains[i].Valid         = FALSE;
    }

    gGdtKernelCsDescT0      = 0;
    gGdtKernelCsDescValid   = FALSE;
    gGdtKernelCsDescGva     = 0;

    gModulesListHeadGva = 0;
    gModulesHeadT0      = 0;
    gModulesHeadOff     = 0;
    gModulesHeadOffValid = FALSE;
    gModulesHeadValid   = FALSE;
    gModulesListHeadBindTried = FALSE;

    gInitTaskGva       = 0;
    gTasklistHeadT0    = 0;
    gTasklistHeadOff   = 0;
    gTasklistHeadOffValid = FALSE;
    gTasklistHeadValid = FALSE;
    gTasklistHeadBindTried = FALSE;

    memzero(gAnchorDiffs, sizeof(gAnchorDiffs));
    gAnchorDiffCount  = 0;
    gAnchorDiffNextId = 0;
    memzero(gModifiers, sizeof(gModifiers));
    gModifierCount  = 0;
    gModifierNextId = 0;
    memzero(gCodeAnchorsBindTried, sizeof(gCodeAnchorsBindTried));
    gLsmHookHeadsBindTried = FALSE;
    gInitCredBindTried     = FALSE;
    gProcOpsBindTriedMask  = 0;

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
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkSyscallBaseRegion);
        gLixRkSyscallBaseRegion = NULL;
    }

    if (NULL != gLixRkSyscallTableRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkSyscallTableRegion);
        gLixRkSyscallTableRegion = NULL;
    }

    if (NULL != gLixRkIdtInt80Region)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkIdtInt80Region);
        gLixRkIdtInt80Region = NULL;
    }

    if (NULL != gLixRkIdtPageFaultRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkIdtPageFaultRegion);
        gLixRkIdtPageFaultRegion = NULL;
    }

    if (NULL != gLixRkIdtTableRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkIdtTableRegion);
        gLixRkIdtTableRegion = NULL;
    }

    if (NULL != gLixRkLsmHeadsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkLsmHeadsRegion);
        gLixRkLsmHeadsRegion = NULL;
    }

    if (NULL != gLixRkGdtKernelCsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkGdtKernelCsRegion);
        gLixRkGdtKernelCsRegion = NULL;
    }

    if (NULL != gLixRkNfHooksNeededRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkNfHooksNeededRegion);
        gLixRkNfHooksNeededRegion = NULL;
    }

    if (NULL != gLixRkInitCredRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkInitCredRegion);
        gLixRkInitCredRegion = NULL;
    }

    if (NULL != gLixRkProcModulesFopsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkProcModulesFopsRegion);
        gLixRkProcModulesFopsRegion = NULL;
    }

    if (NULL != gLixRkProcRootFopsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkProcRootFopsRegion);
        gLixRkProcRootFopsRegion = NULL;
    }

    if (NULL != gLixRkExt4DirFopsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkExt4DirFopsRegion);
        gLixRkExt4DirFopsRegion = NULL;
    }

    if (NULL != gLixRkTcp4SeqOpsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkTcp4SeqOpsRegion);
        gLixRkTcp4SeqOpsRegion = NULL;
    }

    if (NULL != gLixRkTcp6SeqOpsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkTcp6SeqOpsRegion);
        gLixRkTcp6SeqOpsRegion = NULL;
    }

    if (NULL != gLixRkUdpSeqOpsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkUdpSeqOpsRegion);
        gLixRkUdpSeqOpsRegion = NULL;
    }

    if (NULL != gLixRkUdp6SeqOpsRegion)
    {
        LIX_RK_REMOVE_STATIC_WRITE_REGION(&gLixRkUdp6SeqOpsRegion);
        gLixRkUdp6SeqOpsRegion = NULL;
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
                INTSTATUS status = IntHookObjectRemoveRegion(&gCodeAnchors[i].InlineExecRegion, 0);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectRemoveRegion failed for inline exec hook: 0x%08x\n", status);
                }
                gCodeAnchors[i].InlineExecRegion = NULL;
            }

            if (NULL != gCodeAnchors[i].PrologueWriteRegion)
            {
                INTSTATUS status = IntHookObjectRemoveRegion(&gCodeAnchors[i].PrologueWriteRegion, 0);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectRemoveRegion failed for prologue write hook: 0x%08x\n", status);
                }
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
    LIX_RK_ANCHOR_DIFF *pDiff = IntLixRkBaselineRecordDiff(AnchorName, OldValue, NewValue);
    if (NULL != pDiff)
    {
        //
        // Netfilter anchors are expected to change in benign scenarios (iptables/nftables/etc).
        // We still record diffs, but we avoid updating the modifier trust state based on these
        // noisy, policy-driven changes.
        //
        if (0 != strncmp(AnchorName, "nf_", 3))
        {
            IntLixRkTrustUpdate(pDiff->ModifierId, lixRkTrustEventAnchorTamper);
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

    // 附带当前检查的 CPU 上下文 (如果可用)。对于 EPT/MSR 触发的检查，这可以稳定携带 callerRip，
    // 便于 daemon 侧按 callsite 做规则覆盖/聚合；纯周期性检查则通常为 invalid。
    if (gLixRkCurrentCheckCpuCtx.Valid)
    {
        pEvent->Header.CpuContext = gLixRkCurrentCheckCpuCtx;
    }

    pEvent->EventType = rkEventAnchorTamper;
    pEvent->Severity  = 90;    // 默认关键锚点视为高危; 对部分锚点在下方细化

    memzero(pEvent->RuleId, sizeof(pEvent->RuleId));
    memzero(pEvent->RuleName, sizeof(pEvent->RuleName));

    // 规则 ID 根据来源做简单区分, 便于后续分析:
    //  - RK-ANCHOR-PERIODIC: 周期性检查发现
    //  - RK-ANCHOR-EPT:      EPT 写事件触发检查发现
    //  - RK-ANCHOR-MSR:      LSTAR MSR 写事件触发检查发现
    const char *ruleId = "RK-ANCHOR";
    const char *srcStr = "unknown";
    const LIX_RK_MODIFIER *originMod = NULL;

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

    //
    // 针对部分与 /proc / Netfilter 等高层视图相关的锚点, 在 rootkit 语义上可以视为
    // “可疑 Hook (CV‑5/CV‑6 视图路径被篡改)”。在这些场景下, 将 EventType 调整为
    // rkEventSuspiciousHook, 并使用更具体的 RuleId, 便于在论文和日志中体现
    // “文件/模块/网络视图可能被伪造”的含义。
    //
    if (0 == strcmp(AnchorName, "proc_modules_fops_hash")      ||
        0 == strcmp(AnchorName, "proc_root_fops_hash")         ||
        0 == strcmp(AnchorName, "ext4_dir_fops_hash")          ||
        0 == strcmp(AnchorName, "proc_net_tcp4_seq_ops_hash")  ||
        0 == strcmp(AnchorName, "proc_net_tcp6_seq_ops_hash")  ||
        0 == strcmp(AnchorName, "proc_net_udp_seq_ops_hash")   ||
        0 == strcmp(AnchorName, "proc_net_udp6_seq_ops_hash"))
    {
        //
        // CV‑5: 文件/目录可见性 – /proc 根目录 fops 被篡改;
        // CV‑6: /proc 信息伪造 – /proc/modules 与 /proc/net/tcp*/udp* 的 seq_ops 被篡改。
        //
        pEvent->EventType = rkEventSuspiciousHook;
        pEvent->Severity  = 85;

        if (0 == strcmp(AnchorName, "proc_modules_fops_hash"))
        {
            ruleId = "RK-PROC-CV4-MODULES";
        }
        else if (0 == strcmp(AnchorName, "proc_root_fops_hash"))
        {
            ruleId = "RK-FS-CV5-PROC-ROOT";
        }
        else if (0 == strcmp(AnchorName, "ext4_dir_fops_hash"))
        {
            ruleId = "RK-FS-CV5-EXT4-DIR";
        }
        else
        {
            // 所有 proc_net tcp/udp 相关 seq_ops 统一视作 CV‑6 网络视图伪造风险。
            ruleId = "RK-NET-CV6-PROC-NET";
        }
    }


    //
    // P0-3: 当 /proc 相关接口完整性被破坏时, 自动请求一次“地面真相”交叉视图复核,
    // 以形成更强的证据闭环:
    //  - RK-PROC-CV4-MODULES: /proc/modules 可能被伪造 -> 触发模块/进程/连接视图;
    //  - RK-FS-CV5-PROC-ROOT: /proc 根目录可能被过滤 -> 触发进程/模块/连接视图;
    //  - RK-NET-CV6-PROC-NET: /proc/net 可能被伪造 -> 触发连接/模块/进程视图.
    //
    // 注意: 这里仅设置 pending 标志, 真正扫描由 IntLixRootkitPeriodicCheck 消费执行,
    // 避免在 EPT 回调/锚点检查路径中引入重型开销。
    //
    if (0 == strcmp(ruleId, "RK-PROC-CV4-MODULES") ||
        0 == strcmp(ruleId, "RK-FS-CV5-PROC-ROOT") ||
        0 == strcmp(ruleId, "RK-NET-CV6-PROC-NET"))
    {
        if (IntLixRootkitIsInitialized())
        {
            DWORD reqFlags = 0;
            switch (gLixRkCurrentCheckSource)
            {
            case lixRkCheckSourcePeriodic:
                reqFlags = rkTriggerPeriodic;
                break;
            case lixRkCheckSourceSyscallEpt:
            case lixRkCheckSourceCodeEpt:
                reqFlags = rkTriggerEptWrite;
                break;
            case lixRkCheckSourceLstarMsr:
                reqFlags = rkTriggerMsrWrite;
                break;
            case lixRkCheckSourceUnknown:
            default:
                reqFlags = 0;
                break;
            }

            IntLixRootkitRequestProcessCrossView(reqFlags);
            IntLixRootkitRequestModuleCrossView(reqFlags);

            if (IntLixRootkitIsSocketCvEnabled())
            {
                IntLixRootkitRequestSocketCrossView(reqFlags);
            }
            else
            {
                IntLixRootkitRequestSocketTruthSnapshot(reqFlags);
            }

            const BOOLEAN socketCv = IntLixRootkitIsSocketCvEnabled();
            LOG("[LIX-RK-BL] Procfs integrity alert '%s' -> request CV: proc=1 module=1 socket_cv=%u socket_truth=%u\n",
                ruleId,
                socketCv ? 1u : 0u,
                socketCv ? 0u : 1u);
        }
    }
    // 规则名直接使用锚点名，便于在 daemon 侧做归类与持久化; RuleId 则根据来源/语义设置。
    strncpy(pEvent->RuleId, ruleId, sizeof(pEvent->RuleId) - 1);
    strncpy(pEvent->RuleName, AnchorName, sizeof(pEvent->RuleName) - 1);

    // Victim 仍标记为 internal, anchor 本身属于抽象对象。
    pEvent->Victim.Type = introObjectTypeInternal;

    // Originator: 若有可疑模块提示, 则标记为模块; 否则保持 internal。
    pEvent->Originator.Type = introObjectTypeInternal;
    LIX_RK_MODIFIER *mod = NULL;
    if (NULL != gLixRkOriginatorDriver)
    {
        pEvent->Originator.Type = introObjectTypeKmModule;
        IntAlertFillLixKmModule(gLixRkOriginatorDriver, &pEvent->Originator.Module);

        mod = IntLixRkBaselineGetOrCreateModifierForDriver(gLixRkOriginatorDriver);
        if (NULL != mod)
        {
            originMod = mod;
        }
    }

    //
    // 尽可能填充当前进程信息, 便于在 daemon 侧日志中看到 PID/进程名。
    // 注意: 由于这是一个“全局状态检查”事件, 当前进程并不一定就是篡改者,
    // 仅作为参考上下文供分析使用。
    //
    IntAlertFillLixCurrentProcess(&pEvent->Header.CurrentProcess);

    // 基线版本 + 修改者信任状态信息。
    const char *trustStr = "unknown";
    if (NULL != originMod)
    {
        switch (originMod->TrustState)
        {
        case lixRkModifierTrustKernel:    trustStr = "kernel";    break;
        case lixRkModifierTrustBenign:    trustStr = "benign";    break;
        case lixRkModifierTrustMonitored: trustStr = "monitored"; break;
        case lixRkModifierTrustSuspect:   trustStr = "suspect";   break;
        default:                          trustStr = "unknown";   break;
        }
    }

    snprintf(pEvent->Description, sizeof(pEvent->Description),
             "src=%s anchor '%s' changed: 0x%016llx -> 0x%016llx (bl_ver=%llu mod=%s trust=%s)",
             srcStr, AnchorName, OldValue, NewValue,
             gLixRkBaselineVersion,
             (NULL != originMod) ? originMod->Name : "n/a",
             trustStr);

    pEvent->ChangeSummary.OldValue = OldValue;
    pEvent->ChangeSummary.NewValue = NewValue;

    // 结构化附带基线/修改者信任信息。
    pEvent->BaselineVersion = gLixRkBaselineVersion;
    if (NULL != mod)
    {
        pEvent->ModifierId    = mod->Id;
        pEvent->ModifierTrust = mod->TrustState;
        strlcpy(pEvent->ModifierName, mod->Name, sizeof(pEvent->ModifierName));
    }

    DWORD triggerFlags = 0;
    switch (gLixRkCurrentCheckSource)
    {
    case lixRkCheckSourcePeriodic:
        triggerFlags = rkTriggerPeriodic;
        break;
    case lixRkCheckSourceSyscallEpt:
    case lixRkCheckSourceCodeEpt:
        triggerFlags = rkTriggerEptWrite;
        break;
    case lixRkCheckSourceLstarMsr:
        triggerFlags = rkTriggerMsrWrite;
        break;
    case lixRkCheckSourceUnknown:
    default:
        triggerFlags = 0;
        break;
    }

    DWORD valueType = rkAnchorValueQword;
    DWORD hashType  = rkHashTypeUnknown;
    if (NULL != AnchorName && NULL != strstr(AnchorName, "hash"))
    {
        valueType = rkAnchorValueCrc32;
        hashType  = rkHashTypeCrc32;
    }

    QWORD objectGva = 0;
    if (0 == strcmp(AnchorName, "proc_modules_fops_hash"))
    {
        objectGva = gProcModulesFopsGva;
    }
    else if (0 == strcmp(AnchorName, "proc_root_fops_hash"))
    {
        objectGva = gProcRootFopsGva;
    }
    else if (0 == strcmp(AnchorName, "ext4_dir_fops_hash"))
    {
        objectGva = gExt4DirFopsGva;
    }
    else if (0 == strcmp(AnchorName, "proc_net_tcp4_seq_ops_hash"))
    {
        objectGva = gTcp4SeqOpsGva;
    }
    else if (0 == strcmp(AnchorName, "proc_net_tcp6_seq_ops_hash"))
    {
        objectGva = gTcp6SeqOpsGva;
    }
    else if (0 == strcmp(AnchorName, "proc_net_udp_seq_ops_hash"))
    {
        objectGva = gUdpSeqOpsGva;
    }
    else if (0 == strcmp(AnchorName, "proc_net_udp6_seq_ops_hash"))
    {
        objectGva = gUdp6SeqOpsGva;
    }
    else if (0 == strcmp(AnchorName, "sys_call_table_hash"))
    {
        objectGva = gSyscallTableBaseT0;
    }
    else if (0 == strcmp(AnchorName, "init_cred_hash"))
    {
        objectGva = gInitCredGva;
    }

    IntLixRkEvidenceInit(pEvent,
                         rkEvidenceClassAnchor,
                         rkEvidenceValidAnchor,
                         triggerFlags);
    pEvent->Evidence.Anchor.ValueType     = valueType;
    pEvent->Evidence.Anchor.HashType      = hashType;
    pEvent->Evidence.Anchor.HashSize      = 0;
    pEvent->Evidence.Anchor.ObjectGva     = objectGva;
    pEvent->Evidence.Anchor.BaselineValue = OldValue;
    pEvent->Evidence.Anchor.CurrentValue  = NewValue;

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

    if (!gLixRkInlineExecEnabled)
    {
        return INT_STATUS_NOT_NEEDED_HINT;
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
    Anchor->InlineExecHookSetTick = 0;

    //
    // 风暴抑制 (shared trampoline page):
    // 在真实系统中, ftrace/kprobe 等合法机制可能将多个函数前缀同时 patch 到同一个
    // module_alloc trampoline page (例如 0xffffffffc0xxxx000)。EPT EXEC hook 是页粒度的,
    // 只要该页上还存在任意一个 hook, 该页的所有执行都会触发 VMEXIT。若我们在同一页上
    // 安装多个 “1-byte 区域 hook”, 一旦其中某个 hook 被触发并移除, 后续对该地址的执行
    // 仍会因该页上其它 hook 而持续 VMEXIT, 造成 pipe/AF_UNIX/TCP latency 等微基准项的
    // 极端退化。
    //
    // 因此: 当检测到同一 4K 页上存在 >=2 个 inline target 时, 直接放弃对该页的 EXEC 行为跟踪,
    // 并清理该页上已存在的 inline EXEC hooks, 避免长期驻留造成 VMEXIT storm。
    //
    const QWORD targetPage = target & PAGE_MASK;
    DWORD samePageTargets = 0;
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        if (0 == gCodeAnchors[i].InlineTarget)
        {
            continue;
        }

        if ((gCodeAnchors[i].InlineTarget & PAGE_MASK) == targetPage)
        {
            samePageTargets++;
            if (samePageTargets >= 2)
            {
                break;
            }
        }
    }

    if (samePageTargets >= 2)
    {
        LOG("[LIX-RK-BL] InlineHook: %s inline targets share trampoline page 0x%016llx; skip EXEC tracking (target=0x%016llx)\n",
            Anchor->AnchorName, targetPage, target);

        for (DWORD i = 0; i < gCodeAnchorsCount; i++)
        {
            LIX_RK_CODE_ANCHOR_STATE *a = &gCodeAnchors[i];

            if (NULL == a->InlineExecRegion || 0 == a->InlineTarget)
            {
                continue;
            }

            if ((a->InlineTarget & PAGE_MASK) != targetPage)
            {
                continue;
            }

            INTSTATUS removeStatus = IntHookObjectRemoveRegion(&a->InlineExecRegion, 0);
            if (!INT_SUCCESS(removeStatus))
            {
                ERROR("[ERROR] InlineHook: IntHookObjectRemoveRegion failed: 0x%08x\n", removeStatus);
            }
            a->InlineExecRegion = NULL;
            a->InlineExecHookSetTick = 0;
        }

        return INT_STATUS_NOT_NEEDED_HINT;
    }

    //
    // 性能保护: EPT EXEC hook 是页粒度的, 若 target 落在内核 image 内, 同页的其它热路径
    // (pipe/AF_UNIX/TCP latency 往往会命中 vfs_read/pipe_* /unix_stream_* /schedule 等)
    // 将持续触发 VM-exit。大多数 rootkit 的 inline target 位于模块区; 因此这里跳过
    // “落在内核 image 内”的 target，仅保留模块区 target 的 EXEC 追踪。
    //
    if (0 != gGuest.KernelVa && 0 != gGuest.KernelSize &&
        target >= gGuest.KernelVa &&
        target < (gGuest.KernelVa + (QWORD)gGuest.KernelSize))
    {
        LOG("[LIX-RK-BL] InlineHook: %s jump target=0x%016llx is inside kernel image; skip EXEC hook.\n",
            Anchor->AnchorName, target);
        return INT_STATUS_NOT_NEEDED_HINT;
    }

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
    status = IntHookObjectHookRegionEptOpt(
        gLixRkHookObject,
        0,
        target,
        1,                      // 仅 hook 入口 1 字节; EPT 仍为页粒度, 但避免跨页范围扩大
        IG_EPT_HOOK_EXECUTE,
        IntLixRkInlineExecCallback,   // 专用 inline hook EXEC 行为记录回调
        Anchor,
        0,
        LIX_RK_EPT_OPT_FAMILY_INLINE_EXEC,
        LIX_RK_EPT_OPT_MODE_DEFERRED_VERIFY,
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

    Anchor->InlineExecHookSetTick = gGuest.TimerCalls;

    return INT_STATUS_SUCCESS;
}
INTSTATUS
IntLixRkBaselineCaptureT0(
    void
    )
{
    INTSTATUS status = INT_STATUS_SUCCESS;

    // 预先绑定一次运行时锚点, 以便 modules_head / tasklist_head 等指针也能在 T0 导出。
    IntLixRkBaselineEnsureRuntimeAnchors();

    //
    // 1) sys_call_table 表基址 + 内容哈希
    //
    gSyscallTableVarGva = IntKsymFindByName("sys_call_table", NULL);
    if (0 == gSyscallTableVarGva)
    {
        WARNING("[LIX-RK-BL] Could not resolve 'sys_call_table' symbol; skipping this anchor.\n");
    }
    else
    {
        //
        // 在当前支持的 x86_64 Linux 目标上, sys_call_table 以只读数组形式导出, 因此符号值
        // 本身就是表基址。这里直接将其作为 BaseT0, 后续所有哈希与 EPT 写监控均以此为起点。
        //
        gSyscallTableBaseT0    = gSyscallTableVarGva;
        gKernelBaseT0          = gGuest.KernelVa;
        gSyscallTableBaseOff   = gSyscallTableBaseT0 - gGuest.KernelVa;
        gSyscallTableBaseOffValid = TRUE;
        gSyscallTableValid     = TRUE;

        LOG("[LIX-RK-BL] T0 sys_call_table: base 0x%016llx\n", gSyscallTableBaseT0);

        //
        // 对 sys_call_table 前若干字节做 CRC32, 作为内容锚点, 用于检测单个 entry 的 Hook。
        //
        DWORD usedLen = 0;

        status = IntLixRkHashSyscallTableNormalized(gSyscallTableBaseT0,
                                                    &gSyscallTableHashT0,
                                                    &usedLen);
        if (!INT_SUCCESS(status) || 0 == usedLen)
        {
            WARNING("[LIX-RK-BL] Hash sys_call_table (normalized) failed: 0x%08x (len=%u)\n",
                    status, usedLen);
        }
        else
        {
            gSyscallTableHashLast  = gSyscallTableHashT0;
            gSyscallTableHashValid = TRUE;

            LOG("[LIX-RK-BL] T0 sys_call_table hash (normalized): 0x%08x (len=%u)\n",
                gSyscallTableHashT0, usedLen);
        }

        //
        // 事件驱动锚点监控: 可选地为 sys_call_table 表内容设置 EPT WRITE hook。
        // 出于性能考虑, 默认关闭此路径, 仅依赖周期性的哈希对比来检测篡改。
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

        if (NULL != gLixRkHookObject &&
            IntLixRkBaselineIsAnchorMonitorEnabledInternal("sys_call_table_hash") &&
            NULL == gLixRkSyscallTableRegion)
        {
            status = IntHookObjectHookRegionEptOpt(
                gLixRkHookObject,
                0,
                gSyscallTableBaseT0,
                LIX_RK_SYSCALL_BYTES,
                IG_EPT_HOOK_WRITE,
                IntLixRkSyscallEptCallback,
                NULL,
                0,
                LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                LIX_RK_EPT_OPT_MODE_STRICT,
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
                LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkSyscallTableRegion);
            }
        }
#endif // LIX_RK_ENABLE_SYSCALL_EPT_HOOKS
    }

    //
    // 1e) IDT 关键向量锚点: 记录若干高价值中断向量的 handler 入口地址。
    //     这里使用 CPU0 上的 IDT 视图, 在常见 Linux 内核配置下所有 CPU 共享同一
    //     IDT 基址, 因此对其它 CPU 也适用。
    //
    {
        QWORD handler = 0;

        status = IntIdtGetEntry(0, 0x80, &handler);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntIdtGetEntry(cpu=0, vector=0x80) failed: 0x%08x; skipping idt_int80 anchor.\n",
                    status);
        }
        else if (0 != handler)
        {
            gKernelBaseT0         = gKernelBaseT0 ? gKernelBaseT0 : gGuest.KernelVa;
            gIdtInt80HandlerT0    = handler;
            gIdtInt80HandlerOff   = gIdtInt80HandlerT0 - gGuest.KernelVa;
            gIdtInt80HandlerOffValid = TRUE;
            gIdtInt80HandlerValid = TRUE;

            LOG("[LIX-RK-BL] T0 idt_int80: handler @ 0x%016llx\n", gIdtInt80HandlerT0);
        }

        handler = 0;
        status  = IntIdtGetEntry(0, 14, &handler);  // #PF
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntIdtGetEntry(cpu=0, vector=14/#PF) failed: 0x%08x; skipping idt_page_fault anchor.\n",
                    status);
        }
        else if (0 != handler)
        {
            gKernelBaseT0              = gKernelBaseT0 ? gKernelBaseT0 : gGuest.KernelVa;
            gIdtPageFaultHandlerT0     = handler;
            gIdtPageFaultHandlerOff    = gIdtPageFaultHandlerT0 - gGuest.KernelVa;
            gIdtPageFaultHandlerOffValid = TRUE;
            gIdtPageFaultHandlerValid = TRUE;

            LOG("[LIX-RK-BL] T0 idt_page_fault: handler @ 0x%016llx\n", gIdtPageFaultHandlerT0);
        }
    }

    //
    // 1e2) IDT 全表 hash 锚点：对整个 IDT 表做“去 KASLR”归一化 CRC32，用于覆盖所有
    //      vector 的 handler 与 gate 元数据字段变化。
    //
    {
        DWORD hash = 0;
        DWORD usedLen = 0;

        status = IntLixRkHashIdtTableNormalized(0, &hash, &usedLen);
        if (!INT_SUCCESS(status) || 0 == usedLen)
        {
            WARNING("[LIX-RK-BL] Hash IDT table (normalized) failed: 0x%08x (len=%u); skipping idt_table_hash anchor.\n",
                    status, usedLen);
        }
        else
        {
            gIdtTableHashT0    = hash;
            gIdtTableHashLast  = gIdtTableHashT0;
            gIdtTableHashValid = TRUE;

            LOG("[LIX-RK-BL] T0 idt_table_hash (normalized): 0x%08x (len=%u)\n",
                gIdtTableHashT0, usedLen);
        }
    }

    //
    // 1f) GDT 关键描述符锚点: 记录当前 GDT 中内核代码段 (__KERNEL_CS, selector=0x10)
    //     的完整描述符 QWORD, 用于检测 GDT 描述符被 rootkit 篡改的情况, 并在该
    //     描述符所在区域上设置 EPT WRITE hook, 以便实时触发锚点检查。
    //
    {
        QWORD gdtBase = 0;
        WORD  gdtLimit = 0;

        status = IntGdtFindBase(0, &gdtBase, &gdtLimit);
        if (!INT_SUCCESS(status) || 0 == gdtBase)
        {
            WARNING("[LIX-RK-BL] IntGdtFindBase(cpu=0) failed: 0x%08x; skipping gdt_kernel_cs anchor.\n",
                    status);
        }
        else if ((LIX_RK_GDT_KERNEL_CS_SELECTOR + sizeof(QWORD)) > gdtLimit)
        {
            WARNING("[LIX-RK-BL] GDT limit (0x%x) too small for selector 0x%02x; skipping gdt_kernel_cs anchor.\n",
                    gdtLimit, LIX_RK_GDT_KERNEL_CS_SELECTOR);
        }
        else
        {
            QWORD desc = 0;

            status = IntKernVirtMemFetchQword(gdtBase + LIX_RK_GDT_KERNEL_CS_SELECTOR, &desc);
            if (!INT_SUCCESS(status))
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(GDT+0x%02x) failed: 0x%08x; skipping gdt_kernel_cs anchor.\n",
                        LIX_RK_GDT_KERNEL_CS_SELECTOR, status);
            }
            else
            {
                gGdtKernelCsDescT0    = desc;
                gGdtKernelCsDescValid = TRUE;
                gGdtKernelCsDescGva   = gdtBase + LIX_RK_GDT_KERNEL_CS_SELECTOR;

                LOG("[LIX-RK-BL] T0 gdt_kernel_cs: desc@0x%016llx (selector=0x%02x) = 0x%016llx\n",
                    gGdtKernelCsDescGva,
                    LIX_RK_GDT_KERNEL_CS_SELECTOR,
                    gGdtKernelCsDescT0);

                //
                // 为该描述符安装 EPT WRITE hook, 以便在 GDT 描述符被修改时即时触发
                // 一次锚点检查 (配合 DTR 保护 GDTR 本身, 实现双层防护)。
                //
                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (gdt anchors) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("gdt_kernel_cs") &&
                    NULL == gLixRkGdtKernelCsRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gGdtKernelCsDescGva,
                        sizeof(QWORD),
                        IG_EPT_HOOK_WRITE,
                        IntLixRkGdtKernelCsEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkGdtKernelCsRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for gdt_kernel_cs @0x%016llx: 0x%08x\n",
                              gGdtKernelCsDescGva, status);
                        gLixRkGdtKernelCsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on gdt_kernel_cs desc @0x%016llx\n",
                            gGdtKernelCsDescGva);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkGdtKernelCsRegion);
                    }
                }
            }
        }
    }

    //
    // 1g) LSM security_hook_heads 钩子表锚点: 对全局 security_hook_heads 结构前若干
    //     字节做 CRC32, 作为 LSM hook 配置的静态指纹。
    //
    gLsmHookHeadsGva = IntKsymFindByName("security_hook_heads", NULL);
    if (0 == gLsmHookHeadsGva)
    {
        WARNING("[LIX-RK-BL] Could not resolve 'security_hook_heads' symbol; skipping LSM anchor.\n");
    }
    else
    {
        BYTE  buf[LIX_RK_LSM_HEAD_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gLsmHookHeadsGva,
                                    LIX_RK_LSM_HEAD_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(security_hook_heads) failed: 0x%08x (len=%u); "
                    "LSM anchor checks will be limited.\n",
                    status, readLen);
            gLsmHookHeadsGva = 0;
        }
        else
        {
            gLsmHookHeadsHashT0    = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);
            gLsmHookHeadsHashLast  = gLsmHookHeadsHashT0;
            gLsmHookHeadsHashValid = TRUE;

            LOG("[LIX-RK-BL] T0 lsm_hook_heads hash: 0x%08x (len=%u) @ 0x%016llx\n",
                gLsmHookHeadsHashT0, readLen, gLsmHookHeadsGva);

            //
            // 事件驱动监控: 对 security_hook_heads 所在区域设置 EPT WRITE hook。
            // 写入频率极低, 因此可以在 EPT 回调中直接触发一次锚点检查, 及时发现
            // LSM hook 表的异常变更。
            //
            if (NULL == gLixRkHookObject)
            {
                status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (lsm anchors) failed: 0x%08x\n",
                          status);
                    gLixRkHookObject = NULL;
                }
            }

            if (NULL != gLixRkHookObject &&
                IntLixRkBaselineIsAnchorMonitorEnabledInternal("lsm_hook_heads_hash") &&
                NULL == gLixRkLsmHeadsRegion)
            {
                status = IntHookObjectHookRegionEptOpt(
                    gLixRkHookObject,
                    0,
                    gLsmHookHeadsGva,
                    LIX_RK_LSM_HEAD_BYTES,
                    IG_EPT_HOOK_WRITE,
                    IntLixRkLsmEptCallback,
                    NULL,
                    0,
                    LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                    LIX_RK_EPT_OPT_MODE_STRICT,
                    &gLixRkLsmHeadsRegion);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectHookRegion(write) failed for security_hook_heads @0x%016llx: 0x%08x\n",
                          gLsmHookHeadsGva, status);
                    gLixRkLsmHeadsRegion = NULL;
                }
                else
                {
                    LOG("[LIX-RK-BL] EPT write hook set on security_hook_heads @0x%016llx (len=%u)\n",
                        gLsmHookHeadsGva, LIX_RK_LSM_HEAD_BYTES);
                    LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkLsmHeadsRegion);
                }
            }
        }
    }

    //
    // 1h) Netfilter nf_hooks_needed 静态开关矩阵锚点:
    //     对 nf_hooks_needed 符号覆盖范围做 CRC32, 用于捕获“哪些 hook 点被认为需要”的
    //     粗粒度指纹。为了减少噪声, 优先使用符号边界计算实际长度, 并限制在一页内。
    //
    {
        QWORD symEnd = 0;
        gNfHooksNeededGva = IntKsymFindByName("nf_hooks_needed", &symEnd);

        gNfHooksNeededBytes = 0;
        gNfHooksNeededBindTried = FALSE;

        if (0 == gNfHooksNeededGva)
        {
            WARNING("[LIX-RK-BL] Could not resolve 'nf_hooks_needed' symbol; skipping nf_hooks_needed anchor.\n");
        }
        else
        {
            if (0 != symEnd && symEnd > gNfHooksNeededGva)
            {
                QWORD raw = symEnd - gNfHooksNeededGva;
                if (raw > 0 && raw <= LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES)
                {
                    gNfHooksNeededBytes = (DWORD)raw;
                }
            }

            if (0 == gNfHooksNeededBytes)
            {
                gNfHooksNeededBytes = LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES;
            }

            if (0 != gGuest.KernelVa)
            {
                gNfHooksNeededOff      = gNfHooksNeededGva - gGuest.KernelVa;
                gNfHooksNeededOffValid = TRUE;
            }
            gNfHooksNeededAddrValid = TRUE;

            BYTE  buf[LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gNfHooksNeededGva,
                                        gNfHooksNeededBytes,
                                        buf,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead(nf_hooks_needed) failed: 0x%08x (len=%u); "
                        "nf_hooks_needed anchor checks will be limited.\n",
                        status, readLen);
                gNfHooksNeededGva = 0;
                gNfHooksNeededBytes = 0;
            }
            else
            {
                gNfHooksNeededHashT0    = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);
                gNfHooksNeededHashLast  = gNfHooksNeededHashT0;
                gNfHooksNeededHashValid = TRUE;
                gNfHooksNeededWarmupDone = FALSE;

                LOG("[LIX-RK-BL] T0 nf_hooks_needed hash: 0x%08x (len=%u) @ 0x%016llx\n",
                    gNfHooksNeededHashT0, readLen, gNfHooksNeededGva);

                //
                // 事件驱动监控: 对 nf_hooks_needed 所在区域设置 EPT WRITE hook, 在其
                // 被修改时立即触发一次锚点检查。
                //
                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (nf anchors) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("nf_hooks_needed_hash") &&
                    NULL == gLixRkNfHooksNeededRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gNfHooksNeededGva,
                        gNfHooksNeededBytes,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkNfHooksNeededEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkNfHooksNeededRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for nf_hooks_needed @0x%016llx: 0x%08x\n",
                              gNfHooksNeededGva, status);
                        gLixRkNfHooksNeededRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on nf_hooks_needed @0x%016llx (len=%u)\n",
                            gNfHooksNeededGva, gNfHooksNeededBytes);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkNfHooksNeededRegion);
                    }
                }
            }
        }
    }

    //
    // 1i) init_cred 全局 cred 模板锚点: 对完整 struct cred 做 CRC32, 作为 root 凭据的
    //     静态指纹, 并在其所在区域上安装 EPT WRITE hook。
    //
    gInitCredGva = IntKsymFindByName("init_cred", NULL);
    if (0 == gInitCredGva)
    {
        WARNING("[LIX-RK-BL] Could not resolve 'init_cred' symbol; skipping init_cred anchor.\n");
    }
    else
    {
        DWORD credSize = LIX_FIELD(Cred, Sizeof);

        if (0 == credSize || credSize > PAGE_SIZE)
        {
            WARNING("[LIX-RK-BL] Unexpected Cred.Sizeof (%u); skipping init_cred anchor.\n", credSize);
        }
        else
        {
            status = IntLixRkComputeInitCredSemanticHash(gInitCredGva, &gInitCredHashT0);
            if (!INT_SUCCESS(status))
            {
                WARNING("[LIX-RK-BL] Failed to compute init_cred semantic hash: 0x%08x; "
                        "init_cred anchor checks will be limited.\n",
                        status);
                gInitCredGva = 0;
            }
            else
            {
                gInitCredHashLast  = gInitCredHashT0;
                gInitCredHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 init_cred semantic hash: 0x%08x @ 0x%016llx\n",
                    gInitCredHashT0, gInitCredGva);

                //
                // 事件驱动监控: 对 init_cred 所在区域设置 EPT WRITE hook。写入频率极低,
                // 可以在回调中直接触发一次锚点检查。
                //
                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (init_cred anchor) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("init_cred_hash") &&
                    NULL == gLixRkInitCredRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gInitCredGva,
                        credSize,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkInitCredEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkInitCredRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for init_cred @0x%016llx: 0x%08x\n",
                              gInitCredGva, status);
                        gLixRkInitCredRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on init_cred @0x%016llx (len=%u)\n",
                            gInitCredGva, credSize);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkInitCredRegion);
                    }
                }
            }
        }
    }

    //
    // 1j) Netfilter IPv4 / IPv6 / ARP / BRIDGE 链的精细化锚点:
    //     基于 init_net.nf.hooks_*[hooknum] 所指向的 nf_hook_entries 结构, 对每条
    //     链上所有 hook 函数指针做哈希, 作为“真实 Netfilter 内容”的静态指纹。
    //
    if (gGuest.Guest64)
    {
        QWORD initNetGva = IntKsymFindByName("init_net", NULL);
        if (0 == initNetGva)
        {
            WARNING("[LIX-RK-BL] Could not resolve 'init_net' symbol; skipping fine-grained IPv4 Netfilter anchors.\n");
        }
        else
        {
            DWORD offNetNsNf      = LIX_FIELD(Ungrouped, InitNetNfOffset);
            DWORD offHooksIpv4    = LIX_FIELD(Ungrouped, NetnsNfHooksIpv4Offset);
            DWORD offHooksIpv6    = LIX_FIELD(Ungrouped, NetnsNfHooksIpv6Offset);
            DWORD offHooksArp     = LIX_FIELD(Ungrouped, NetnsNfHooksArpOffset);
            DWORD offHooksBridge  = LIX_FIELD(Ungrouped, NetnsNfHooksBridgeOffset);

            if (0 == offNetNsNf)
            {
                WARNING("[LIX-RK-BL] Missing InitNetNfOffset from CAMI; "
                        "skipping fine-grained Netfilter anchors.\n");
            }
            else
            {
                QWORD netnsNfGva       = initNetGva + offNetNsNf;
                const DWORD ptrSize     = sizeof(QWORD);  // 仅支持 64 位 Linux

                if (0 != offHooksIpv4)
                {
                    QWORD hooksIpv4ArrayGva = netnsNfGva + offHooksIpv4;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv4Chains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfIpv4Chains[i];

                        QWORD ptrGva = hooksIpv4ArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        INTSTATUS status2 = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_ipv4[%u]) failed: 0x%08x\n",
                                    chain->HookIndex, status2);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;
                        chain->EntriesGvaT0  = entriesGva;

                        DWORD hash = 0;
                        status2 = IntLixRkHashNfHookEntriesChain(entriesGva, &hash);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in T0 capture: 0x%08x\n",
                                    chain->AnchorName, status2);
                            continue;
                        }

                        chain->HashT0   = hash;
                        chain->HashLast = hash;
                        chain->Valid    = TRUE;

                        LOG("[LIX-RK-BL] T0 %s: entries@0x%016llx hash=0x%08x\n",
                            chain->AnchorName, entriesGva, hash);
                    }
                }

                if (0 != offHooksIpv6)
                {
                    QWORD hooksIpv6ArrayGva = netnsNfGva + offHooksIpv6;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv6Chains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfIpv6Chains[i];

                        QWORD ptrGva = hooksIpv6ArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        INTSTATUS status2 = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_ipv6[%u]) failed: 0x%08x\n",
                                    chain->HookIndex, status2);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;
                        chain->EntriesGvaT0  = entriesGva;

                        DWORD hash = 0;
                        status2 = IntLixRkHashNfHookEntriesChain(entriesGva, &hash);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in T0 capture: 0x%08x\n",
                                    chain->AnchorName, status2);
                            continue;
                        }

                        chain->HashT0   = hash;
                        chain->HashLast = hash;
                        chain->Valid    = TRUE;

                        LOG("[LIX-RK-BL] T0 %s: entries@0x%016llx hash=0x%08x\n",
                            chain->AnchorName, entriesGva, hash);
                    }
                }

                if (0 != offHooksArp)
                {
                    QWORD hooksArpArrayGva = netnsNfGva + offHooksArp;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfArpChains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfArpChains[i];

                        QWORD ptrGva = hooksArpArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        INTSTATUS status2 = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_arp[%u]) failed: 0x%08x\n",
                                    chain->HookIndex, status2);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;
                        chain->EntriesGvaT0  = entriesGva;

                        DWORD hash = 0;
                        status2 = IntLixRkHashNfHookEntriesChain(entriesGva, &hash);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in T0 capture: 0x%08x\n",
                                    chain->AnchorName, status2);
                            continue;
                        }

                        chain->HashT0   = hash;
                        chain->HashLast = hash;
                        chain->Valid    = TRUE;

                        LOG("[LIX-RK-BL] T0 %s: entries@0x%016llx hash=0x%08x\n",
                            chain->AnchorName, entriesGva, hash);
                    }
                }

                if (0 != offHooksBridge)
                {
                    QWORD hooksBridgeArrayGva = netnsNfGva + offHooksBridge;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfBridgeChains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfBridgeChains[i];

                        QWORD ptrGva = hooksBridgeArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        INTSTATUS status2 = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_bridge[%u]) failed: 0x%08x\n",
                                    chain->HookIndex, status2);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;
                        chain->EntriesGvaT0  = entriesGva;

                        DWORD hash = 0;
                        status2 = IntLixRkHashNfHookEntriesChain(entriesGva, &hash);
                        if (!INT_SUCCESS(status2))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in T0 capture: 0x%08x\n",
                                    chain->AnchorName, status2);
                            continue;
                        }

                        chain->HashT0   = hash;
                        chain->HashLast = hash;
                        chain->Valid    = TRUE;

                        LOG("[LIX-RK-BL] T0 %s: entries@0x%016llx hash=0x%08x\n",
                            chain->AnchorName, entriesGva, hash);
                    }
                }
            }
        }
    }

    //
    // 1k) /proc 和 /proc/net 关键 ops/seq_ops 静态锚点:
    //     基于 CAMI 导出的相对偏移 (相对于 _stext), 使用 gGuest.KernelVa 计算出
    //     各个 struct seq_operations / file_operations 的 GVA, 对其前若干函数指针
    //     做 CRC32, 并在对应区域上设置 EPT WRITE hook。
    //
    if (0 != gGuest.KernelVa)
    {
        //
        // /proc/modules: static const struct file_operations proc_modules_operations;
        //
        DWORD offProcModulesFops = LIX_FIELD(Ungrouped, ProcModulesFopsOffset);
        if (0 != offProcModulesFops)
        {
            gProcModulesFopsGva = gGuest.KernelVa + offProcModulesFops;

            BYTE  buf[LIX_RK_FOPS_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gProcModulesFopsGva,
                                        LIX_RK_FOPS_BYTES,
                                        buf,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead(proc_modules_operations) failed: 0x%08x (len=%u);\n",
                        status, readLen);
                gProcModulesFopsGva = 0;
            }
            else
            {
                gProcModulesFopsHashT0    = IntLixRkCrc32ComputeNormalizedFileOperations(buf, readLen);
                gProcModulesFopsHashLast  = gProcModulesFopsHashT0;
                gProcModulesFopsHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 proc_modules_fops hash: 0x%08x (len=%u) @ 0x%016llx\n",
                    gProcModulesFopsHashT0, readLen, gProcModulesFopsGva);

                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (proc_modules_fops) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_modules_fops_hash") &&
                    NULL == gLixRkProcModulesFopsRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gProcModulesFopsGva,
                        LIX_RK_FOPS_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkInitCredEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkProcModulesFopsRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for proc_modules_operations @0x%016llx: 0x%08x\n",
                              gProcModulesFopsGva, status);
                        gLixRkProcModulesFopsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on proc_modules_operations @0x%016llx (len=%u)\n",
                            gProcModulesFopsGva, LIX_RK_FOPS_BYTES);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkProcModulesFopsRegion);
                    }
                }
            }
        }

        //
        // /proc 根目录: static const struct file_operations proc_root_operations;
        //
        DWORD offProcRootFops = LIX_FIELD(Ungrouped, ProcRootFopsOffset);
        if (0 != offProcRootFops)
        {
            gProcRootFopsGva = gGuest.KernelVa + offProcRootFops;

            BYTE  buf[LIX_RK_FOPS_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gProcRootFopsGva,
                                        LIX_RK_FOPS_BYTES,
                                        buf,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead(proc_root_operations) failed: 0x%08x (len=%u);\n",
                        status, readLen);
                gProcRootFopsGva = 0;
            }
            else
            {
                gProcRootFopsHashT0    = IntLixRkCrc32ComputeNormalizedFileOperations(buf, readLen);
                gProcRootFopsHashLast  = gProcRootFopsHashT0;
                gProcRootFopsHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 proc_root_fops hash: 0x%08x (len=%u) @ 0x%016llx\n",
                    gProcRootFopsHashT0, readLen, gProcRootFopsGva);

                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (proc_root_fops) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_root_fops_hash") &&
                    NULL == gLixRkProcRootFopsRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gProcRootFopsGva,
                        LIX_RK_FOPS_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkInitCredEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkProcRootFopsRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for proc_root_operations @0x%016llx: 0x%08x\n",
                              gProcRootFopsGva, status);
                        gLixRkProcRootFopsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on proc_root_operations @0x%016llx (len=%u)\n",
                            gProcRootFopsGva, LIX_RK_FOPS_BYTES);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkProcRootFopsRegion);
                    }
                }
            }
        }

        //
        // /proc/net/tcp: static const struct seq_operations tcp4_seq_ops;
        //
        DWORD offTcp4SeqOps = LIX_FIELD(Ungrouped, Tcp4SeqOpsOffset);
        if (0 != offTcp4SeqOps)
        {
            gTcp4SeqOpsGva = gGuest.KernelVa + offTcp4SeqOps;

            BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gTcp4SeqOpsGva,
                                        LIX_RK_SEQ_OPS_BYTES,
                                        buf,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead(tcp4_seq_ops) failed: 0x%08x (len=%u);\n",
                        status, readLen);
                gTcp4SeqOpsGva = 0;
            }
            else
            {
                gTcp4SeqOpsHashT0   = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);
                gTcp4SeqOpsHashLast = gTcp4SeqOpsHashT0;
                gTcp4SeqOpsHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 proc_net_tcp_seq_ops hash: 0x%08x (len=%u) @ 0x%016llx\n",
                    gTcp4SeqOpsHashT0, readLen, gTcp4SeqOpsGva);

                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (tcp4_seq_ops) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_tcp4_seq_ops_hash") &&
                    NULL == gLixRkTcp4SeqOpsRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gTcp4SeqOpsGva,
                        LIX_RK_SEQ_OPS_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkInitCredEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkTcp4SeqOpsRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for tcp4_seq_ops @0x%016llx: 0x%08x\n",
                              gTcp4SeqOpsGva, status);
                        gLixRkTcp4SeqOpsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on tcp4_seq_ops @0x%016llx (len=%u)\n",
                            gTcp4SeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkTcp4SeqOpsRegion);
                    }
                }
            }
        }

        //
        // /proc/net/tcp6: static const struct seq_operations tcp6_seq_ops;
        //
        DWORD offTcp6SeqOps = LIX_FIELD(Ungrouped, Tcp6SeqOpsOffset);
        if (0 != offTcp6SeqOps)
        {
            gTcp6SeqOpsGva = gGuest.KernelVa + offTcp6SeqOps;

            BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gTcp6SeqOpsGva,
                                        LIX_RK_SEQ_OPS_BYTES,
                                        buf,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead(tcp6_seq_ops) failed: 0x%08x (len=%u);\n",
                        status, readLen);
                gTcp6SeqOpsGva = 0;
            }
            else
            {
                gTcp6SeqOpsHashT0    = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);
                gTcp6SeqOpsHashLast  = gTcp6SeqOpsHashT0;
                gTcp6SeqOpsHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 proc_net_tcp6_seq_ops hash: 0x%08x (len=%u) @ 0x%016llx\n",
                    gTcp6SeqOpsHashT0, readLen, gTcp6SeqOpsGva);

                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (tcp6_seq_ops) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_tcp6_seq_ops_hash") &&
                    NULL == gLixRkTcp6SeqOpsRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gTcp6SeqOpsGva,
                        LIX_RK_SEQ_OPS_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkInitCredEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkTcp6SeqOpsRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for tcp6_seq_ops @0x%016llx: 0x%08x\n",
                              gTcp6SeqOpsGva, status);
                        gLixRkTcp6SeqOpsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on tcp6_seq_ops @0x%016llx (len=%u)\n",
                            gTcp6SeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkTcp6SeqOpsRegion);
                    }
                }
            }
        }

        //
        // /proc/net/udp: const struct seq_operations udp_seq_ops;
        //
        DWORD offUdpSeqOps = LIX_FIELD(Ungrouped, UdpSeqOpsOffset);
        if (0 != offUdpSeqOps)
        {
            gUdpSeqOpsGva = gGuest.KernelVa + offUdpSeqOps;

            BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gUdpSeqOpsGva,
                                        LIX_RK_SEQ_OPS_BYTES,
                                        buf,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead(udp_seq_ops) failed: 0x%08x (len=%u);\n",
                        status, readLen);
                gUdpSeqOpsGva = 0;
            }
            else
            {
                gUdpSeqOpsHashT0    = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);
                gUdpSeqOpsHashLast  = gUdpSeqOpsHashT0;
                gUdpSeqOpsHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 proc_net_udp_seq_ops hash: 0x%08x (len=%u) @ 0x%016llx\n",
                    gUdpSeqOpsHashT0, readLen, gUdpSeqOpsGva);

                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (udp_seq_ops) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_udp_seq_ops_hash") &&
                    NULL == gLixRkUdpSeqOpsRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gUdpSeqOpsGva,
                        LIX_RK_SEQ_OPS_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkInitCredEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkUdpSeqOpsRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for udp_seq_ops @0x%016llx: 0x%08x\n",
                              gUdpSeqOpsGva, status);
                        gLixRkUdpSeqOpsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on udp_seq_ops @0x%016llx (len=%u)\n",
                            gUdpSeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkUdpSeqOpsRegion);
                    }
                }
            }
        }

        //
        // /proc/net/udp6: const struct seq_operations udp6_seq_ops;
        //
        DWORD offUdp6SeqOps = LIX_FIELD(Ungrouped, Udp6SeqOpsOffset);
        if (0 != offUdp6SeqOps)
        {
            gUdp6SeqOpsGva = gGuest.KernelVa + offUdp6SeqOps;

            BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
            DWORD readLen = 0;

            status = IntKernVirtMemRead(gUdp6SeqOpsGva,
                                        LIX_RK_SEQ_OPS_BYTES,
                                        buf,
                                        &readLen);
            if (!INT_SUCCESS(status) || 0 == readLen)
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemRead(udp6_seq_ops) failed: 0x%08x (len=%u);\n",
                        status, readLen);
                gUdp6SeqOpsGva = 0;
            }
            else
            {
                gUdp6SeqOpsHashT0    = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);
                gUdp6SeqOpsHashLast  = gUdp6SeqOpsHashT0;
                gUdp6SeqOpsHashValid = TRUE;

                LOG("[LIX-RK-BL] T0 proc_net_udp6_seq_ops hash: 0x%08x (len=%u) @ 0x%016llx\n",
                    gUdp6SeqOpsHashT0, readLen, gUdp6SeqOpsGva);

                if (NULL == gLixRkHookObject)
                {
                    status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (udp6_seq_ops) failed: 0x%08x\n",
                              status);
                        gLixRkHookObject = NULL;
                    }
                }

                if (NULL != gLixRkHookObject &&
                    IntLixRkBaselineIsAnchorMonitorEnabledInternal("proc_net_udp6_seq_ops_hash") &&
                    NULL == gLixRkUdp6SeqOpsRegion)
                {
                    status = IntHookObjectHookRegionEptOpt(
                        gLixRkHookObject,
                        0,
                        gUdp6SeqOpsGva,
                        LIX_RK_SEQ_OPS_BYTES,
                        IG_EPT_HOOK_WRITE,
                        IntLixRkInitCredEptCallback,
                        NULL,
                        0,
                        LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                        LIX_RK_EPT_OPT_MODE_STRICT,
                        &gLixRkUdp6SeqOpsRegion);
                    if (!INT_SUCCESS(status))
                    {
                        ERROR("[ERROR] IntHookObjectHookRegion(write) failed for udp6_seq_ops @0x%016llx: 0x%08x\n",
                              gUdp6SeqOpsGva, status);
                        gLixRkUdp6SeqOpsRegion = NULL;
                    }
                    else
                    {
                        LOG("[LIX-RK-BL] EPT write hook set on udp6_seq_ops @0x%016llx (len=%u)\n",
                            gUdp6SeqOpsGva, LIX_RK_SEQ_OPS_BYTES);
                        LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkUdp6SeqOpsRegion);
                    }
                }
            }
        }
    }

    //
    // 1k2) ext4_dir_operations fops 静态锚点: 监控 ext4 目录 file_operations 中的关键
    //      回调指针是否被篡改 (例如 iterate_shared/iterate 指向被替换)。
    //
    gExt4DirFopsGva = IntKsymFindByName("ext4_dir_operations", NULL);
    if (0 == gExt4DirFopsGva)
    {
        WARNING("[LIX-RK-BL] Could not resolve 'ext4_dir_operations' symbol; skipping ext4_dir_fops_hash anchor.\n");
    }
    else
    {
        BYTE  buf[LIX_RK_FOPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gExt4DirFopsGva,
                                    LIX_RK_FOPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(ext4_dir_operations) failed: 0x%08x (len=%u);\n",
                    status, readLen);
            gExt4DirFopsGva = 0;
        }
        else
        {
            gExt4DirFopsHashT0    = IntLixRkCrc32ComputeNormalizedFileOperations(buf, readLen);
            gExt4DirFopsHashLast  = gExt4DirFopsHashT0;
            gExt4DirFopsHashValid = TRUE;

            LOG("[LIX-RK-BL] T0 ext4_dir_fops hash: 0x%08x (len=%u) @ 0x%016llx\n",
                gExt4DirFopsHashT0, readLen, gExt4DirFopsGva);

            if (NULL == gLixRkHookObject)
            {
                status = IntHookObjectCreate(introObjectTypeInternal, 0, (void **)&gLixRkHookObject);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectCreate for LixRkHookObject (ext4_dir_fops) failed: 0x%08x\n",
                          status);
                    gLixRkHookObject = NULL;
                }
            }

            if (NULL != gLixRkHookObject &&
                IntLixRkBaselineIsAnchorMonitorEnabledInternal("ext4_dir_fops_hash") &&
                NULL == gLixRkExt4DirFopsRegion)
            {
                status = IntHookObjectHookRegionEptOpt(
                    gLixRkHookObject,
                    0,
                    gExt4DirFopsGva,
                    LIX_RK_FOPS_BYTES,
                    IG_EPT_HOOK_WRITE,
                    IntLixRkInitCredEptCallback,
                    NULL,
                    0,
                    LIX_RK_EPT_OPT_FAMILY_STATIC_WRITE_ANCHORS,
                    LIX_RK_EPT_OPT_MODE_STRICT,
                    &gLixRkExt4DirFopsRegion);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectHookRegion(write) failed for ext4_dir_operations @0x%016llx: 0x%08x\n",
                          gExt4DirFopsGva, status);
                    gLixRkExt4DirFopsRegion = NULL;
                }
                else
                {
                    LOG("[LIX-RK-BL] EPT write hook set on ext4_dir_operations @0x%016llx (len=%u)\n",
                        gExt4DirFopsGva, LIX_RK_FOPS_BYTES);
                    LIX_RK_REGISTER_STATIC_WRITE_REGION(gLixRkExt4DirFopsRegion);
                }
            }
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
    //     为了让 T0 始终代表“detour 之前的 clean 代码”, 这里优先使用 memcloak 的
    //     IntMemClkHashRegion 来获得被我们 detour 前的前缀视图 (OriginalData), 从而
    //     避免把自家 detour 的 jmp 前缀写进 T0。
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

        //
        // 符号解析成功且基本可读, 标记为“候选有效锚点”。后续 clean‑hash 计算若失败,
        // 会在 1e 中再次将 Valid 置回 FALSE。
        //
        anchor->Valid = TRUE;
    }

    //
    // 1e) 在解析出所有函数入口 GVA 之后, 为每个有效锚点计算“clean 前缀哈希”。
    //     这样可以确保:
    //      - 若函数已被 introcore detour, T0 中存的是 detour 前的原始前缀;
    //      - 若函数未被 detour, 则等价于直接对当前代码前缀做 CRC32。
    //
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *anchor = &gCodeAnchors[i];

        if (!anchor->Valid || 0 == anchor->FuncGva)
        {
            continue;
        }

        DWORD hash = 0;
        DWORD usedLen = 0;

        status = IntLixRkComputeCleanPrologueHash(anchor->FuncGva, &hash, &usedLen);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] Failed to compute clean prologue hash for '%s' ('%s') @0x%016llx: 0x%08x\n",
                    anchor->KsymName, anchor->AnchorName, anchor->FuncGva, status);
            anchor->Valid = FALSE;
            continue;
        }

        anchor->HashT0   = hash;
        anchor->HashLast = anchor->HashT0;
        anchor->Valid    = TRUE;

        LOG("[LIX-RK-BL] T0 %s ('%s'): func@0x%016llx clean-hash=0x%08x (len=%u)\n",
            anchor->AnchorName, anchor->KsymName,
            anchor->FuncGva, anchor->HashT0, usedLen);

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
        gKernelBaseT0  = gGuest.KernelVa;
        gMsrLstarT0    = lstar;
        gMsrLstarOff   = gMsrLstarT0 - gGuest.KernelVa;
        gMsrLstarOffValid = TRUE;
        gMsrLstarValid = TRUE;
        LOG("[LIX-RK-BL] T0 IA32_LSTAR: 0x%016llx\n", gMsrLstarT0);
    }

    // 捕获成功后自动启用静态锚点检测（周期 + EPT/MSR 触发）。
    IntLixRkBaselineSetEnabled(TRUE);

    // 默认启用 inline‑hook EXEC 行为跟踪功能; 若有性能顾虑, 可通过
    // !rk_inline_exec_disable 在运行期显式关闭。
    IntLixRkBaselineSetInlineExecEnabled(TRUE);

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

    // Kernel 基址未就绪时跳过本轮检查，等待后续周期再检测，避免误报。
    if (0 == gGuest.KernelVa)
    {
        return INT_STATUS_NOT_READY;
    }

    //
    // 确保运行时锚点 (modules_head / tasklist_head 等) 在 guest 初始化完成后
    // 至少绑定一次符号/GVA。这样无论是通过 CaptureT0 还是通过 T0 文件加载,
    // 后续检查逻辑看到的都是统一的内部视图。
    //
    IntLixRkBaselineEnsureRuntimeAnchors();

    //
    // sys_call_table anchor: 表内容哈希
    //
    if (gSyscallTableValid && gSyscallTableBaseOffValid && gSyscallTableHashValid)
    {
        if (0 == gKernelBaseT0)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }

        const QWORD tableBase = gGuest.KernelVa + gSyscallTableBaseOff;

        DWORD currentHash = 0;
        DWORD usedLen     = 0;

        status = IntLixRkHashSyscallTableNormalized(tableBase,
                                                    &currentHash,
                                                    &usedLen);
        if (!INT_SUCCESS(status) || 0 == usedLen)
        {
            WARNING("[LIX-RK-BL] Hash sys_call_table (normalized) failed in check: 0x%08x (len=%u)\n",
                    status, usedLen);
        }
        else
        {
            //
            // 与基线 (T0) 比对: 只有偏离 T0 才告警；当值恢复为基线时不再告警。
            // 为避免刷屏，仅在“新值 != 上次观测值”时发送一次。
            //
            if (currentHash == gSyscallTableHashT0)
            {
                gSyscallTableHashLast = currentHash;
            }
            else if (currentHash != gSyscallTableHashLast)
            {
                IntLixRkBaselineSendAnchorAlert("sys_call_table_hash",
                                                gSyscallTableHashT0,
                                                currentHash);
                gSyscallTableHashLast = currentHash;
            }
        }
    }

#if LIX_RK_ENABLE_MODULES_HEAD_ANCHOR
    //
    // modules 链表头锚点: 监控 "modules" list_head 的 next 指针是否被篡改。
    // 注意: 在合法模块加载/卸载场景下 modules.next 也会变化, 因此该锚点默认关闭,
    // 模块隐藏检测推荐优先依赖 CV‑4 cross‑view。
    //
    if (gModulesHeadValid && 0 != gModulesListHeadGva)
    {
        QWORD currentHead = 0;

        status = IntKernVirtMemFetchQword(gModulesListHeadGva, &currentHead);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(modules) failed in check: 0x%08x\n", status);
        }
        else
        {
            if (0 == gKernelBaseT0)
            {
                gKernelBaseT0 = gGuest.KernelVa;
            }
            if (!gModulesHeadOffValid && 0 != gModulesHeadT0)
            {
                gModulesHeadOff      = gModulesHeadT0 - gGuest.KernelVa;
                gModulesHeadOffValid = TRUE;
            }

            const QWORD expectedHead = gGuest.KernelVa + gModulesHeadOff;

            if (currentHead != expectedHead)
            {
                IntLixRkBaselineSendAnchorAlert("modules_head",
                                                expectedHead,
                                                currentHead);
            }
        }
    }
#endif

#if LIX_RK_ENABLE_TASKLIST_HEAD_ANCHOR
    //
    // 进程链表头锚点: init_task.tasks.next 指针。
    // 默认关闭，防止合法进程插入/重启带来的噪声; CV‑1 cross‑view 是推荐检测方式。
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
        else
        {
            if (0 == gKernelBaseT0)
            {
                gKernelBaseT0 = gGuest.KernelVa;
            }
            if (!gTasklistHeadOffValid && 0 != gTasklistHeadT0)
            {
                gTasklistHeadOff = gTasklistHeadT0 - gGuest.KernelVa;
                gTasklistHeadOffValid = TRUE;
            }

            const QWORD expectedHead = gGuest.KernelVa + gTasklistHeadOff;

            if (currentHead != expectedHead)
            {
                IntLixRkBaselineSendAnchorAlert("tasklist_head",
                                                expectedHead,
                                                currentHead);
            }
        }
    }
#endif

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
        else
        {
            if (0 == gKernelBaseT0)
            {
                gKernelBaseT0 = gGuest.KernelVa;
            }
            if (!gMsrLstarOffValid && 0 != gMsrLstarT0)
            {
                gMsrLstarOff = gMsrLstarT0 - gGuest.KernelVa;
                gMsrLstarOffValid = TRUE;
            }

            const QWORD expectedLstar = gGuest.KernelVa + gMsrLstarOff;

            if (lstar != expectedLstar)
            {
                IntLixRkBaselineSendAnchorAlert("IA32_LSTAR", expectedLstar, lstar);
            }
        }
    }

    //
    // IDT 关键向量锚点: 监控若干高价值异常/系统调用入口是否被重定向。
    //
    if (gIdtInt80HandlerValid)
    {
        QWORD handler = 0;

        status = IntIdtGetEntry(0, 0x80, &handler);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntIdtGetEntry(cpu=0, vector=0x80) failed in check: 0x%08x\n", status);
        }
        else
        {
            if (0 == gKernelBaseT0)
            {
                gKernelBaseT0 = gGuest.KernelVa;
            }
            if (!gIdtInt80HandlerOffValid && 0 != gIdtInt80HandlerT0)
            {
                gIdtInt80HandlerOff = gIdtInt80HandlerT0 - gGuest.KernelVa;
                gIdtInt80HandlerOffValid = TRUE;
            }

            const QWORD expectedHandler = gGuest.KernelVa + gIdtInt80HandlerOff;

            if (handler != expectedHandler)
            {
                IntLixRkBaselineSendAnchorAlert("idt_int80",
                                                expectedHandler,
                                                handler);
            }
        }
    }

    if (gIdtPageFaultHandlerValid)
    {
        QWORD handler = 0;

        status = IntIdtGetEntry(0, 14, &handler);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] IntIdtGetEntry(cpu=0, vector=14/#PF) failed in check: 0x%08x\n", status);
        }
        else
        {
            if (0 == gKernelBaseT0)
            {
                gKernelBaseT0 = gGuest.KernelVa;
            }
            if (!gIdtPageFaultHandlerOffValid && 0 != gIdtPageFaultHandlerT0)
            {
                gIdtPageFaultHandlerOff = gIdtPageFaultHandlerT0 - gGuest.KernelVa;
                gIdtPageFaultHandlerOffValid = TRUE;
            }

            const QWORD expectedHandler = gGuest.KernelVa + gIdtPageFaultHandlerOff;

            if (handler != expectedHandler)
            {
                IntLixRkBaselineSendAnchorAlert("idt_page_fault",
                                                expectedHandler,
                                                handler);
            }
        }
    }

    //
    // IDT 全表 hash 锚点: 覆盖所有 vector 的 handler + gate 元数据字段变化。
    //
    if (gIdtTableHashValid)
    {
        DWORD currentHash = 0;
        DWORD usedLen     = 0;

        status = IntLixRkHashIdtTableNormalized(0, &currentHash, &usedLen);
        if (!INT_SUCCESS(status) || 0 == usedLen)
        {
            WARNING("[LIX-RK-BL] Hash IDT table (normalized) failed in check: 0x%08x (len=%u)\n",
                    status, usedLen);
        }
        else
        {
            if (currentHash == gIdtTableHashT0)
            {
                gIdtTableHashLast = currentHash;
            }
            else if (currentHash != gIdtTableHashLast)
            {
                IntLixRkBaselineSendAnchorAlert("idt_table_hash",
                                                gIdtTableHashT0,
                                                currentHash);
                gIdtTableHashLast = currentHash;
            }
        }
    }

    //
    // LSM security_hook_heads 钩子表锚点: 监控 LSM 回调链表头集合是否发生变化。
    //
    if (gLsmHookHeadsHashValid && 0 != gLsmHookHeadsGva)
    {
        BYTE  buf[LIX_RK_LSM_HEAD_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gLsmHookHeadsGva,
                                    LIX_RK_LSM_HEAD_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(security_hook_heads) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);

            if (currentHash != gLsmHookHeadsHashLast)
            {
                // 仅在与最近一次观测不同、且偏离 T0 时上报 anchor_tamper。
                if (0 != gLsmHookHeadsHashT0 && currentHash != gLsmHookHeadsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("lsm_hook_heads_hash",
                                                    gLsmHookHeadsHashT0,
                                                    currentHash);
                }

                gLsmHookHeadsHashLast = currentHash;
            }
        }
    }

    //
    // Netfilter nf_hooks_needed 静态开关矩阵锚点: 监控该 static_key 矩阵所在页面的
    // 整体哈希是否发生变化, 作为“有哪些 Netfilter hook 存在”的粗粒度指纹。
    //
    if (gNfHooksNeededHashValid && 0 != gNfHooksNeededGva)
    {
        DWORD nfLen = gNfHooksNeededBytes;
        BYTE  buf[LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gNfHooksNeededGva,
                                    (0 != nfLen && nfLen <= LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES) ?
                                        nfLen : LIX_RK_NF_HOOKS_NEEDED_MAX_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(nf_hooks_needed) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);

            if (currentHash != gNfHooksNeededHashLast)
            {
                // 容忍一次“晚初始化”导致的合法变化：如果尚未完成 warmup，则将当前值作为新基线。
                if (!gNfHooksNeededWarmupDone)
                {
                    LOG("[LIX-RK-BL] nf_hooks_needed warmup: baseline hash 0x%08x -> 0x%08x (len=%u)\n",
                        gNfHooksNeededHashT0, currentHash, readLen);
                    gNfHooksNeededHashT0    = currentHash;
                    gNfHooksNeededWarmupDone = TRUE;
                }
                else if (0 != gNfHooksNeededHashT0 && currentHash != gNfHooksNeededHashT0)
                {
                    //
                    // nf_hooks_needed 会随合法 hook 变动。为了在测试/评估时更清晰地体现
                    // “静态锚点链路已触发”，这里发送一个 anchor_tamper 事件（低语义强度，
                    // 由 daemon 侧行为基线/信任体系进一步降级/聚合），同时保留日志提示。
                    //
                    IntLixRkBaselineSendAnchorAlert("nf_hooks_needed_hash",
                                                    gNfHooksNeededHashT0,
                                                    currentHash);
                    LOG("[LIX-RK-BL] nf_hooks_needed hash changed (anchor): 0x%08x -> 0x%08x (len=%u)\n",
                        gNfHooksNeededHashT0, currentHash, readLen);
                }

                gNfHooksNeededHashLast = currentHash;
            }
        }
    }

    //
    // init_cred 全局 cred 模板锚点: 监控 struct cred 模板内容是否被篡改。
    //
    if (gInitCredHashValid && 0 != gInitCredGva)
    {
        DWORD currentHash = 0;

        status = IntLixRkComputeInitCredSemanticHash(gInitCredGva, &currentHash);
        if (!INT_SUCCESS(status))
        {
            WARNING("[LIX-RK-BL] Compute init_cred semantic hash failed in check: 0x%08x\n", status);
        }
        else if (currentHash != gInitCredHashLast)
        {
            if (0 != gInitCredHashT0 && currentHash != gInitCredHashT0)
            {
                IntLixRkBaselineSendAnchorAlert("init_cred_hash",
                                                gInitCredHashT0,
                                                currentHash);
            }

            gInitCredHashLast = currentHash;
        }
    }

    //
    // /proc/modules fops 锚点: 监控 proc_modules_operations 前若干函数指针是否被修改。
    //
    if (gProcModulesFopsHashValid && 0 != gProcModulesFopsGva)
    {
        BYTE  buf[LIX_RK_FOPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gProcModulesFopsGva,
                                    LIX_RK_FOPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(proc_modules_operations) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedFileOperations(buf, readLen);

            if (currentHash != gProcModulesFopsHashLast)
            {
                if (0 != gProcModulesFopsHashT0 && currentHash != gProcModulesFopsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("proc_modules_fops_hash",
                                                    gProcModulesFopsHashT0,
                                                    currentHash);
                }

                gProcModulesFopsHashLast = currentHash;
            }
        }
    }

    //
    // /proc 根目录 fops 锚点: 监控 proc_root_operations 前若干函数指针是否被修改。
    //
    if (gProcRootFopsHashValid && 0 != gProcRootFopsGva)
    {
        BYTE  buf[LIX_RK_FOPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gProcRootFopsGva,
                                    LIX_RK_FOPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(proc_root_operations) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedFileOperations(buf, readLen);

            if (currentHash != gProcRootFopsHashLast)
            {
                if (0 != gProcRootFopsHashT0 && currentHash != gProcRootFopsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("proc_root_fops_hash",
                                                    gProcRootFopsHashT0,
                                                    currentHash);
                }

                gProcRootFopsHashLast = currentHash;
            }
        }
    }

    //
    // ext4_dir_operations fops 锚点: 监控 ext4_dir_operations 前若干函数指针是否被修改。
    //
    if (gExt4DirFopsHashValid && 0 != gExt4DirFopsGva)
    {
        BYTE  buf[LIX_RK_FOPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gExt4DirFopsGva,
                                    LIX_RK_FOPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(ext4_dir_operations) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedFileOperations(buf, readLen);

            if (currentHash != gExt4DirFopsHashLast)
            {
                if (0 != gExt4DirFopsHashT0 && currentHash != gExt4DirFopsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("ext4_dir_fops_hash",
                                                    gExt4DirFopsHashT0,
                                                    currentHash);
                }

                gExt4DirFopsHashLast = currentHash;
            }
        }
    }

    //
    // /proc/net/tcp / tcp6 / udp / udp6 的 seq_ops 锚点。
    //
    if (gTcp4SeqOpsHashValid && 0 != gTcp4SeqOpsGva)
    {
        BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gTcp4SeqOpsGva,
                                    LIX_RK_SEQ_OPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(tcp4_seq_ops) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);

            if (currentHash != gTcp4SeqOpsHashLast)
            {
                if (0 != gTcp4SeqOpsHashT0 && currentHash != gTcp4SeqOpsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("proc_net_tcp4_seq_ops_hash",
                                                    gTcp4SeqOpsHashT0,
                                                    currentHash);
                }

                gTcp4SeqOpsHashLast = currentHash;
            }
        }
    }

    if (gTcp6SeqOpsHashValid && 0 != gTcp6SeqOpsGva)
    {
        BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gTcp6SeqOpsGva,
                                    LIX_RK_SEQ_OPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(tcp6_seq_ops) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);

            if (currentHash != gTcp6SeqOpsHashLast)
            {
                if (0 != gTcp6SeqOpsHashT0 && currentHash != gTcp6SeqOpsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("proc_net_tcp6_seq_ops_hash",
                                                    gTcp6SeqOpsHashT0,
                                                    currentHash);
                }

                gTcp6SeqOpsHashLast = currentHash;
            }
        }
    }

    if (gUdpSeqOpsHashValid && 0 != gUdpSeqOpsGva)
    {
        BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gUdpSeqOpsGva,
                                    LIX_RK_SEQ_OPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(udp_seq_ops) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);

            if (currentHash != gUdpSeqOpsHashLast)
            {
                if (0 != gUdpSeqOpsHashT0 && currentHash != gUdpSeqOpsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("proc_net_udp_seq_ops_hash",
                                                    gUdpSeqOpsHashT0,
                                                    currentHash);
                }

                gUdpSeqOpsHashLast = currentHash;
            }
        }
    }

    if (gUdp6SeqOpsHashValid && 0 != gUdp6SeqOpsGva)
    {
        BYTE  buf[LIX_RK_SEQ_OPS_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(gUdp6SeqOpsGva,
                                    LIX_RK_SEQ_OPS_BYTES,
                                    buf,
                                    &readLen);
        if (!INT_SUCCESS(status) || 0 == readLen)
        {
            WARNING("[LIX-RK-BL] IntKernVirtMemRead(udp6_seq_ops) failed in check: 0x%08x (len=%u)\n",
                    status, readLen);
        }
        else
        {
            DWORD currentHash = IntLixRkCrc32ComputeNormalizedPointers(buf, readLen);

            if (currentHash != gUdp6SeqOpsHashLast)
            {
                if (0 != gUdp6SeqOpsHashT0 && currentHash != gUdp6SeqOpsHashT0)
                {
                    IntLixRkBaselineSendAnchorAlert("proc_net_udp6_seq_ops_hash",
                                                    gUdp6SeqOpsHashT0,
                                                    currentHash);
                }

                gUdp6SeqOpsHashLast = currentHash;
            }
        }
    }

    //
    // Netfilter IPv4 LOCAL_IN / LOCAL_OUT 链精细化锚点: 监控各链中实际 hook 函数指针
    // 序列是否发生变化。
    //
    if (gGuest.Guest64)
    {
        QWORD initNetGva = IntKsymFindByName("init_net", NULL);
        if (0 != initNetGva)
        {
            DWORD offNetNsNf   = LIX_FIELD(Ungrouped, InitNetNfOffset);
            DWORD offHooksIpv4 = LIX_FIELD(Ungrouped, NetnsNfHooksIpv4Offset);
            DWORD offHooksIpv6 = LIX_FIELD(Ungrouped, NetnsNfHooksIpv6Offset);
            DWORD offHooksArp  = LIX_FIELD(Ungrouped, NetnsNfHooksArpOffset);
            DWORD offHooksBridge = LIX_FIELD(Ungrouped, NetnsNfHooksBridgeOffset);

            if (0 != offNetNsNf)
            {
                QWORD netnsNfGva = initNetGva + offNetNsNf;
                const DWORD ptrSize = sizeof(QWORD);

                if (0 != offHooksIpv4)
                {
                    QWORD hooksIpv4ArrayGva = netnsNfGva + offHooksIpv4;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv4Chains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfIpv4Chains[i];

                        if (!chain->Valid)
                        {
                            continue;
                        }

                        QWORD ptrGva = hooksIpv4ArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        status = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_ipv4[%u]) failed in check: 0x%08x\n",
                                    chain->HookIndex, status);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;

                        DWORD currentHash = 0;
                        status = IntLixRkHashNfHookEntriesChain(entriesGva, &currentHash);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in check: 0x%08x\n",
                                    chain->AnchorName, status);
                            continue;
                        }

                        if (currentHash != chain->HashLast)
                        {
                            // HashT0 may legitimately be 0 for an empty chain at T0; still alert if the chain
                            // deviates from the captured baseline.
                            if (currentHash != chain->HashT0)
                            {
                                IntLixRkBaselineSendAnchorAlert(chain->AnchorName,
                                                                chain->HashT0,
                                                                currentHash);
                            }

                            chain->HashLast = currentHash;
                        }
                    }
                }

                if (0 != offHooksIpv6)
                {
                    QWORD hooksIpv6ArrayGva = netnsNfGva + offHooksIpv6;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv6Chains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfIpv6Chains[i];

                        if (!chain->Valid)
                        {
                            continue;
                        }

                        QWORD ptrGva = hooksIpv6ArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        status = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_ipv6[%u]) failed in check: 0x%08x\n",
                                    chain->HookIndex, status);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;

                        DWORD currentHash = 0;
                        status = IntLixRkHashNfHookEntriesChain(entriesGva, &currentHash);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in check: 0x%08x\n",
                                    chain->AnchorName, status);
                            continue;
                        }

                        if (currentHash != chain->HashLast)
                        {
                            // HashT0 may legitimately be 0 for an empty chain at T0; still alert if the chain
                            // deviates from the captured baseline.
                            if (currentHash != chain->HashT0)
                            {
                                IntLixRkBaselineSendAnchorAlert(chain->AnchorName,
                                                                chain->HashT0,
                                                                currentHash);
                            }

                            chain->HashLast = currentHash;
                        }
                    }
                }

                if (0 != offHooksArp)
                {
                    QWORD hooksArpArrayGva = netnsNfGva + offHooksArp;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfArpChains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfArpChains[i];

                        if (!chain->Valid)
                        {
                            continue;
                        }

                        QWORD ptrGva = hooksArpArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        status = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_arp[%u]) failed in check: 0x%08x\n",
                                    chain->HookIndex, status);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;

                        DWORD currentHash = 0;
                        status = IntLixRkHashNfHookEntriesChain(entriesGva, &currentHash);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in check: 0x%08x\n",
                                    chain->AnchorName, status);
                            continue;
                        }

                        if (currentHash != chain->HashLast)
                        {
                            // HashT0 may legitimately be 0 for an empty chain at T0; still alert if the chain
                            // deviates from the captured baseline.
                            if (currentHash != chain->HashT0)
                            {
                                IntLixRkBaselineSendAnchorAlert(chain->AnchorName,
                                                                chain->HashT0,
                                                                currentHash);
                            }

                            chain->HashLast = currentHash;
                        }
                    }
                }

                if (0 != offHooksBridge)
                {
                    QWORD hooksBridgeArrayGva = netnsNfGva + offHooksBridge;

                    for (DWORD i = 0; i < ARRAYSIZE(gNfBridgeChains); i++)
                    {
                        LIX_RK_NF_CHAIN_STATE *chain = &gNfBridgeChains[i];

                        if (!chain->Valid)
                        {
                            continue;
                        }

                        QWORD ptrGva = hooksBridgeArrayGva + (QWORD)chain->HookIndex * ptrSize;
                        QWORD entriesGva = 0;

                        status = IntKernVirtMemFetchQword(ptrGva, &entriesGva);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(hooks_bridge[%u]) failed in check: 0x%08x\n",
                                    chain->HookIndex, status);
                            continue;
                        }

                        chain->EntriesPtrGva = ptrGva;

                        DWORD currentHash = 0;
                        status = IntLixRkHashNfHookEntriesChain(entriesGva, &currentHash);
                        if (!INT_SUCCESS(status))
                        {
                            WARNING("[LIX-RK-BL] IntLixRkHashNfHookEntriesChain(%s) failed in check: 0x%08x\n",
                                    chain->AnchorName, status);
                            continue;
                        }

                        if (currentHash != chain->HashLast)
                        {
                            // HashT0 may legitimately be 0 for an empty chain at T0; still alert if the chain
                            // deviates from the captured baseline.
                            if (currentHash != chain->HashT0)
                            {
                                IntLixRkBaselineSendAnchorAlert(chain->AnchorName,
                                                                chain->HashT0,
                                                                currentHash);
                            }

                            chain->HashLast = currentHash;
                        }
                    }
                }
            }
        }
    }

    //
    // GDT 关键描述符锚点: 监控内核代码段描述符是否被修改。
    //
    if (gGdtKernelCsDescValid)
    {
        QWORD gdtBase = 0;
        WORD  gdtLimit = 0;

        status = IntGdtFindBase(0, &gdtBase, &gdtLimit);
        if (!INT_SUCCESS(status) || 0 == gdtBase)
        {
            WARNING("[LIX-RK-BL] IntGdtFindBase(cpu=0) failed in check: 0x%08x\n", status);
        }
        else if ((LIX_RK_GDT_KERNEL_CS_SELECTOR + sizeof(QWORD)) > gdtLimit)
        {
            WARNING("[LIX-RK-BL] GDT limit (0x%x) too small for selector 0x%02x in check.\n",
                    gdtLimit, LIX_RK_GDT_KERNEL_CS_SELECTOR);
        }
        else
        {
            QWORD currentDesc = 0;

            status = IntKernVirtMemFetchQword(gdtBase + LIX_RK_GDT_KERNEL_CS_SELECTOR, &currentDesc);
            if (!INT_SUCCESS(status))
            {
                WARNING("[LIX-RK-BL] IntKernVirtMemFetchQword(GDT+0x%02x) failed in check: 0x%08x\n",
                        LIX_RK_GDT_KERNEL_CS_SELECTOR, status);
            }
            else if (currentDesc != gGdtKernelCsDescT0)
            {
                IntLixRkBaselineSendAnchorAlert("gdt_kernel_cs",
                                                gGdtKernelCsDescT0,
                                                currentDesc);
            }
        }
    }

    //
    // 关键函数前缀锚点: 对若干核心函数前缀哈希做对比, 检测 Inline Hook。
    // 为了保证与 T0 捕获时使用完全相同的视图与长度, 这里同样使用
    // IntLixRkComputeCleanPrologueHash 来计算“当前 clean 视图下”的前缀哈希:
    //  - 若函数未被 cloaking/detour 覆盖, 这等价于直接对当前代码前缀做 CRC32;
    //  - 若函数被 introcore detour, IntMemClkHashRegion 会用 OriginalData 覆盖掉
    //    PatchedData, 从而屏蔽自家 detour 对哈希的影响;
    //  - 这样可避免 T0 capture 与后续检查在 hash 计算方式/长度上的不一致, 导致
    //    刚生成 T0 后首轮检查就出现“伪 diff”被写入 TN 基线的情况。
    //
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *anchor = &gCodeAnchors[i];

        if (!anchor->Valid || 0 == anchor->FuncGva)
        {
            continue;
        }

        DWORD currentHash = 0;
        DWORD usedLen = 0;

        status = IntLixRkComputeCleanPrologueHash(anchor->FuncGva, &currentHash, &usedLen);
        if (!INT_SUCCESS(status) || 0 == usedLen)
        {
            WARNING("[LIX-RK-BL] IntLixRkComputeCleanPrologueHash(%s/'%s') failed in check: 0x%08x (len=%u)\n",
                    anchor->AnchorName, anchor->KsymName, status, usedLen);
            continue;
        }

        // 若 hash 未变化, 无需进一步处理。
        if (currentHash == anchor->HashLast)
        {
            continue;
        }

        //
        // detour‑aware 前缀检查:
        //
        // 1) 若当前前缀仍然与 T0 基线完全一致, 视为 Clean 状态。
        //
        if (0 != anchor->HashT0 && currentHash == anchor->HashT0)
        {
            anchor->HashLast = currentHash;
            continue;
        }

        //
        // 2) 否则, 若当前前缀 (patched 视图) 精确匹配 introcore 为该函数安装的
        //    detour 形式 (jmp rel32 -> 对应 handler), 视为 IntroDetour 状态, 不视为
        //    tamper。这里为了获取 patched 视图, 使用 IntKernVirtMemRead 读取当前
        //    机器码前缀, 仅用于模式匹配, 不参与哈希比较。
        //
        BYTE  buf[LIX_RK_CODE_PROLOGUE_BYTES] = {0};
        DWORD readLen = 0;

        status = IntKernVirtMemRead(anchor->FuncGva,
                                    LIX_RK_CODE_PROLOGUE_BYTES,
                                    buf,
                                    &readLen);
        if (INT_SUCCESS(status) && readLen > 0 &&
            IntLixRkIsIntroDetourPatternForAnchor(anchor, buf, readLen))
        {
            anchor->HashLast = currentHash;
            continue;
        }

        //
        // 否则: 当前前缀既不是 T0/上一次观测到的 clean 形态, 也不是 introcore detour,
        // 认为是异常 tamper / inline hook。
        //
        IntLixRkBaselineSendAnchorAlert(anchor->AnchorName,
                                        anchor->HashT0,
                                        currentHash);

        anchor->HashLast = currentHash;

        //
        // 尝试在新的前言上解析 inline hook 跳转目标, 并为该目标安装一次性 EXEC hook。
        // 注意:
        //  - 本函数既会在 EPT 写回调触发的检查路径中调用, 也会在纯周期性检查
        //    (IntLixRootkitPeriodicCheck) 中调用; 只要静态哈希检测到 tamper, 就会
        //    立即为对应 inline 目标设置 EXEC hook, 等待后续首次执行时由
        //    IntLixRkInlineExecCallback 生成行为事件并自动摘除该 hook。
        //
        IntLixRkInstallInlineExecHook(anchor);
    }

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineCheckAnchorsSource(
    _In_ LIX_RK_CHECK_SOURCE Source,
    _In_opt_ const KERNEL_DRIVER *OriginatorDriver,
    _In_opt_ const INTRO_CPUCTX *CpuContextHint
    )
///
/// @brief  带来源信息的锚点检查入口。
///
/// 在一次调用范围内设置当前检查来源和可疑模块提示, 供后续 AnchorTamper 事件使用。
///
{
    LIX_RK_CHECK_SOURCE prevSource = gLixRkCurrentCheckSource;
    const KERNEL_DRIVER *prevDrv   = gLixRkOriginatorDriver;
    INTRO_CPUCTX prevCpuCtx        = gLixRkCurrentCheckCpuCtx;

    gLixRkCurrentCheckSource = Source;
    gLixRkOriginatorDriver   = OriginatorDriver;
    memzero(&gLixRkCurrentCheckCpuCtx, sizeof(gLixRkCurrentCheckCpuCtx));
    if (NULL != CpuContextHint)
    {
        gLixRkCurrentCheckCpuCtx = *CpuContextHint;
    }

    INTSTATUS status = IntLixRkBaselineCheckAnchors();

    gLixRkCurrentCheckSource = prevSource;
    gLixRkOriginatorDriver   = prevDrv;
    gLixRkCurrentCheckCpuCtx = prevCpuCtx;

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

            status = IntLixRkBaselineCheckAnchorsSource(lixRkCheckSourcePeriodic, NULL, NULL);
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
IntLixRkBaselineConsumeCodeCheckPending(
    _Out_opt_ INTRO_CPUCTX *CpuContextHint
    )
{
    if (!gLixRkCodeCheckPending)
    {
        return FALSE;
    }

    if (NULL != CpuContextHint)
    {
        *CpuContextHint = gLixRkCodeCheckPendingCpuCtx;
    }

    gLixRkCodeCheckPending = FALSE;
    memzero(&gLixRkCodeCheckPendingCpuCtx, sizeof(gLixRkCodeCheckPendingCpuCtx));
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
IntLixRkBaselineSetAnchorMonitorEnabled(
    _In_z_ const CHAR *AnchorName,
    _In_ BOOLEAN Enabled
    )
{
    LIX_RK_ANCHOR_MONITOR_CONTROL *ctrl = IntLixRkBaselineFindAnchorMonitorControl(AnchorName);
    if (NULL == ctrl)
    {
        return INT_STATUS_NOT_FOUND;
    }

    const BOOLEAN requested = Enabled ? TRUE : FALSE;
    if (ctrl->Enabled == requested)
    {
        return INT_STATUS_SUCCESS;
    }

    ctrl->Enabled = requested;

    if (!requested)
    {
        if (NULL != ctrl->Region && NULL != *ctrl->Region)
        {
            LIX_RK_REMOVE_STATIC_WRITE_REGION(ctrl->Region);
            *ctrl->Region = NULL;
        }

        LOG("[LIX-RK-BL] Anchor monitor disabled: %s\n", ctrl->AnchorName);
        return INT_STATUS_SUCCESS;
    }

    LOG("[LIX-RK-BL] Anchor monitor enabled: %s\n", ctrl->AnchorName);

    if (gLixRkAnchorsEnabled)
    {
        IntLixRkBaselineEnsureRuntimeAnchors();
    }

    return INT_STATUS_SUCCESS;
}

BOOLEAN
IntLixRkBaselineIsAnchorMonitorEnabled(
    _In_z_ const CHAR *AnchorName
    )
{
    return IntLixRkBaselineIsAnchorMonitorEnabledInternal(AnchorName);
}

void
IntLixRkBaselineSetInlineExecEnabled(
    _In_ BOOLEAN Enabled
    )
{
    gLixRkInlineExecEnabled = Enabled ? TRUE : FALSE;

    //
    // Best-effort cleanup: when disabling, also remove any existing inline EXEC hooks so they don't keep generating
    // EPT EXEC violations.
    //
    if (!gLixRkInlineExecEnabled && NULL != gLixRkHookObject)
    {
        for (DWORD i = 0; i < gCodeAnchorsCount; i++)
        {
            if (NULL != gCodeAnchors[i].InlineExecRegion)
            {
                INTSTATUS status = IntHookObjectRemoveRegion(&gCodeAnchors[i].InlineExecRegion, 0);
                if (!INT_SUCCESS(status))
                {
                    ERROR("[ERROR] IntHookObjectRemoveRegion failed for inline exec hook: 0x%08x\n", status);
                }

                gCodeAnchors[i].InlineExecRegion = NULL;
            }

            gCodeAnchors[i].InlineExecLastReportedTarget = 0;
            gCodeAnchors[i].InlineExecHookSetTick = 0;
        }
    }

    LOG("[LIX-RK-BL] Inline-hook EXEC tracking %s.\n",
        gLixRkInlineExecEnabled ? "ENABLED" : "DISABLED");
}

//
// Best-effort expiration for inline EXEC hooks that were installed but never hit.
// These hooks are page-granular; keeping them around for long periods can create VMEXIT storms on hot pages.
//
#define LIX_RK_INLINE_EXEC_HOOK_TTL_SEC 1u

void
IntLixRkBaselineExpireInlineExecHooks(
    _In_ QWORD NowTick
    )
{
    if (!gLixRkInlineExecEnabled || NULL == gLixRkHookObject)
    {
        return;
    }

    if (0 == NowTick)
    {
        NowTick = gGuest.TimerCalls;
    }

    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        LIX_RK_CODE_ANCHOR_STATE *a = &gCodeAnchors[i];

        if (NULL == a->InlineExecRegion)
        {
            continue;
        }

        if (0 == a->InlineExecHookSetTick)
        {
            // Unknown install tick; keep it for now.
            continue;
        }

        if (NowTick >= a->InlineExecHookSetTick &&
            (NowTick - a->InlineExecHookSetTick) >= (QWORD)LIX_RK_INLINE_EXEC_HOOK_TTL_SEC)
        {
            INTSTATUS status = IntHookObjectRemoveRegion(&a->InlineExecRegion, 0);
            if (!INT_SUCCESS(status))
            {
                ERROR("[ERROR] InlineHook: IntHookObjectRemoveRegion failed: 0x%08x\n", status);
            }
            a->InlineExecRegion = NULL;
            a->InlineExecHookSetTick = 0;
        }
    }
}

BOOLEAN
IntLixRkBaselineIsInlineExecEnabled(
    void
    )
{
    return gLixRkInlineExecEnabled;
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
    //  - "idt_int80"
    //  - "idt_page_fault"
    //  - "idt_table_hash"
    //  - "lsm_hook_heads_hash"
    //  - "init_cred_hash"
    //  - "proc_modules_fops_hash"
    //  - "proc_root_fops_hash"
    //  - "ext4_dir_fops_hash"
    //  - "proc_net_tcp4_seq_ops_hash"
    //  - "proc_net_tcp6_seq_ops_hash"
    //  - "proc_net_udp_seq_ops_hash"
    //  - "proc_net_udp6_seq_ops_hash"
    //  - "gdt_kernel_cs"
    //  - 若干函数前缀锚点 (例如 "func_commit_creds" 等)
    //

    if (0 == strcmp(AnchorName, "sys_call_table_base"))
    {
        QWORD resolvedBase = IntLixRkBaselineDecodePointerValue(NewValue);

        gSyscallTableBaseT0 = resolvedBase;
        gSyscallTableValid  = TRUE;
        if (0 == gKernelBaseT0 && 0 != gGuest.KernelVa)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
        if (0 != gKernelBaseT0)
        {
            gSyscallTableBaseOff = gSyscallTableBaseT0 - gKernelBaseT0;
            gSyscallTableBaseOffValid = TRUE;
        }
        else
        {
            // Kernel 基址尚未就绪, 暂存偏移字段, 稍后根据 KernelVa 重算。
            gSyscallTableBaseOff = NewValue;
            gSyscallTableBaseOffValid = TRUE;
        }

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
        if (0 == gKernelBaseT0 && 0 != gGuest.KernelVa)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
        if (0 != gKernelBaseT0)
        {
            gMsrLstarOff = gMsrLstarT0 - gKernelBaseT0;
            gMsrLstarOffValid = TRUE;
        }
        else
        {
            gMsrLstarOff = NewValue;
            gMsrLstarOffValid = TRUE;
        }

        LOG("[LIX-RK-BL] Baseline updated: IA32_LSTAR = 0x%016llx\n",
            gMsrLstarT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "idt_int80"))
    {
        gIdtInt80HandlerT0    = NewValue;
        gIdtInt80HandlerValid = TRUE;
        if (0 == gKernelBaseT0 && 0 != gGuest.KernelVa)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
        if (0 != gKernelBaseT0)
        {
            gIdtInt80HandlerOff = gIdtInt80HandlerT0 - gKernelBaseT0;
            gIdtInt80HandlerOffValid = TRUE;
        }

        LOG("[LIX-RK-BL] Baseline updated: idt_int80 handler = 0x%016llx\n",
            gIdtInt80HandlerT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "idt_page_fault"))
    {
        gIdtPageFaultHandlerT0    = NewValue;
        gIdtPageFaultHandlerValid = TRUE;
        if (0 == gKernelBaseT0 && 0 != gGuest.KernelVa)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
        if (0 != gKernelBaseT0)
        {
            gIdtPageFaultHandlerOff = gIdtPageFaultHandlerT0 - gKernelBaseT0;
            gIdtPageFaultHandlerOffValid = TRUE;
        }

        LOG("[LIX-RK-BL] Baseline updated: idt_page_fault handler = 0x%016llx\n",
            gIdtPageFaultHandlerT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "idt_table_hash"))
    {
        gIdtTableHashT0    = (DWORD)NewValue;
        gIdtTableHashLast  = gIdtTableHashT0;
        gIdtTableHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: idt_table_hash = 0x%08x\n",
            gIdtTableHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "lsm_hook_heads_hash"))
    {
        gLsmHookHeadsHashT0    = (DWORD)NewValue;
        gLsmHookHeadsHashLast  = gLsmHookHeadsHashT0;
        gLsmHookHeadsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: lsm_hook_heads_hash = 0x%08x\n",
            gLsmHookHeadsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "init_cred_hash"))
    {
        gInitCredHashT0    = (DWORD)NewValue;
        gInitCredHashLast  = gInitCredHashT0;
        gInitCredHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: init_cred_hash = 0x%08x\n",
            gInitCredHashT0);

        //
        // 保证与 CaptureT0 路径一致: 在首次从基线加载时解析 init_cred 符号。
        //
        if (0 == gInitCredGva)
        {
            gInitCredGva = IntKsymFindByName("init_cred", NULL);
            if (0 == gInitCredGva)
            {
                WARNING("[LIX-RK-BL] Baseline update: failed to resolve 'init_cred' symbol; "
                        "init_cred_hash checks will be limited.\n");
            }
        }

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "proc_modules_fops_hash"))
    {
        gProcModulesFopsHashT0    = (DWORD)NewValue;
        gProcModulesFopsHashLast  = gProcModulesFopsHashT0;
        gProcModulesFopsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: proc_modules_fops_hash = 0x%08x\n",
            gProcModulesFopsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "proc_root_fops_hash"))
    {
        gProcRootFopsHashT0    = (DWORD)NewValue;
        gProcRootFopsHashLast  = gProcRootFopsHashT0;
        gProcRootFopsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: proc_root_fops_hash = 0x%08x\n",
            gProcRootFopsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "ext4_dir_fops_hash"))
    {
        gExt4DirFopsHashT0    = (DWORD)NewValue;
        gExt4DirFopsHashLast  = gExt4DirFopsHashT0;
        gExt4DirFopsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: ext4_dir_fops_hash = 0x%08x\n",
            gExt4DirFopsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "proc_net_tcp4_seq_ops_hash"))
    {
        gTcp4SeqOpsHashT0    = (DWORD)NewValue;
        gTcp4SeqOpsHashLast  = gTcp4SeqOpsHashT0;
        gTcp4SeqOpsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: proc_net_tcp4_seq_ops_hash = 0x%08x\n",
            gTcp4SeqOpsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "proc_net_tcp6_seq_ops_hash"))
    {
        gTcp6SeqOpsHashT0    = (DWORD)NewValue;
        gTcp6SeqOpsHashLast  = gTcp6SeqOpsHashT0;
        gTcp6SeqOpsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: proc_net_tcp6_seq_ops_hash = 0x%08x\n",
            gTcp6SeqOpsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "proc_net_udp_seq_ops_hash"))
    {
        gUdpSeqOpsHashT0    = (DWORD)NewValue;
        gUdpSeqOpsHashLast  = gUdpSeqOpsHashT0;
        gUdpSeqOpsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: proc_net_udp_seq_ops_hash = 0x%08x\n",
            gUdpSeqOpsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "proc_net_udp6_seq_ops_hash"))
    {
        gUdp6SeqOpsHashT0    = (DWORD)NewValue;
        gUdp6SeqOpsHashLast  = gUdp6SeqOpsHashT0;
        gUdp6SeqOpsHashValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: proc_net_udp6_seq_ops_hash = 0x%08x\n",
            gUdp6SeqOpsHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "modules_head"))
    {
        QWORD resolvedHead = IntLixRkBaselineDecodePointerValue(NewValue);

        gModulesHeadT0      = resolvedHead;
        gModulesHeadValid   = TRUE;
        gModulesListHeadBindTried = FALSE; // 让后续 EnsureRuntimeAnchors 重新绑定符号

        if (0 == gKernelBaseT0 && 0 != gGuest.KernelVa)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
        if (0 != gKernelBaseT0)
        {
            gModulesHeadOff = gModulesHeadT0 - gKernelBaseT0;
            gModulesHeadOffValid = TRUE;
        }
        else
        {
            gModulesHeadOff = NewValue; // 先暂存偏移值，待 KernelVa 就绪再重算
            gModulesHeadOffValid = TRUE;
        }

        // 推迟符号解析到 EnsureRuntimeAnchors
        gModulesListHeadGva = 0;

        LOG("[LIX-RK-BL] Baseline updated: modules_head = 0x%016llx (off=0x%llx)\n",
            gModulesHeadT0, gModulesHeadOff);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "tasklist_head"))
    {
        QWORD resolvedHead = IntLixRkBaselineDecodePointerValue(NewValue);

        gTasklistHeadT0      = resolvedHead;
        gTasklistHeadValid   = TRUE;
        gTasklistHeadBindTried = FALSE;

        if (0 == gKernelBaseT0 && 0 != gGuest.KernelVa)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
        if (0 != gKernelBaseT0)
        {
            gTasklistHeadOff = gTasklistHeadT0 - gKernelBaseT0;
            gTasklistHeadOffValid = TRUE;
        }
        else
        {
            gTasklistHeadOff = NewValue;
            gTasklistHeadOffValid = TRUE;
        }

        // 推迟 init_task 解析到 EnsureRuntimeAnchors
        gInitTaskGva = 0;

        LOG("[LIX-RK-BL] Baseline updated: tasklist_head = 0x%016llx (off=0x%llx)\n",
            gTasklistHeadT0, gTasklistHeadOff);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "nf_hooks_needed_hash"))
    {
        gNfHooksNeededHashT0    = (DWORD)NewValue;
        gNfHooksNeededHashLast  = gNfHooksNeededHashT0;
        gNfHooksNeededHashValid = TRUE;

        // 外部基线视为稳定值; 默认不再自动 warmup 覆盖, 避免跨重启场景被动“漂移”。
        gNfHooksNeededWarmupDone = TRUE;

        // 延迟符号解析到 EnsureRuntimeAnchors.
        gNfHooksNeededGva        = 0;
        gNfHooksNeededBytes      = 0;
        gNfHooksNeededBindTried  = FALSE;

        LOG("[LIX-RK-BL] Baseline updated: nf_hooks_needed_hash = 0x%08x\n",
            gNfHooksNeededHashT0);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "nf_hooks_needed_addr"))
    {
        QWORD resolved = IntLixRkBaselineDecodePointerValue(NewValue);

        gNfHooksNeededGva       = resolved;
        gNfHooksNeededAddrValid = TRUE;

        if (0 == gKernelBaseT0 && 0 != gGuest.KernelVa)
        {
            gKernelBaseT0 = gGuest.KernelVa;
        }
        if (0 != gKernelBaseT0 && 0 != resolved)
        {
            gNfHooksNeededOff      = resolved - gKernelBaseT0;
            gNfHooksNeededOffValid = TRUE;
        }
        else
        {
            gNfHooksNeededOff      = NewValue;
            gNfHooksNeededOffValid = TRUE;
        }

        gNfHooksNeededBindTried = FALSE; // 允许 EnsureRuntimeAnchors 重绑/装 hook。

        LOG("[LIX-RK-BL] Baseline updated: nf_hooks_needed_addr = 0x%016llx (off=0x%llx)\n",
            gNfHooksNeededGva, gNfHooksNeededOff);

        return INT_STATUS_SUCCESS;
    }

    if (0 == strcmp(AnchorName, "nf_hooks_needed_off"))
    {
        gNfHooksNeededOff      = NewValue;
        gNfHooksNeededOffValid = TRUE;
        gNfHooksNeededBindTried = FALSE;

        LOG("[LIX-RK-BL] Baseline updated: nf_hooks_needed_off = 0x%016llx\n",
            gNfHooksNeededOff);

        return INT_STATUS_SUCCESS;
    }

    //
    // Netfilter 细粒度链表锚点: 按 AnchorName 匹配到对应链, 更新其 T0 哈希。
    //
    {
        LIX_RK_NF_CHAIN_STATE *allChains[] =
        {
            gNfIpv4Chains,
            gNfIpv6Chains,
            gNfArpChains,
            gNfBridgeChains,
        };
        DWORD allCounts[] =
        {
            ARRAYSIZE(gNfIpv4Chains),
            ARRAYSIZE(gNfIpv6Chains),
            ARRAYSIZE(gNfArpChains),
            ARRAYSIZE(gNfBridgeChains),
        };

        for (DWORD g = 0; g < ARRAYSIZE(allChains); g++)
        {
            LIX_RK_NF_CHAIN_STATE *chains = allChains[g];
            DWORD count = allCounts[g];

            for (DWORD i = 0; i < count; i++)
            {
                LIX_RK_NF_CHAIN_STATE *chain = &chains[i];

                if (0 == strcmp(AnchorName, chain->AnchorName))
                {
                    chain->HashT0   = (DWORD)NewValue;
                    chain->HashLast = chain->HashT0;
                    chain->Valid    = TRUE;

                    LOG("[LIX-RK-BL] Baseline updated (nf chain): %s hash = 0x%08x\n",
                        chain->AnchorName, chain->HashT0);

                    return INT_STATUS_SUCCESS;
                }
            }
        }
    }

    if (0 == strcmp(AnchorName, "gdt_kernel_cs"))
    {
        gGdtKernelCsDescT0    = NewValue;
        gGdtKernelCsDescValid = TRUE;

        LOG("[LIX-RK-BL] Baseline updated: gdt_kernel_cs desc = 0x%016llx\n",
            gGdtKernelCsDescT0);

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

    Export->BaselineVersion = gLixRkBaselineVersion;

    QWORD kernelBase = gKernelBaseT0 ? gKernelBaseT0 : gGuest.KernelVa;
    if (0 == gKernelBaseT0 && 0 != kernelBase)
    {
        gKernelBaseT0 = kernelBase;
    }

    Export->KernelBaseValid = (0 != kernelBase);
    Export->KernelBase      = kernelBase;

    Export->SyscallTableBaseValid = gSyscallTableValid && (0 != gSyscallTableBaseT0);
    Export->SyscallTableBase      = gSyscallTableBaseT0;
    Export->SyscallTableBaseOffValid = Export->SyscallTableBaseValid && (0 != kernelBase);
    Export->SyscallTableBaseOff      = gSyscallTableBaseOff;

    Export->SyscallTableHashValid = gSyscallTableHashValid;
    Export->SyscallTableHash      = gSyscallTableHashT0;

    Export->MsrLstarValid         = gMsrLstarValid;
    Export->MsrLstar              = gMsrLstarT0;
    Export->MsrLstarOffValid      = gMsrLstarValid && (0 != kernelBase);
    Export->MsrLstarOff           = gMsrLstarOff;

    Export->ModulesHeadValid      = gModulesHeadValid && (0 != gModulesListHeadGva);
    Export->ModulesHead           = gModulesHeadT0;
    Export->ModulesHeadOffValid   = Export->ModulesHeadValid && (0 != kernelBase);
    Export->ModulesHeadOff        = gModulesHeadOff;

    Export->TasklistHeadValid     = gTasklistHeadValid && (0 != gInitTaskGva);
    Export->TasklistHead          = gTasklistHeadT0;
    Export->TasklistHeadOffValid  = Export->TasklistHeadValid && (0 != kernelBase);
    Export->TasklistHeadOff       = gTasklistHeadOff;

    Export->IdtInt80HandlerValid      = gIdtInt80HandlerValid;
    Export->IdtInt80Handler           = gIdtInt80HandlerT0;
    Export->IdtInt80HandlerOffValid   = gIdtInt80HandlerValid && (0 != kernelBase);
    Export->IdtInt80HandlerOff        = gIdtInt80HandlerOff;

    Export->IdtPageFaultHandlerValid  = gIdtPageFaultHandlerValid;
    Export->IdtPageFaultHandler       = gIdtPageFaultHandlerT0;
    Export->IdtPageFaultHandlerOffValid = gIdtPageFaultHandlerValid && (0 != kernelBase);
    Export->IdtPageFaultHandlerOff      = gIdtPageFaultHandlerOff;

    Export->LsmHookHeadsHashValid     = gLsmHookHeadsHashValid;
    Export->LsmHookHeadsHash          = gLsmHookHeadsHashT0;

    Export->NfHooksNeededAddrValid    = gNfHooksNeededAddrValid && (0 != gNfHooksNeededGva);
    Export->NfHooksNeededAddr         = gNfHooksNeededGva;
    Export->NfHooksNeededOffValid     = gNfHooksNeededOffValid && (0 != kernelBase);
    Export->NfHooksNeededOff          = gNfHooksNeededOff;
    Export->NfHooksNeededHashValid    = gNfHooksNeededHashValid;
    Export->NfHooksNeededHash         = gNfHooksNeededHashT0;

    Export->InitCredHashValid         = gInitCredHashValid;
    Export->InitCredHash              = gInitCredHashT0;

    Export->ProcModulesFopsHashValid  = gProcModulesFopsHashValid;
    Export->ProcModulesFopsHash       = gProcModulesFopsHashT0;

    Export->ProcRootFopsHashValid     = gProcRootFopsHashValid;
    Export->ProcRootFopsHash          = gProcRootFopsHashT0;

    Export->ProcNetTcp4SeqOpsHashValid = gTcp4SeqOpsHashValid;
    Export->ProcNetTcp4SeqOpsHash      = gTcp4SeqOpsHashT0;

    Export->ProcNetTcp6SeqOpsHashValid = gTcp6SeqOpsHashValid;
    Export->ProcNetTcp6SeqOpsHash      = gTcp6SeqOpsHashT0;

    Export->ProcNetUdpSeqOpsHashValid  = gUdpSeqOpsHashValid;
    Export->ProcNetUdpSeqOpsHash       = gUdpSeqOpsHashT0;

    Export->ProcNetUdp6SeqOpsHashValid = gUdp6SeqOpsHashValid;
    Export->ProcNetUdp6SeqOpsHash      = gUdp6SeqOpsHashT0;

    // Netfilter 细粒度链表锚点。
    Export->NfIpv4PreroutingChainValid   = gNfIpv4Chains[0].Valid;
    Export->NfIpv4PreroutingChainHash    = gNfIpv4Chains[0].HashT0;
    Export->NfIpv4LocalInChainValid      = gNfIpv4Chains[1].Valid;
    Export->NfIpv4LocalInChainHash       = gNfIpv4Chains[1].HashT0;
    Export->NfIpv4ForwardChainValid      = gNfIpv4Chains[2].Valid;
    Export->NfIpv4ForwardChainHash       = gNfIpv4Chains[2].HashT0;
    Export->NfIpv4LocalOutChainValid     = gNfIpv4Chains[3].Valid;
    Export->NfIpv4LocalOutChainHash      = gNfIpv4Chains[3].HashT0;
    Export->NfIpv4PostroutingChainValid  = gNfIpv4Chains[4].Valid;
    Export->NfIpv4PostroutingChainHash   = gNfIpv4Chains[4].HashT0;

    Export->NfIpv6PreroutingChainValid   = gNfIpv6Chains[0].Valid;
    Export->NfIpv6PreroutingChainHash    = gNfIpv6Chains[0].HashT0;
    Export->NfIpv6LocalInChainValid      = gNfIpv6Chains[1].Valid;
    Export->NfIpv6LocalInChainHash       = gNfIpv6Chains[1].HashT0;
    Export->NfIpv6ForwardChainValid      = gNfIpv6Chains[2].Valid;
    Export->NfIpv6ForwardChainHash       = gNfIpv6Chains[2].HashT0;
    Export->NfIpv6LocalOutChainValid     = gNfIpv6Chains[3].Valid;
    Export->NfIpv6LocalOutChainHash      = gNfIpv6Chains[3].HashT0;
    Export->NfIpv6PostroutingChainValid  = gNfIpv6Chains[4].Valid;
    Export->NfIpv6PostroutingChainHash   = gNfIpv6Chains[4].HashT0;

    Export->NfArpInChainValid            = gNfArpChains[0].Valid;
    Export->NfArpInChainHash             = gNfArpChains[0].HashT0;
    Export->NfArpOutChainValid           = gNfArpChains[1].Valid;
    Export->NfArpOutChainHash            = gNfArpChains[1].HashT0;
    Export->NfArpForwardChainValid       = gNfArpChains[2].Valid;
    Export->NfArpForwardChainHash        = gNfArpChains[2].HashT0;

    Export->NfBridgePreroutingChainValid = gNfBridgeChains[0].Valid;
    Export->NfBridgePreroutingChainHash  = gNfBridgeChains[0].HashT0;
    Export->NfBridgeLocalInChainValid    = gNfBridgeChains[1].Valid;
    Export->NfBridgeLocalInChainHash     = gNfBridgeChains[1].HashT0;
    Export->NfBridgeForwardChainValid    = gNfBridgeChains[2].Valid;
    Export->NfBridgeForwardChainHash     = gNfBridgeChains[2].HashT0;
    Export->NfBridgeLocalOutChainValid   = gNfBridgeChains[3].Valid;
    Export->NfBridgeLocalOutChainHash    = gNfBridgeChains[3].HashT0;
    Export->NfBridgePostroutingChainValid= gNfBridgeChains[4].Valid;
    Export->NfBridgePostroutingChainHash = gNfBridgeChains[4].HashT0;

    Export->GdtKernelCsDescValid      = gGdtKernelCsDescValid;
    Export->GdtKernelCsDesc           = gGdtKernelCsDescT0;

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

static INTSTATUS
IntLixRkBaselineSetDiffMergedBaselineVer(
    _In_ QWORD DiffId,
    _In_ QWORD BaselineVer
    )
{
    DWORD total;
    DWORD startIndex;
    DWORD i;

    total = gAnchorDiffCount;
    if (0 == total)
    {
        return INT_STATUS_NOT_FOUND;
    }

    // 与枚举逻辑保持一致: 只在环形缓冲区范围内搜索, 跳过已经被覆盖的旧条目。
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
            diff->MergedBaselineVer = BaselineVer;
            return INT_STATUS_SUCCESS;
        }
    }

    return INT_STATUS_NOT_FOUND;
}


//
// Modifier 导出接口的简单实现。
//

INTSTATUS
IntLixRkBaselineGetModifierCount(
    _Out_ DWORD *Count
    )
{
    if (NULL == Count)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Count = gModifierCount;

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineEnumModifiers(
    _In_ PFUNC_LixRkBaselineEnumModifierCallback Callback,
    _In_opt_ void *Context
    )
{
    if (NULL == Callback)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (0 == gModifierCount)
    {
        return INT_STATUS_SUCCESS;
    }

    for (DWORD i = 0; i < gModifierCount; i++)
    {
        const LIX_RK_MODIFIER *mod = &gModifiers[i];

        if (0 == mod->Id)
        {
            continue;
        }

        INTSTATUS status = Callback(mod, Context);
        if (!INT_SUCCESS(status))
        {
            return status;
        }
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineGetTrustChainCount(
    _Out_ DWORD *Count
    )
{
    if (NULL == Count)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Count = gAnchorChainCount;
    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineEnumTrustChains(
    _In_ PFUNC_LixRkBaselineEnumTrustChainCallback Callback,
    _In_opt_ void *Context
    )
{
    if (NULL == Callback)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (0 == gAnchorChainCount)
    {
        return INT_STATUS_SUCCESS;
    }

    for (DWORD i = 0; i < gAnchorChainCount; i++)
    {
        const LIX_RK_ANCHOR_TRUST_CHAIN *chain = &gAnchorChains[i];

        if ('\0' == chain->AnchorName[0])
        {
            continue;
        }

        INTSTATUS status = Callback(chain, Context);
        if (!INT_SUCCESS(status))
        {
            return status;
        }
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineGetModTrustChainCount(
    _Out_ DWORD *Count
    )
{
    if (NULL == Count)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    *Count = gModChainCount;
    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineEnumModTrustChains(
    _In_ PFUNC_LixRkBaselineEnumModTrustChainCallback Callback,
    _In_opt_ void *Context
    )
{
    if (NULL == Callback)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (0 == gModChainCount)
    {
        return INT_STATUS_SUCCESS;
    }

    for (DWORD i = 0; i < gModChainCount; i++)
    {
        const LIX_RK_MOD_TRUST_CHAIN *chain = &gModChains[i];
        if (0 == chain->ModifierId)
        {
            continue;
        }

        INTSTATUS status = Callback(chain, Context);
        if (!INT_SUCCESS(status))
        {
            return status;
        }
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineResetMeta(
    void
    )
{
    gLixRkBaselineVersion = 0;

    memzero(gModifiers, sizeof(gModifiers));
    gModifierCount   = 0;
    gModifierNextId  = 0;

    memzero(gAnchorChains, sizeof(gAnchorChains));
    gAnchorChainCount = 0;

    memzero(gModChains, sizeof(gModChains));
    gModChainCount = 0;

    return INT_STATUS_SUCCESS;
}

// 内部辅助：按 NameHash 查找/创建一个修改者条目，仅用于导入信任标签。
static LIX_RK_MODIFIER *
IntLixRkBaselineFindOrCreateModifierByName(
    _In_opt_z_ const CHAR *Name,
    _In_ DWORD NameHash
    )
{
    if (0 == NameHash && (NULL == Name || '\0' == *Name))
    {
        return NULL;
    }

    for (DWORD i = 0; i < gModifierCount; i++)
    {
        if (gModifiers[i].Id != 0 && gModifiers[i].NameHash == NameHash)
        {
            return &gModifiers[i];
        }
    }

    if (gModifierCount >= LIX_RK_MAX_MODIFIERS)
    {
        return NULL;
    }

    LIX_RK_MODIFIER *mod = &gModifiers[gModifierCount];
    memzero(mod, sizeof(*mod));

    mod->Id       = ++gModifierNextId;
    mod->NameHash = NameHash;

    if (NULL != Name && '\0' != *Name)
    {
        SIZE_T len = strnlen(Name, sizeof(mod->Name) - 1);
        memcpy(mod->Name, Name, len);
        mod->Name[len] = '\0';
    }
    else
    {
        strncpy(mod->Name, "<import>", sizeof(mod->Name) - 1);
    }

    mod->TrustState = lixRkModifierTrustUnknown;
    mod->DiffCount  = 0;

    gModifierCount++;

    return mod;
}

INTSTATUS
IntLixRkBaselineImportModifierTrust(
    _In_opt_z_ const CHAR *Name,
    _In_ DWORD NameHash,
    _In_ LIX_RK_MODIFIER_TRUST_STATE Trust
    )
{
    LIX_RK_MODIFIER *mod = IntLixRkBaselineFindOrCreateModifierByName(Name, NameHash);
    if (NULL == mod)
    {
        return INT_STATUS_NOT_INITIALIZED;
    }

    mod->TrustState = Trust;
    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineImportTrustChain(
    _In_ const LIX_RK_ANCHOR_TRUST_CHAIN *Chain
    )
{
    if (NULL == Chain || '\0' == Chain->AnchorName[0])
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    LIX_RK_ANCHOR_TRUST_CHAIN *dst = IntLixRkBaselineGetOrCreateTrustChain(Chain->AnchorName);
    if (NULL == dst)
    {
        return INT_STATUS_NOT_INITIALIZED;
    }

    memzero(dst, sizeof(*dst));
    strlcpy(dst->AnchorName, Chain->AnchorName, sizeof(dst->AnchorName));

    DWORD count = Chain->LinkCount;
    if (count > LIX_RK_MAX_TRUST_CHAIN_LEN)
    {
        count = LIX_RK_MAX_TRUST_CHAIN_LEN;
    }
    dst->LinkCount = count;
    for (DWORD i = 0; i < count; i++)
    {
        dst->Links[i] = Chain->Links[i];
    }

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineImportModTrustChain(
    _In_ const LIX_RK_MOD_TRUST_CHAIN *Chain
    )
{
    if (NULL == Chain || 0 == Chain->ModifierId)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    LIX_RK_MOD_TRUST_CHAIN *dst = IntLixRkBaselineGetOrCreateModChain(Chain->ModifierId);
    if (NULL == dst)
    {
        return INT_STATUS_NOT_INITIALIZED;
    }

    memzero(dst, sizeof(*dst));
    dst->ModifierId = Chain->ModifierId;

    DWORD count = Chain->LinkCount;
    if (count > LIX_RK_MAX_MOD_TRUST_LINKS)
    {
        count = LIX_RK_MAX_MOD_TRUST_LINKS;
    }
    dst->LinkCount = count;
    for (DWORD i = 0; i < count; i++)
    {
        dst->Links[i] = Chain->Links[i];
    }

    return INT_STATUS_SUCCESS;
}


//
// 将所有 State==lixRkDiffApproved 的 diff 合并入当前基线视图。
// 具体行为为按时间顺序遍历 diff，并针对每条已批准的 diff 调用
// IntLixRkBaselineUpdateAnchor(Diff->AnchorName, Diff->NewValue)。
//

static INTSTATUS
IntLixRkBaselineApplyApprovedDiffCallback(
    _In_ const LIX_RK_ANCHOR_DIFF *Diff,
    _In_opt_ void *Context
    )
{
    QWORD newBaselineVer = 0;
    BOOLEAN *pApplied = NULL;
    BOOLEAN *pDisallowed = NULL;

    if (NULL != Context)
    {
        QWORD *ctx = (QWORD *)Context;
        newBaselineVer = ctx[0];
        pApplied       = (BOOLEAN *)&ctx[1];
        pDisallowed    = (BOOLEAN *)&ctx[2];
    }

    if (NULL == Diff)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    // 仅处理已审核为 approved 的 diff。
    if (Diff->State != lixRkDiffApproved)
    {
        return INT_STATUS_SUCCESS;
    }

    if ('\0' == Diff->AnchorName[0])
    {
        return INT_STATUS_SUCCESS;
    }

    //
    // 简单的信任过滤：仅允许来自 Kernel/Benign/Monitored 的修改者合入；
    // Suspect/Unknown 来源的 diff 保留为候选但不合入。
    //
    const LIX_RK_MODIFIER *mod = IntLixRkBaselineFindModifierById(Diff->ModifierId);
    if (NULL != mod)
    {
        if (mod->TrustState == lixRkModifierTrustSuspect ||
            mod->TrustState == lixRkModifierTrustUnknown)
        {
            LOG("[LIX-RK-BL] ApplyApproved: skip diff id=%llu anchor=%s due to modifier trust=%d\n",
                Diff->Id, Diff->AnchorName, mod->TrustState);
            if (NULL != pDisallowed)
            {
                *pDisallowed = TRUE;
            }
            return INT_STATUS_SUCCESS;
        }
    }

    //
    // 简单自检: 对明显的指针类锚点做一次“值落在内核地址空间”检查，避免误合入
    // 越界/异常值破坏基线。
    //
    if (0 == strncmp(Diff->AnchorName, "sys_call_table", 14) ||
        0 == strncmp(Diff->AnchorName, "modules_head", 12)   ||
        0 == strncmp(Diff->AnchorName, "tasklist_head", 13)  ||
        0 == strncmp(Diff->AnchorName, "IA32_LSTAR", 10)     ||
        0 == strncmp(Diff->AnchorName, "idt_", 4)            ||
        0 == strncmp(Diff->AnchorName, "nf_hooks_needed_addr", 21))
    {
        QWORD base = gGuest.KernelVa;
        QWORD size = (0 != gGuest.KernelSize) ? (QWORD)gGuest.KernelSize : 0;

        if (base != 0)
        {
            if (Diff->NewValue < base || (size != 0 && Diff->NewValue > base + size))
            {
                LOG("[LIX-RK-BL] ApplyApproved: skip diff id=%llu anchor=%s due to pointer range check (0x%016llx)\n",
                    Diff->Id, Diff->AnchorName, Diff->NewValue);
                if (NULL != pDisallowed)
                {
                    *pDisallowed = TRUE;
                }
                return INT_STATUS_SUCCESS;
            }
        }
    }

    INTSTATUS status = IntLixRkBaselineUpdateAnchor(Diff->AnchorName, Diff->NewValue);
    if (!INT_SUCCESS(status))
    {
        WARNING("[LIX-RK-BL] ApplyApproved: IntLixRkBaselineUpdateAnchor('%s', 0x%016llx) failed: 0x%08x\n",
                Diff->AnchorName, Diff->NewValue, status);

        // 不因为单条失败中断整个批处理，继续处理后续 diff。
        return INT_STATUS_SUCCESS;
    }

    // 更新 diff 的合入版本，并追加信任链记录。
    (void)IntLixRkBaselineSetDiffMergedBaselineVer(Diff->Id, newBaselineVer);

    IntLixRkBaselineAppendTrustLink(Diff->AnchorName, Diff->ModifierId, newBaselineVer);

    if (NULL != pApplied)
    {
        *pApplied = TRUE;
    }

    LOG("[LIX-RK-BL] ApplyApproved: merged diff id=%llu anchor=%s new=0x%016llx into baseline ver=%llu\n",
        Diff->Id, Diff->AnchorName, Diff->NewValue, newBaselineVer);

    return INT_STATUS_SUCCESS;
}


INTSTATUS
IntLixRkBaselineApplyApprovedDiffs(
    void
    )
{
    //
    // 复用现有的枚举接口，以“从旧到新”的顺序遍历 diff。对同一锚点存在多条
    // approved diff 时，后写入的值会覆盖先前值，最终基线等于“最新一条 diff”。
    //
    QWORD   ctx[3] = {0};

    ctx[0] = gLixRkBaselineVersion + 1;   // newBaselineVer
    ctx[1] = 0;                           // applied flag placeholder (shared)
    ctx[2] = 0;                           // disallowed flag placeholder

    INTSTATUS status = IntLixRkBaselineEnumDiffs(IntLixRkBaselineApplyApprovedDiffCallback, ctx);
    if (INT_SUCCESS(status) && 0 != ctx[1] && 0 == ctx[2])
    {
        gLixRkBaselineVersion = ctx[0];
    }
    else if (0 != ctx[2])
    {
        // 存在不被允许的修改者来源，返回错误提示合入失败。
        status = INT_STATUS_ACCESS_DENIED;
    }

    return status;
}

static LIX_RK_TRUST_STAT *
IntLixRkTrustGetStat(
    _In_ QWORD ModifierId
    )
{
    for (DWORD i = 0; i < LIX_RK_TRUST_MAX_STATS; i++)
    {
        if (gLixRkTrustStats[i].Valid && gLixRkTrustStats[i].ModifierId == ModifierId)
        {
            return &gLixRkTrustStats[i];
        }
    }

    for (DWORD i = 0; i < LIX_RK_TRUST_MAX_STATS; i++)
    {
        if (!gLixRkTrustStats[i].Valid)
        {
            const QWORD now = gGuest.TimerCalls;
            gLixRkTrustStats[i].Valid = TRUE;
            gLixRkTrustStats[i].ModifierId = ModifierId;
            gLixRkTrustStats[i].WindowStartTick = now;
            gLixRkTrustStats[i].HighCount = 0;
            gLixRkTrustStats[i].EventMask = 0;
            gLixRkTrustStats[i].SymEnumCount = 0;
            gLixRkTrustStats[i].TracePatchCount = 0;
            gLixRkTrustStats[i].FirstSeenTick = now;
            gLixRkTrustStats[i].LastHighTick = now;
            gLixRkTrustStats[i].LastEventTick = now;
            return &gLixRkTrustStats[i];
        }
    }

    return NULL;
}

static const LIX_RK_MODIFIER *
IntLixRkTrustFindModifier(
    _In_ QWORD ModifierId
    )
{
    return IntLixRkBaselineFindModifierById(ModifierId);
}

static LIX_RK_MODIFIER *
IntLixRkTrustFindModifierMutable(
    _In_ QWORD ModifierId
    )
{
    for (DWORD i = 0; i < gModifierCount; i++)
    {
        if (gModifiers[i].Id == ModifierId)
        {
            return &gModifiers[i];
        }
    }
    return NULL;
}

static BOOLEAN
IntLixRkTrustModifierHasPendingDiffs(
    _In_ QWORD ModifierId,
    _Out_opt_ DWORD *PendingCount,
    _Out_opt_ DWORD *DistinctAnchors
    )
{
    DWORD total = 0;
    char seenAnchors[LIX_RK_MAX_ANCHOR_DIFFS][32];
    DWORD seenCount = 0;

    DWORD limit = gAnchorDiffCount;
    if (limit > LIX_RK_MAX_ANCHOR_DIFFS) limit = LIX_RK_MAX_ANCHOR_DIFFS;

    for (DWORD i = 0; i < limit; i++)
    {
        DWORD idx = i % LIX_RK_MAX_ANCHOR_DIFFS;
        const LIX_RK_ANCHOR_DIFF *d = &gAnchorDiffs[idx];
        if (0 == d->Id) continue;
        if (d->ModifierId != ModifierId) continue;
        if (d->State == lixRkDiffApproved) continue;

        total++;
        // distinct anchor
        BOOLEAN exists = FALSE;
        for (DWORD j = 0; j < seenCount; j++)
        {
            if (0 == strncmp(seenAnchors[j], d->AnchorName, sizeof(seenAnchors[j])))
            {
                exists = TRUE;
                break;
            }
        }
        if (!exists && seenCount < LIX_RK_MAX_ANCHOR_DIFFS)
        {
            strncpy(seenAnchors[seenCount], d->AnchorName, sizeof(seenAnchors[seenCount]) - 1);
            seenAnchors[seenCount][sizeof(seenAnchors[seenCount]) - 1] = '\0';
            seenCount++;
        }
    }

    if (NULL != PendingCount) *PendingCount = total;
    if (NULL != DistinctAnchors) *DistinctAnchors = seenCount;
    return total > 0;
}

static void
IntLixRkTrustRequestSuspectRecheck(
    _In_ QWORD ModifierId,
    _In_opt_z_ const char *Reason
    )
{
    // Best-effort: request stronger evidence gathering when a modifier becomes Suspect.
    //
    // Do not run heavy scans here; only set lightweight pending flags that are later consumed by
    // IntLixRootkitPeriodicCheck.
    gLixRkInitialCheckPending = TRUE;

    if (IntLixRootkitIsInitialized())
    {
        IntLixRootkitRequestProcessCrossView(0);
        IntLixRootkitRequestModuleCrossView(0);

        // CV-2 is heavier; only forces an immediate run in Aggressive profile, otherwise it is just a hint.
        IntLixRootkitRequestKernelGhostCrossView(0);

        if (IntLixRootkitIsSocketCvEnabled())
        {
            IntLixRootkitRequestSocketCrossView(0);
    }
    }

    LOG("[LIX-RK-TRUST] Suspect recheck requested: modifier=%llu reason=%s baseline=1 cv=proc,module%s%s\n",
        ModifierId,
        (NULL != Reason) ? Reason : "unknown",
        IntLixRootkitIsSocketCvEnabled() ? ",socket" : "",
        ",ghost");
}

void
IntLixRkTrustUpdate(
    _In_ QWORD ModifierId,
    _In_ LIX_RK_TRUST_EVENT EventType
    )
{
    LIX_RK_TRUST_STAT *st = IntLixRkTrustGetStat(ModifierId);
    if (NULL == st) return;

    const QWORD now = gGuest.TimerCalls;
    const QWORD windowTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkTrustWindowSec;

    if ((now - st->WindowStartTick) >= windowTicks)
    {
        st->WindowStartTick = now;
        st->HighCount = 0;
        st->EventMask = 0;
        st->SymEnumCount = 0;
        st->TracePatchCount = 0;
    }

    // Remember which categories were seen in the current sliding window.
    if ((DWORD)EventType < 32u)
    {
        st->EventMask |= (1u << (DWORD)EventType);
    }
    else
    {
        st->EventMask |= 1u;
    }

    // Always update the last activity tick (debug/telemetry).
    st->LastEventTick = now;

    // Only some event categories contribute to the "high events" counter.
    BOOLEAN countHigh = TRUE;

    switch (EventType)
    {
    case lixRkTrustEventSymEnum:
        st->SymEnumCount++;
        if (st->SymEnumCount >= gLixRkTrustSymEnumHighStep)
        {
            st->SymEnumCount = 0;
            countHigh = TRUE;
        }
        else
        {
            countHigh = FALSE;
        }
        break;

    case lixRkTrustEventTracePatch:
        // Kernel text patching is treated as a high-impact signal.
        st->TracePatchCount++;
        countHigh = TRUE;
        break;

    case lixRkTrustEventTraceReg:
        // Tracing registration APIs can be exercised in benign developer workloads (ftrace/kprobe),
        // so treat them as soft events:
        //  - do not contribute to the "high events" counter (avoid auto-downgrade to Suspect)
        //  - do not reset the "high-free" timer used by auto-upgrade to Benign
        countHigh = FALSE;
        break;

    default:
        countHigh = TRUE;
        break;
    }

    if (countHigh)
    {
        st->HighCount++;
        st->LastHighTick = now;
    }

    LIX_RK_MODIFIER *mod = IntLixRkTrustFindModifierMutable(ModifierId);
    if (NULL != mod && mod->TrustState != lixRkModifierTrustKernel && mod->TrustState != lixRkModifierTrustSuspect)
    {
        if (st->HighCount >= gLixRkTrustDownHigh)
        {
            mod->TrustState = lixRkModifierTrustSuspect;
            LOG("[LIX-RK-BL] Modifier %llu downgraded to Suspect (high events=%u)\n",
                ModifierId, st->HighCount);
            IntLixRkTrustRequestSuspectRecheck(ModifierId, "high_events");
        }
    }

    // Pending diff threshold check
    DWORD pendCount = 0, distinct = 0;
    if (IntLixRkTrustModifierHasPendingDiffs(ModifierId, &pendCount, &distinct))
    {
        if (pendCount > gLixRkTrustPendingMax && distinct >= gLixRkTrustPendingDup)
        {
            LIX_RK_MODIFIER *modp = IntLixRkTrustFindModifierMutable(ModifierId);
            if (NULL != modp && modp->TrustState != lixRkModifierTrustKernel &&
                modp->TrustState != lixRkModifierTrustSuspect)
            {
                modp->TrustState = lixRkModifierTrustSuspect;
                LOG("[LIX-RK-BL] Modifier %llu downgraded to Suspect due to pending diffs: total=%u anchors=%u\n",
                    ModifierId, pendCount, distinct);
                IntLixRkTrustRequestSuspectRecheck(ModifierId, "pending_diffs");
            }
        }
    }
}

void
IntLixRkTrustPeriodicTick(
    void
    )
{
    if (!gLixRkTrustAutoUpgradeBenign)
    {
        return;
    }

    const QWORD now = gGuest.TimerCalls;
    const QWORD upgradeTicks = (QWORD)IG_TIMER_FREQUENCY * (QWORD)gLixRkTrustUpSec;

    for (DWORD i = 0; i < gModifierCount; i++)
    {
        LIX_RK_MODIFIER *mod = &gModifiers[i];
        if (0 == mod->Id) continue;
        if (mod->TrustState == lixRkModifierTrustKernel) continue;
        if (mod->TrustState == lixRkModifierTrustBenign) continue;

        LIX_RK_TRUST_STAT *st = IntLixRkTrustGetStat(mod->Id);
        if (NULL == st) continue;

        // Require the modifier to be observed for at least upgradeTicks, and avoid upgrading if we saw a recent
        // "high" trust event in the same period.
        if ((now - st->FirstSeenTick) < upgradeTicks)
        {
            continue;
        }

        if ((now - st->LastHighTick) < upgradeTicks)
        {
            continue;
        }

        if (IntLixRkTrustModifierHasPendingDiffs(mod->Id, NULL, NULL))
        {
            continue;
        }

        mod->TrustState = lixRkModifierTrustBenign;
        LOG("[LIX-RK-BL] Modifier %llu upgraded to Benign (silent window satisfied)\n", mod->Id);
    }
}

INTSTATUS
IntLixRkTrustQuery(
    _In_ QWORD ModifierId,
    _Out_opt_ DWORD *HighCount,
    _Out_opt_ QWORD *WindowStartTick,
    _Out_opt_ QWORD *LastHighTick,
    _Out_opt_ DWORD *EventMask
    )
{
    LIX_RK_TRUST_STAT *st = IntLixRkTrustGetStat(ModifierId);
    if (NULL == st)
    {
        if (NULL != HighCount) *HighCount = 0;
        if (NULL != WindowStartTick) *WindowStartTick = 0;
        if (NULL != LastHighTick) *LastHighTick = 0;
        if (NULL != EventMask) *EventMask = 0;
        return INT_STATUS_NOT_INITIALIZED;
    }

    if (NULL != HighCount) *HighCount = st->HighCount;
    if (NULL != WindowStartTick) *WindowStartTick = st->WindowStartTick;
    if (NULL != LastHighTick) *LastHighTick = st->LastHighTick;
    if (NULL != EventMask) *EventMask = st->EventMask;

    return INT_STATUS_SUCCESS;
}

// -----------------------------------------------------------------------------
// Baseline persistence (text format, best-effort)
// -----------------------------------------------------------------------------

static INTSTATUS
IntLixRkEnsureDir(
    _In_z_ const char *Path
    )
{
    if (NULL == Path || '\0' == Path[0])
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (0 == mkdir(Path, 0755) || EEXIST == errno)
    {
        return INT_STATUS_SUCCESS;
    }

    return INT_STATUS_UNSUCCESSFUL;
}

static void
IntLixRkBaselineExportAnchors(
    _Inout_ FILE *F
    )
{
    if (NULL == F) return;

    fprintf(F, "anchor kernel_base 0x%016llx\n", gKernelBaseT0);
    fprintf(F, "anchor syscall_base 0x%016llx hash 0x%08x\n", gSyscallTableBaseT0, gSyscallTableHashT0);
    fprintf(F, "anchor lstar 0x%016llx off 0x%016llx\n", gMsrLstarT0, gMsrLstarOff);
    fprintf(F, "anchor idt_int80 0x%016llx\n", gIdtInt80HandlerT0);
    fprintf(F, "anchor idt_pf 0x%016llx\n", gIdtPageFaultHandlerT0);
    fprintf(F, "anchor idt_table_hash 0x%08x\n", gIdtTableHashT0);
    fprintf(F, "anchor lsm_hooks_hash 0x%08x\n", gLsmHookHeadsHashT0);
    fprintf(F, "anchor nf_hooks_needed_hash 0x%08x\n", gNfHooksNeededHashT0);
    fprintf(F, "anchor proc_modules_fops_hash 0x%08x\n", gProcModulesFopsHashT0);
    fprintf(F, "anchor proc_root_fops_hash 0x%08x\n", gProcRootFopsHashT0);
    fprintf(F, "anchor ext4_dir_fops_hash 0x%08x\n", gExt4DirFopsHashT0);
    fprintf(F, "anchor tcp4_seq_ops_hash 0x%08x\n", gTcp4SeqOpsHashT0);
    fprintf(F, "anchor tcp6_seq_ops_hash 0x%08x\n", gTcp6SeqOpsHashT0);
    fprintf(F, "anchor udp_seq_ops_hash 0x%08x\n", gUdpSeqOpsHashT0);
    fprintf(F, "anchor udp6_seq_ops_hash 0x%08x\n", gUdp6SeqOpsHashT0);
    fprintf(F, "anchor init_cred_hash 0x%08x\n", gInitCredHashT0);
    fprintf(F, "anchor modules_head 0x%016llx\n", gModulesHeadT0);
    fprintf(F, "anchor tasklist_head 0x%016llx\n", gTasklistHeadT0);
}

static void
IntLixRkBaselineExportModifiers(
    _Inout_ FILE *F
    )
{
    if (NULL == F) return;

    for (DWORD i = 0; i < gModifierCount; i++)
    {
        const LIX_RK_MODIFIER *m = &gModifiers[i];
        if (0 == m->Id) continue;
        fprintf(F, "modifier %llu 0x%08x %u \"%s\" %u\n",
                m->Id, m->NameHash, m->TrustState, m->Name, m->DiffCount);
    }
}

static void
IntLixRkBaselineExportDiffs(
    _Inout_ FILE *F
    )
{
    if (NULL == F) return;

    DWORD total = gAnchorDiffCount;
    if (total > LIX_RK_MAX_ANCHOR_DIFFS)
    {
        total = LIX_RK_MAX_ANCHOR_DIFFS;
    }

    for (DWORD i = 0; i < total; i++)
    {
        DWORD idx = i % LIX_RK_MAX_ANCHOR_DIFFS;
        const LIX_RK_ANCHOR_DIFF *d = &gAnchorDiffs[idx];
        if (0 == d->Id) continue;
        fprintf(F, "diff %llu \"%s\" 0x%016llx 0x%016llx %u %llu %llu %llu %u\n",
                d->Id,
                d->AnchorName,
                d->OldValue,
                d->NewValue,
                d->State,
                d->ModifierId,
                d->FromBaselineVer,
                d->MergedBaselineVer,
                d->ModuleNameHash);
    }
}

static void
IntLixRkBaselineExportTrustChains(
    _Inout_ FILE *F
    )
{
    if (NULL == F) return;

    for (DWORD i = 0; i < gAnchorChainCount; i++)
    {
        const LIX_RK_ANCHOR_TRUST_CHAIN *c = &gAnchorChains[i];
        fprintf(F, "anchor_chain \"%s\" %u", c->AnchorName, c->LinkCount);
        for (DWORD j = 0; j < c->LinkCount; j++)
        {
            fprintf(F, " %llu %llu", c->Links[j].ModifierId, c->Links[j].BaselineVer);
        }
        fprintf(F, "\n");
    }

    for (DWORD i = 0; i < gModChainCount; i++)
    {
        const LIX_RK_MOD_TRUST_CHAIN *c = &gModChains[i];
        fprintf(F, "mod_chain %llu %u", c->ModifierId, c->LinkCount);
        for (DWORD j = 0; j < c->LinkCount; j++)
        {
            fprintf(F, " \"%s\" %llu", c->Links[j].AnchorName, c->Links[j].BaselineVer);
        }
        fprintf(F, "\n");
    }
}

static INTSTATUS
IntLixRkBaselineDeriveSidecarPath(
    _In_z_ const char *BasePath,
    _In_z_ const char *Suffix,
    _Out_writes_(OutSize) char *OutPath,
    _In_ size_t OutSize
    )
{
    if (NULL == BasePath || NULL == Suffix)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    if (NULL == OutPath || 0 == OutSize)
    {
        return INT_STATUS_INVALID_PARAMETER_3;
    }

    OutPath[0] = '\0';

    size_t baseLen = strnlen(BasePath, OutSize - 1);
    if (baseLen == 0)
    {
        return INT_STATUS_INVALID_PARAMETER_1;
    }

    // If BasePath ends with ".json", strip it before appending suffix.
    const char *ext = ".json";
    size_t extLen = 5;
    if (baseLen > extLen && 0 == strncmp(BasePath + baseLen - extLen, ext, extLen))
    {
        baseLen -= extLen;
    }

    // Copy base prefix.
    size_t copyLen = baseLen;
    if (copyLen >= OutSize)
    {
        copyLen = OutSize - 1;
    }

    memcpy(OutPath, BasePath, copyLen);
    OutPath[copyLen] = '\0';

    // Append suffix.
    size_t suffixLen = strnlen(Suffix, OutSize - 1);
    if (copyLen + suffixLen >= OutSize)
    {
        suffixLen = OutSize - copyLen - 1;
    }

    if (suffixLen > 0)
    {
        memcpy(OutPath + copyLen, Suffix, suffixLen);
        OutPath[copyLen + suffixLen] = '\0';
    }

    return INT_STATUS_SUCCESS;
}

static void
IntLixRkBaselineEnsureParentDirForFile(
    _In_z_ const char *FilePath
    )
{
    if (NULL == FilePath || '\0' == FilePath[0])
    {
        return;
    }

    char dirbuf[256] = {0};
    const char *slash = strrchr(FilePath, '/');
    if (NULL == slash)
    {
        return;
    }

    size_t len = (size_t)(slash - FilePath);
    if (len >= sizeof(dirbuf))
    {
        len = sizeof(dirbuf) - 1;
    }

    memcpy(dirbuf, FilePath, len);
    dirbuf[len] = '\0';

    if ('\0' != dirbuf[0])
    {
        (void)IntLixRkEnsureDir(dirbuf);
    }
}

static INTSTATUS
IntLixRkBaselineSaveInternal(
    _In_z_ const char *BaselinePath,
    _In_z_ const char *LinkPath
    )
{
    char diffsPath[256] = {0};
    char anchorTrustPath[256] = {0};
    char modTrustPath[256] = {0};

    // Use sidecar files derived from the provided base paths.
    (void)IntLixRkBaselineDeriveSidecarPath(BaselinePath, "_diffs.json", diffsPath, sizeof(diffsPath));
    (void)IntLixRkBaselineDeriveSidecarPath(LinkPath, "_anchor.json", anchorTrustPath, sizeof(anchorTrustPath));
    (void)IntLixRkBaselineDeriveSidecarPath(LinkPath, "_modifier.json", modTrustPath, sizeof(modTrustPath));

    // Ensure directories exist.
    (void)IntLixRkEnsureDir("/var/lib/hvmi");
    IntLixRkBaselineEnsureParentDirForFile(BaselinePath);
    IntLixRkBaselineEnsureParentDirForFile(diffsPath);
    IntLixRkBaselineEnsureParentDirForFile(anchorTrustPath);
    IntLixRkBaselineEnsureParentDirForFile(modTrustPath);

    FILE *f = fopen(BaselinePath, "w");
    if (NULL == f)
    {
        ERROR("[ERROR] Failed to open baseline file '%s' for write: %d\n", BaselinePath, errno);
        return INT_STATUS_UNSUCCESSFUL;
    }

    fprintf(f, "{\n");
    fprintf(f, "  \"version\": %llu,\n", gLixRkBaselineVersion);
    fprintf(f, "  \"anchors\": [\n");
    // anchors are stored as {"name":"...","value":...} entries.
    // Only export anchors that are marked valid, so a missing anchor in the JSON means "disabled/unavailable".
    BOOLEAN firstAnchor = TRUE;

#define WRITE_ANCHOR(_name, _value)                                                                            \
    do                                                                                                         \
    {                                                                                                          \
        fprintf(f, "    %s{\"name\":\"%s\",\"value\":%llu}\n", firstAnchor ? "" : ",", (_name),                \
                (unsigned long long)(_value));                                                                 \
        firstAnchor = FALSE;                                                                                   \
    } while (0)

    // Kernel base is required to reconstruct per-anchor offsets across KASLR.
    if (0 != gKernelBaseT0)
    {
        WRITE_ANCHOR("kernel_base", gKernelBaseT0);
    }

    if (gSyscallTableValid && 0 != gSyscallTableBaseT0)
    {
        WRITE_ANCHOR("sys_call_table_base", gSyscallTableBaseT0);
    }
    if (gSyscallTableHashValid)
    {
        WRITE_ANCHOR("sys_call_table_hash", gSyscallTableHashT0);
    }
    if (gMsrLstarValid && 0 != gMsrLstarT0)
    {
        WRITE_ANCHOR("IA32_LSTAR", gMsrLstarT0);
    }
    if (gIdtInt80HandlerValid && 0 != gIdtInt80HandlerT0)
    {
        WRITE_ANCHOR("idt_int80", gIdtInt80HandlerT0);
    }
    if (gIdtPageFaultHandlerValid && 0 != gIdtPageFaultHandlerT0)
    {
        WRITE_ANCHOR("idt_page_fault", gIdtPageFaultHandlerT0);
    }
    if (gIdtTableHashValid)
    {
        WRITE_ANCHOR("idt_table_hash", gIdtTableHashT0);
    }
    if (gLsmHookHeadsHashValid)
    {
        WRITE_ANCHOR("lsm_hook_heads_hash", gLsmHookHeadsHashT0);
    }
    if (gNfHooksNeededHashValid)
    {
        WRITE_ANCHOR("nf_hooks_needed_hash", gNfHooksNeededHashT0);
    }
    if (gProcModulesFopsHashValid)
    {
        WRITE_ANCHOR("proc_modules_fops_hash", gProcModulesFopsHashT0);
    }
    if (gProcRootFopsHashValid)
    {
        WRITE_ANCHOR("proc_root_fops_hash", gProcRootFopsHashT0);
    }
    if (gExt4DirFopsHashValid)
    {
        WRITE_ANCHOR("ext4_dir_fops_hash", gExt4DirFopsHashT0);
    }
    if (gTcp4SeqOpsHashValid)
    {
        WRITE_ANCHOR("proc_net_tcp4_seq_ops_hash", gTcp4SeqOpsHashT0);
    }
    if (gTcp6SeqOpsHashValid)
    {
        WRITE_ANCHOR("proc_net_tcp6_seq_ops_hash", gTcp6SeqOpsHashT0);
    }
    if (gUdpSeqOpsHashValid)
    {
        WRITE_ANCHOR("proc_net_udp_seq_ops_hash", gUdpSeqOpsHashT0);
    }
    if (gUdp6SeqOpsHashValid)
    {
        WRITE_ANCHOR("proc_net_udp6_seq_ops_hash", gUdp6SeqOpsHashT0);
    }
    if (gInitCredHashValid)
    {
        WRITE_ANCHOR("init_cred_hash", gInitCredHashT0);
    }
    if (gModulesHeadValid && 0 != gModulesHeadT0)
    {
        WRITE_ANCHOR("modules_head", gModulesHeadT0);
    }
    if (gTasklistHeadValid && 0 != gTasklistHeadT0)
    {
        WRITE_ANCHOR("tasklist_head", gTasklistHeadT0);
    }
    if (gGdtKernelCsDescValid)
    {
        WRITE_ANCHOR("gdt_kernel_cs", gGdtKernelCsDescT0);
    }

    // Netfilter fine-grained chain anchors.
    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv4Chains); i++)
    {
        if (gNfIpv4Chains[i].Valid)
        {
            WRITE_ANCHOR(gNfIpv4Chains[i].AnchorName, gNfIpv4Chains[i].HashT0);
        }
    }
    for (DWORD i = 0; i < ARRAYSIZE(gNfIpv6Chains); i++)
    {
        if (gNfIpv6Chains[i].Valid)
        {
            WRITE_ANCHOR(gNfIpv6Chains[i].AnchorName, gNfIpv6Chains[i].HashT0);
        }
    }
    for (DWORD i = 0; i < ARRAYSIZE(gNfArpChains); i++)
    {
        if (gNfArpChains[i].Valid)
        {
            WRITE_ANCHOR(gNfArpChains[i].AnchorName, gNfArpChains[i].HashT0);
        }
    }
    for (DWORD i = 0; i < ARRAYSIZE(gNfBridgeChains); i++)
    {
        if (gNfBridgeChains[i].Valid)
        {
            WRITE_ANCHOR(gNfBridgeChains[i].AnchorName, gNfBridgeChains[i].HashT0);
        }
    }

    // Code anchors (func_*).
    for (DWORD i = 0; i < gCodeAnchorsCount; i++)
    {
        if (gCodeAnchors[i].Valid)
        {
            WRITE_ANCHOR(gCodeAnchors[i].AnchorName, gCodeAnchors[i].HashT0);
        }
    }

#undef WRITE_ANCHOR
    fprintf(f, "  ],\n");

    // modifiers
    fprintf(f, "  \"modifiers\": [\n");
    BOOLEAN firstMod = TRUE;
    for (DWORD i = 0; i < gModifierCount; i++)
    {
        const LIX_RK_MODIFIER *m = &gModifiers[i];
        if (0 == m->Id) continue;
        fprintf(f, "    %s{\"id\":%llu,\"name_hash\":%u,\"trust\":%u,\"name\":\"%s\",\"diffs\":%u}\n",
                firstMod ? "" : ",",
                m->Id, m->NameHash, m->TrustState, m->Name, m->DiffCount);
        firstMod = FALSE;
    }
    fprintf(f, "  ],\n");

    LIX_RK_TRUST_CONFIG trustCfg;
    IntLixRkTrustGetConfig(&trustCfg);
    fprintf(f,
            "  \"trust_config\": {\"window_sec\":%u,\"down_high\":%u,\"up_sec\":%u,"
            "\"pending_max\":%u,\"pending_dup\":%u,\"symenum_high_step\":%u,\"auto_upgrade_benign\":%u},\n",
            trustCfg.WindowSec,
            trustCfg.DownHigh,
            trustCfg.UpSec,
            trustCfg.PendingMax,
            trustCfg.PendingDup,
            trustCfg.SymEnumHighStep,
            trustCfg.AutoUpgradeBenign ? 1u : 0u);

    fprintf(f, "  \"has_diffs\": true\n");
    fprintf(f, "}\n");
    fclose(f);

    // Diffs file: keep the diff ring buffer separate from baseline anchors.
    FILE *df = fopen(diffsPath, "w");
    if (NULL == df)
    {
        ERROR("[ERROR] Failed to open diffs file '%s' for write: %d\n", diffsPath, errno);
        return INT_STATUS_UNSUCCESSFUL;
    }

    fprintf(df, "{\n");
    fprintf(df, "  \"version\": %llu,\n", gLixRkBaselineVersion);
    DWORD total = gAnchorDiffCount;
    DWORD startIndex = 0;
    if (total > LIX_RK_MAX_ANCHOR_DIFFS)
    {
        startIndex = total - LIX_RK_MAX_ANCHOR_DIFFS;
    }
    else
    {
        startIndex = 0;
    }

    fprintf(df, "  \"capacity\": %u,\n", LIX_RK_MAX_ANCHOR_DIFFS);
    fprintf(df, "  \"total_diffs\": %u,\n", total);
    fprintf(df, "  \"evicted\": %u,\n", (total > LIX_RK_MAX_ANCHOR_DIFFS) ? (total - LIX_RK_MAX_ANCHOR_DIFFS) : 0);
    fprintf(df, "  \"start_index\": %u,\n", startIndex);
    fprintf(df, "  \"diffs\": [\n");

    BOOLEAN first = TRUE;
    DWORD selected = 0;
    for (DWORD i = startIndex; i < total; i++)
    {
        DWORD idx = i % LIX_RK_MAX_ANCHOR_DIFFS;
        const LIX_RK_ANCHOR_DIFF *d = &gAnchorDiffs[idx];
        if (0 == d->Id)
        {
            continue;
        }

        fprintf(df,
                "    %s{\"id\":%llu,\"ts\":%llu,\"anchor\":\"%s\",\"old\":%llu,\"new\":%llu,\"state\":%u,"
                "\"modifier\":%llu,\"from_ver\":%llu,\"merged_ver\":%llu,\"mod_hash\":%u,"
                "\"cpu\":%u,\"rip\":%llu,\"cr3\":%llu,\"ctx_digest\":%u}\n",
                first ? "" : ",",
                d->Id, d->Timestamp, d->AnchorName, d->OldValue, d->NewValue, d->State,
                d->ModifierId, d->FromBaselineVer, d->MergedBaselineVer, d->ModuleNameHash,
                d->Cpu, d->Rip, d->Cr3, d->CtxDigest);
        first = FALSE;
        selected++;
    }

    fprintf(df, "  ],\n");
    fprintf(df, "  \"selected\": %u\n", selected);
    fprintf(df, "}\n");
    fclose(df);

    // Trust chain files are split by grouping key: anchor-based and modifier-based.
    FILE *af = fopen(anchorTrustPath, "w");
    if (NULL == af)
    {
        ERROR("[ERROR] Failed to open anchor trust chain file '%s' for write: %d\n", anchorTrustPath, errno);
        return INT_STATUS_UNSUCCESSFUL;
    }

    fprintf(af, "{\n");
    fprintf(af, "  \"version\": %llu,\n", gLixRkBaselineVersion);
    fprintf(af, "  \"anchor_chains\": [\n");
    for (DWORD i = 0; i < gAnchorChainCount; i++)
    {
        const LIX_RK_ANCHOR_TRUST_CHAIN *c = &gAnchorChains[i];
        fprintf(af, "    {\"anchor\":\"%s\",\"links\":[", c->AnchorName);
        for (DWORD j = 0; j < c->LinkCount; j++)
        {
            fprintf(af, "{\"modifier\":%llu,\"baseline_ver\":%llu}%s",
                    c->Links[j].ModifierId, c->Links[j].BaselineVer,
                    (j + 1 < c->LinkCount) ? "," : "");
        }
        fprintf(af, "]}%s\n", (i + 1 < gAnchorChainCount) ? "," : "");
    }
    fprintf(af, "  ]\n");
    fprintf(af, "}\n");
    fclose(af);

    FILE *mf = fopen(modTrustPath, "w");
    if (NULL == mf)
    {
        ERROR("[ERROR] Failed to open modifier trust chain file '%s' for write: %d\n", modTrustPath, errno);
        return INT_STATUS_UNSUCCESSFUL;
    }

    fprintf(mf, "{\n");
    fprintf(mf, "  \"version\": %llu,\n", gLixRkBaselineVersion);
    fprintf(mf, "  \"modifier_chains\": [\n");
    for (DWORD i = 0; i < gModChainCount; i++)
    {
        const LIX_RK_MOD_TRUST_CHAIN *c = &gModChains[i];
        fprintf(mf, "    {\"modifier\":%llu,\"links\":[", c->ModifierId);
        for (DWORD j = 0; j < c->LinkCount; j++)
        {
            fprintf(mf, "{\"anchor\":\"%s\",\"baseline_ver\":%llu}%s",
                    c->Links[j].AnchorName, c->Links[j].BaselineVer,
                    (j + 1 < c->LinkCount) ? "," : "");
        }
        fprintf(mf, "]}%s\n", (i + 1 < gModChainCount) ? "," : "");
    }
    fprintf(mf, "  ]\n");
    fprintf(mf, "}\n");
    fclose(mf);

    LOG("[LIX-RK-BL] Baseline saved to '%s', diffs to '%s', trust chains to '%s'/'%s'\n",
        BaselinePath, diffsPath, anchorTrustPath, modTrustPath);
    return INT_STATUS_SUCCESS;
}

static void
IntLixRkBaselineResetAllRuntime(
    void
    )
{
    // Reset modifiers/diffs/chains (baseline anchor values are left untouched; caller resets if needed).
    memzero(gAnchorDiffs, sizeof(gAnchorDiffs));
    gAnchorDiffCount  = 0;
    gAnchorDiffNextId = 0;
    memzero(gModifiers, sizeof(gModifiers));
    gModifierCount  = 0;
    gModifierNextId = 0;
    memzero(gAnchorChains, sizeof(gAnchorChains));
    gAnchorChainCount = 0;
    memzero(gModChains, sizeof(gModChains));
    gModChainCount = 0;
}

static const char *
IntLixRkBaselineSkipWs(
    _In_opt_z_ const char *Ptr
    )
{
    const char *p = Ptr;
    while (NULL != p && (' ' == *p || '\t' == *p || '\r' == *p || '\n' == *p))
    {
        p++;
    }
    return p;
}

static BOOLEAN
IntLixRkBaselineParseJsonUllField(
    _In_opt_z_ const char *Line,
    _In_opt_z_ const char *Key,
    _Out_ unsigned long long *Value
    )
{
    if (NULL == Line || NULL == Key || NULL == Value)
    {
        return FALSE;
    }

    const char *p = strstr(Line, Key);
    if (NULL == p)
    {
        return FALSE;
    }

    p += strlen(Key);
    p = IntLixRkBaselineSkipWs(p);
    if (NULL == p || '\0' == *p)
    {
        return FALSE;
    }

    return 1 == sscanf(p, "%llu", Value);
}

static BOOLEAN
IntLixRkBaselineParseJsonUintField(
    _In_opt_z_ const char *Line,
    _In_opt_z_ const char *Key,
    _Out_ unsigned int *Value
    )
{
    if (NULL == Line || NULL == Key || NULL == Value)
    {
        return FALSE;
    }

    const char *p = strstr(Line, Key);
    if (NULL == p)
    {
        return FALSE;
    }

    p += strlen(Key);
    p = IntLixRkBaselineSkipWs(p);
    if (NULL == p || '\0' == *p)
    {
        return FALSE;
    }

    return 1 == sscanf(p, "%u", Value);
}

static BOOLEAN
IntLixRkBaselineParseJsonStringField(
    _In_opt_z_ const char *Line,
    _In_opt_z_ const char *KeyPrefix,
    _Out_writes_(OutSize) char *Out,
    _In_ size_t OutSize
    )
{
    if (NULL == Line || NULL == KeyPrefix || NULL == Out || 0 == OutSize)
    {
        return FALSE;
    }

    Out[0] = '\0';

    const char *p = strstr(Line, KeyPrefix);
    if (NULL == p)
    {
        return FALSE;
    }

    p += strlen(KeyPrefix);

    size_t i = 0;
    while (i + 1 < OutSize && '\0' != p[i] && '"' != p[i])
    {
        Out[i] = p[i];
        i++;
    }

    Out[i] = '\0';
    return i > 0;
}

static BOOLEAN
IntLixRkBaselineParseDiffFromJsonLine(
    _In_opt_z_ const char *Line,
    _Out_ LIX_RK_ANCHOR_DIFF *Diff
    )
{
    if (NULL == Line || NULL == Diff)
    {
        return FALSE;
    }

    unsigned long long id = 0, ts = 0, oldv = 0, newv = 0, modid = 0, fromv = 0, mergedv = 0, rip = 0, cr3 = 0;
    unsigned int state = 0, modhash = 0, cpu = 0, ctxDigest = 0;
    char anchor[64] = {0};

    if (!IntLixRkBaselineParseJsonUllField(Line, "\"id\":", &id))
    {
        return FALSE;
    }

    // Optional fields.
    (void)IntLixRkBaselineParseJsonUllField(Line, "\"ts\":", &ts);

    if (!IntLixRkBaselineParseJsonStringField(Line, "\"anchor\":\"", anchor, sizeof(anchor)))
    {
        return FALSE;
    }

    if (!IntLixRkBaselineParseJsonUllField(Line, "\"old\":", &oldv) ||
        !IntLixRkBaselineParseJsonUllField(Line, "\"new\":", &newv) ||
        !IntLixRkBaselineParseJsonUintField(Line, "\"state\":", &state))
    {
        return FALSE;
    }

    (void)IntLixRkBaselineParseJsonUllField(Line, "\"modifier\":", &modid);
    (void)IntLixRkBaselineParseJsonUllField(Line, "\"from_ver\":", &fromv);
    (void)IntLixRkBaselineParseJsonUllField(Line, "\"merged_ver\":", &mergedv);
    (void)IntLixRkBaselineParseJsonUintField(Line, "\"mod_hash\":", &modhash);

    (void)IntLixRkBaselineParseJsonUintField(Line, "\"cpu\":", &cpu);
    (void)IntLixRkBaselineParseJsonUllField(Line, "\"rip\":", &rip);
    (void)IntLixRkBaselineParseJsonUllField(Line, "\"cr3\":", &cr3);
    (void)IntLixRkBaselineParseJsonUintField(Line, "\"ctx_digest\":", &ctxDigest);

    memzero(Diff, sizeof(*Diff));
    Diff->Id = id;
    Diff->Timestamp = ts;
    IntLixRkSafeCopyTrunc(Diff->AnchorName, sizeof(Diff->AnchorName), anchor);
    Diff->OldValue = oldv;
    Diff->NewValue = newv;
    Diff->State = (LIX_RK_ANCHOR_DIFF_STATE)state;
    Diff->ModifierId = modid;
    Diff->FromBaselineVer = fromv;
    Diff->MergedBaselineVer = mergedv;
    Diff->ModuleNameHash = modhash;
    Diff->Cpu = cpu;
    Diff->Rip = rip;
    Diff->Cr3 = cr3;
    Diff->CtxDigest = ctxDigest;

    return TRUE;
}

static INTSTATUS
IntLixRkBaselineLoadInternal(
    _In_z_ const char *BaselinePath,
    _In_z_ const char *LinkPath
    )
{
    char diffsPath[256] = {0};
    char anchorTrustPath[256] = {0};
    char modTrustPath[256] = {0};

    (void)IntLixRkBaselineDeriveSidecarPath(BaselinePath, "_diffs.json", diffsPath, sizeof(diffsPath));
    (void)IntLixRkBaselineDeriveSidecarPath(LinkPath, "_anchor.json", anchorTrustPath, sizeof(anchorTrustPath));
    (void)IntLixRkBaselineDeriveSidecarPath(LinkPath, "_modifier.json", modTrustPath, sizeof(modTrustPath));

    FILE *f = fopen(BaselinePath, "r");
    if (NULL == f)
    {
        ERROR("[ERROR] Failed to open baseline file '%s' for read: %d\n", BaselinePath, errno);
        return INT_STATUS_UNSUCCESSFUL;
    }

    //
    // We have a readable baseline file - start from a clean state so missing anchors in the JSON
    // are interpreted as "not present/disabled" instead of leaving stale values from a previous session.
    //
    IntLixRkBaselineUninit();
    IntLixRkBaselineResetAllRuntime();

    char line[1024];
    while (NULL != fgets(line, sizeof(line), f))
    {
        // 版本字段 (JSON)
        if (strstr(line, "\"version\"") != NULL)
        {
            unsigned long long ver = 0;
            if (1 == sscanf(line, " %*[^0-9]%llu", &ver))
            {
                gLixRkBaselineVersion = ver;
            }
            continue;
        }

        // trust_config: {"window_sec":...,"down_high":...,"up_sec":...,"pending_max":...,"pending_dup":...,
        //               "symenum_high_step":...,"auto_upgrade_benign":...}
        if (strstr(line, "\"trust_config\"") != NULL)
        {
            LIX_RK_TRUST_CONFIG cfg;
            IntLixRkTrustGetConfig(&cfg);

            unsigned int tmp = 0;
            if (IntLixRkBaselineParseJsonUintField(line, "\"window_sec\":", &tmp)) cfg.WindowSec = tmp;
            if (IntLixRkBaselineParseJsonUintField(line, "\"down_high\":", &tmp)) cfg.DownHigh = tmp;
            if (IntLixRkBaselineParseJsonUintField(line, "\"up_sec\":", &tmp)) cfg.UpSec = tmp;
            if (IntLixRkBaselineParseJsonUintField(line, "\"pending_max\":", &tmp)) cfg.PendingMax = tmp;
            if (IntLixRkBaselineParseJsonUintField(line, "\"pending_dup\":", &tmp)) cfg.PendingDup = tmp;
            if (IntLixRkBaselineParseJsonUintField(line, "\"symenum_high_step\":", &tmp)) cfg.SymEnumHighStep = tmp;
            if (IntLixRkBaselineParseJsonUintField(line, "\"auto_upgrade_benign\":", &tmp))
            {
                cfg.AutoUpgradeBenign = (0 != tmp);
            }

            IntLixRkTrustSetConfig(&cfg);
            continue;
        }

        // anchors: {"name":"...","value":...}
        if (strstr(line, "\"name\"") != NULL && strstr(line, "\"value\"") != NULL)
        {
            char key[64] = {0};
            unsigned long long val = 0;

            if (2 == sscanf(line, " %*[^\\\"]\"name\":\"%63[^\"]\",\"value\":%llu", key, &val))
            {
                if (0 == strcmp(key, "kernel_base"))
                {
                    gKernelBaseT0 = val;
                }
                else
                {
                    //
                    // Delegate anchor restoration to the centralized update path, which supports:
                    //  - core/static anchors (sys_call_table_hash, IA32_LSTAR, idt_*, etc.)
                    //  - nf_*_chain hashes
                    //  - func_* prologue hashes
                    //
                    (void)IntLixRkBaselineUpdateAnchor(key, (QWORD)val);
                }
            }
            continue;
        }

        // modifiers: {"id":...,"name_hash":...,"trust":...,"name":"...","diffs":...}
        if (strstr(line, "\"id\"") != NULL && strstr(line, "\"name_hash\"") != NULL &&
            strstr(line, "\"trust\"") != NULL && strstr(line, "\"diffs\"") != NULL)
        {
            unsigned long long id = 0;
            unsigned int namehash = 0, trust = 0, diffcnt = 0;
            char name[64] = {0};
            // NOTE: modifier name is stored in LIX_RK_MODIFIER::Name[32], so we only
            // parse up to 31 characters here to keep Fortify/strncpy happy.
            if (5 == sscanf(line, " %*[^0-9]%llu%*[^0-9]%u%*[^0-9]%u%*[^\\\"]\"%31[^\"]\"%*[^0-9]%u",
                            &id, &namehash, &trust, name, &diffcnt))
            {
                LIX_RK_MODIFIER *m = NULL;
                const LIX_RK_MODIFIER *mConst = IntLixRkBaselineFindModifierById(id);
                if (NULL != mConst)
                {
                    ptrdiff_t idx = mConst - gModifiers;
                    if (idx >= 0 && idx < (ptrdiff_t)LIX_RK_MAX_MODIFIERS)
                    {
                        m = &gModifiers[idx];
                    }
                }
                else
                {
                    if (gModifierCount >= LIX_RK_MAX_MODIFIERS) continue;
                    m = &gModifiers[gModifierCount++];
                    memzero(m, sizeof(*m));
                    m->Id = id;
                    if (id >= gModifierNextId) gModifierNextId = id + 1;
                }

                if (NULL == m)
                {
                    continue;
                }

                m->NameHash   = namehash;
                m->TrustState = (LIX_RK_MODIFIER_TRUST_STATE)trust;
                m->DiffCount  = diffcnt;

                // Name 为 32 字节固定数组, 使用安全截断拷贝避免 Fortify 警告。
                IntLixRkSafeCopyTrunc(m->Name, sizeof(m->Name), name);
            }
            continue;
        }

        // diffs: {"id":...,"ts":...,"anchor":"...","old":...,"new":...,"state":...,"modifier":...,
        //         "from_ver":...,"merged_ver":...,"mod_hash":...,"cpu":...,"rip":...,"cr3":...,"ctx_digest":...}
        if (strstr(line, "\"anchor\"") != NULL && strstr(line, "\"old\"") != NULL &&
            strstr(line, "\"new\"") != NULL && strstr(line, "\"state\"") != NULL)
        {
            LIX_RK_ANCHOR_DIFF tmp;
            if (IntLixRkBaselineParseDiffFromJsonLine(line, &tmp) && 0 != tmp.Id)
            {
                DWORD idx = gAnchorDiffCount % LIX_RK_MAX_ANCHOR_DIFFS;
                gAnchorDiffs[idx] = tmp;
                gAnchorDiffCount++;
                if (tmp.Id >= gAnchorDiffNextId) gAnchorDiffNextId = tmp.Id + 1;
            }
            continue;
        }
    }
    fclose(f);

    //
    // Load diffs from the dedicated sidecar file, if present. This overrides any diffs parsed from legacy
    // combined baseline files, ensuring a single source of truth when both formats are present.
    //
    FILE *df = fopen(diffsPath, "r");
    if (NULL != df)
    {
        memzero(gAnchorDiffs, sizeof(gAnchorDiffs));
        gAnchorDiffCount  = 0;
        gAnchorDiffNextId = 0;

        while (NULL != fgets(line, sizeof(line), df))
        {
            // diffs: {"id":...,"ts":...,"anchor":"...","old":...,"new":...,"state":...,"modifier":...,
            //         "from_ver":...,"merged_ver":...,"mod_hash":...,"cpu":...,"rip":...,"cr3":...,"ctx_digest":...}
            if (strstr(line, "\"anchor\"") != NULL && strstr(line, "\"old\"") != NULL &&
                strstr(line, "\"new\"") != NULL && strstr(line, "\"state\"") != NULL)
            {
                LIX_RK_ANCHOR_DIFF tmp;
                if (IntLixRkBaselineParseDiffFromJsonLine(line, &tmp) && 0 != tmp.Id)
                {
                    DWORD idx = gAnchorDiffCount % LIX_RK_MAX_ANCHOR_DIFFS;
                    gAnchorDiffs[idx] = tmp;
                    gAnchorDiffCount++;
                    if (tmp.Id >= gAnchorDiffNextId) gAnchorDiffNextId = tmp.Id + 1;
                }
            }
        }

        fclose(df);
    }

    // 重新计算与 Kernel 基址相关的偏移。
    if (gSyscallTableValid && 0 != gKernelBaseT0 && !gSyscallTableBaseOffValid)
    {
        gSyscallTableBaseOff = gSyscallTableBaseT0 - gKernelBaseT0;
        gSyscallTableBaseOffValid = TRUE;
    }
    if (gSyscallTableValid && 0 == gSyscallTableVarGva)
    {
        gSyscallTableVarGva = IntKsymFindByName("sys_call_table", NULL);
    }
    if (gMsrLstarValid && 0 != gKernelBaseT0 && !gMsrLstarOffValid)
    {
        gMsrLstarOff = gMsrLstarT0 - gKernelBaseT0;
        gMsrLstarOffValid = TRUE;
    }

    //
    // Trust chain files are optional; prefer the split files, and fall back to the legacy combined file.
    //
    BOOLEAN loadedAnchorChains = FALSE;
    BOOLEAN loadedModChains    = FALSE;

    FILE *fa = fopen(anchorTrustPath, "r");
    if (NULL != fa)
    {
        loadedAnchorChains = TRUE;
        while (NULL != fgets(line, sizeof(line), fa))
        {
            // anchor trust chain: {"anchor":"X","links":[{"modifier":1,"baseline_ver":2}, ...]}
            if (strstr(line, "\"anchor\"") != NULL && strstr(line, "\"links\"") != NULL)
            {
                char anchor[64] = {0};
                if (1 == sscanf(line, " %*[^\\\"]\"anchor\":\"%63[^\"]\"", anchor))
                {
                    LIX_RK_ANCHOR_TRUST_CHAIN *c = IntLixRkBaselineGetOrCreateTrustChain(anchor);
                    if (NULL != c)
                    {
                        c->LinkCount = 0;
                        const char *p = line;
                        while (NULL != (p = strstr(p, "\"modifier\"")) && c->LinkCount < LIX_RK_MAX_TRUST_CHAIN_LEN)
                        {
                            unsigned long long mod = 0, bver = 0;
                            if (2 == sscanf(p, " %*[^0-9]%llu%*[^0-9]%llu", &mod, &bver))
                            {
                                c->Links[c->LinkCount].ModifierId = mod;
                                c->Links[c->LinkCount].BaselineVer = bver;
                                c->LinkCount++;
                            }
                            p++;
                        }
                    }
                }
            }
        }
        fclose(fa);
    }

    FILE *fm = fopen(modTrustPath, "r");
    if (NULL != fm)
    {
        loadedModChains = TRUE;
        while (NULL != fgets(line, sizeof(line), fm))
        {
            // modifier trust chain: {"modifier":X,"links":[{"anchor":"...","baseline_ver":...}, ...]}
            if (strstr(line, "\"modifier\"") != NULL && strstr(line, "\"links\"") != NULL &&
                strstr(line, "\"anchor\"") != NULL)
            {
                unsigned long long modid = 0;
                if (1 == sscanf(line, " %*[^0-9]%llu", &modid) && 0 != modid)
                {
                    LIX_RK_MOD_TRUST_CHAIN *c = IntLixRkBaselineGetOrCreateModChain(modid);
                    if (NULL != c)
                    {
                        c->LinkCount = 0;
                        const char *p = line;
                        while (NULL != (p = strstr(p, "\"anchor\"")) && c->LinkCount < LIX_RK_MAX_MOD_TRUST_LINKS)
                        {
                            char an[64] = {0};
                            unsigned long long bver = 0;
                            if (2 == sscanf(p, " %*[^\\\"]\"anchor\":\"%31[^\"]\"%*[^0-9]%llu", an, &bver))
                            {
                                IntLixRkSafeCopyTrunc(c->Links[c->LinkCount].AnchorName,
                                                      sizeof(c->Links[c->LinkCount].AnchorName),
                                                      an);
                                c->Links[c->LinkCount].BaselineVer = bver;
                                c->LinkCount++;
                            }
                            p++;
                        }
                    }
                }
            }
        }
        fclose(fm);
    }

    // 若成功加载了 modifier 信任链，则将相应 modifier 的 TrustState 与信任链对齐（视作已被采纳/可信）。
    if (loadedModChains)
    {
        for (DWORD i = 0; i < gModChainCount; i++)
        {
            const LIX_RK_MOD_TRUST_CHAIN *c = &gModChains[i];
            if (0 == c->ModifierId || 0 == c->LinkCount)
            {
                continue;
            }

            LIX_RK_MODIFIER *mod = IntLixRkBaselineFindModifierByIdMutable(c->ModifierId);
            if (NULL == mod)
            {
                continue;
            }

            // 保留 kernel/suspect 的显式标记，其余视为已审核通过（Benign）。
            if (mod->TrustState != lixRkModifierTrustKernel &&
                mod->TrustState != lixRkModifierTrustSuspect)
            {
                mod->TrustState = lixRkModifierTrustBenign;
            }
        }
    }

    // Legacy combined trust file fallback.
    if (!loadedAnchorChains || !loadedModChains)
    {
        FILE *fl = fopen(LinkPath, "r");
        if (NULL != fl)
        {
            while (NULL != fgets(line, sizeof(line), fl))
            {
                // anchor trust chain: {"anchor":"X","links":[{"modifier":1,"baseline_ver":2}, ...]}
                if (strstr(line, "\"anchor\"") != NULL && strstr(line, "\"links\"") != NULL)
                {
                    char anchor[64] = {0};
                    if (1 == sscanf(line, " %*[^\\\"]\"anchor\":\"%63[^\"]\"", anchor))
                    {
                        LIX_RK_ANCHOR_TRUST_CHAIN *c = IntLixRkBaselineGetOrCreateTrustChain(anchor);
                        if (NULL != c)
                        {
                            c->LinkCount = 0;
                            const char *p = line;
                            while (NULL != (p = strstr(p, "\"modifier\"")) && c->LinkCount < LIX_RK_MAX_TRUST_CHAIN_LEN)
                            {
                                unsigned long long mod = 0, bver = 0;
                                if (2 == sscanf(p, " %*[^0-9]%llu%*[^0-9]%llu", &mod, &bver))
                                {
                                    c->Links[c->LinkCount].ModifierId = mod;
                                    c->Links[c->LinkCount].BaselineVer = bver;
                                    c->LinkCount++;
                                }
                                p++;
                            }
                        }
                    }
                }
                // modifier trust chain: {"modifier":X,"links":[{"anchor":"...","baseline_ver":...}, ...]}
                else if (strstr(line, "\"modifier\"") != NULL && strstr(line, "\"links\"") != NULL &&
                         strstr(line, "\"anchor\"") != NULL)
                {
                    unsigned long long modid = 0;
                    if (1 == sscanf(line, " %*[^0-9]%llu", &modid) && 0 != modid)
                    {
                        LIX_RK_MOD_TRUST_CHAIN *c = IntLixRkBaselineGetOrCreateModChain(modid);
                        if (NULL != c)
                        {
                            c->LinkCount = 0;
                            const char *p = line;
                            while (NULL != (p = strstr(p, "\"anchor\"")) && c->LinkCount < LIX_RK_MAX_MOD_TRUST_LINKS)
                            {
                                char an[64] = {0};
                                unsigned long long bver = 0;
                                if (2 == sscanf(p, " %*[^\\\"]\"anchor\":\"%31[^\"]\"%*[^0-9]%llu", an, &bver))
                                {
                                    IntLixRkSafeCopyTrunc(c->Links[c->LinkCount].AnchorName,
                                                          sizeof(c->Links[c->LinkCount].AnchorName),
                                                          an);
                                    c->Links[c->LinkCount].BaselineVer = bver;
                                    c->LinkCount++;
                                }
                                p++;
                            }
                        }
                    }
                }
            }
            fclose(fl);
        }
    }

    LOG("[LIX-RK-BL] Baseline loaded from '%s', diffs '%s', trust '%s'/'%s'\n",
        BaselinePath, diffsPath, anchorTrustPath, modTrustPath);
    // 加载外部基线后自动启用静态锚点检测，无需手工 !rk_bl_enable。
    IntLixRkBaselineSetEnabled(TRUE);

    // Inline-hook EXEC 行为跟踪保持为“可选能力”，不在 load 时强制打开（由 profile/调试命令控制）。

    return INT_STATUS_SUCCESS;
}

INTSTATUS
IntLixRkBaselineSave(
    _In_opt_z_ const char *BaselinePath,
    _In_opt_z_ const char *LinkPath
    )
{
    char bp[256] = {0}, lp[256] = {0};
    if (NULL != BaselinePath && '\0' != BaselinePath[0])
    {
        strncpy(bp, BaselinePath, sizeof(bp) - 1);
    }
    else
    {
        snprintf(bp, sizeof(bp), "%s/baseline.json", LIX_RK_BASELINE_DEFAULT_DIR);
    }

    if (NULL != LinkPath && '\0' != LinkPath[0])
    {
        strncpy(lp, LinkPath, sizeof(lp) - 1);
    }
    else
    {
        snprintf(lp, sizeof(lp), "%s/trust_chains.json", LIX_RK_TRUST_LINK_DEFAULT_DIR);
    }

    return IntLixRkBaselineSaveInternal(bp, lp);
}

INTSTATUS
IntLixRkBaselineLoad(
    _In_opt_z_ const char *BaselinePath,
    _In_opt_z_ const char *LinkPath
    )
{
    char bp[256] = {0}, lp[256] = {0};
    if (NULL != BaselinePath && '\0' != BaselinePath[0])
    {
        strncpy(bp, BaselinePath, sizeof(bp) - 1);
    }
    else
    {
        snprintf(bp, sizeof(bp), "%s/baseline.json", LIX_RK_BASELINE_DEFAULT_DIR);
    }

    if (NULL != LinkPath && '\0' != LinkPath[0])
    {
        strncpy(lp, LinkPath, sizeof(lp) - 1);
    }
    else
    {
        snprintf(lp, sizeof(lp), "%s/trust_chains.json", LIX_RK_TRUST_LINK_DEFAULT_DIR);
    }

    return IntLixRkBaselineLoadInternal(bp, lp);
}
