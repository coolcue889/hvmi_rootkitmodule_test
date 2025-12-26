#!/usr/bin/python
import json
import sys
import subprocess

MISSING_DWORD = 0xFFFFFFFF


def get_struct_field(input_dict, struct_name, field_name, default=MISSING_DWORD):
    struct = input_dict.get(struct_name)
    if not isinstance(struct, dict):
        return default

    if field_name not in struct:
        return default

    return struct[field_name]


def add_if_present(a, b, missing=MISSING_DWORD):
    if a == missing or b == missing:
        return missing
    return a + b


bindings = [
		{
			"IntroName": "Info",
			"KernelName": None,
        "Fields": [
        {
            "IntroName": "ThreadSize",
            "Lambda": (lambda input_dict: input_dict["__THREAD_SIZE__"])
        },
        {
            "IntroName": "HasModuleLayout",
            "Lambda" : (lambda input_dict: "core_layout" in input_dict["struct module"])
        },
        {
            "IntroName": "HasVdsoImageStruct",
            "Lambda": (lambda input_dict: input_dict["__HAS_VDSO_IMAGE__"])
        },
        {
            "IntroName": "HasSmallSlack",
            "Value": 0,
            "Comment": "Unused."
        },
        {
            "IntroName": "HasKsymRelative",
            "Config": "CONFIG_KALLSYMS_BASE_RELATIVE",
        },
        {
            "IntroName": "HasKsymAbsolutePercpu",
            "Config": "CONFIG_KALLSYMS_ABSOLUTE_PERCPU",
        },
        {
            "IntroName": "HasKsymSize",
            "Lambda": (lambda input_dict: input_dict["__HAS_KSYM_SIZE__"])
        },
        {
            "IntroName": "HasAlternateSyscall",
            "Lambda": (lambda input_dict: input_dict["__HAS_ALTERNATE_SYSCALL__"])
        },
        {
            "IntroName": "HasVmaAdjustExpand",
            "Value": 0,
            "Comment": "Unused."
        },
        {
            "IntroName": "HasVdsoFixed",
            "Config": "CONFIG_X86_VSYSCALL_EMULATION"
        },
        {
            "IntroName": "HasKsymReducedSize",
            "Lambda": (lambda input_dict: input_dict["__HAS_KSYM_REDUCED_SIZE__"])
        }
        ]
	},
	{
        "IntroName": "Module",
        "KernelName": "struct module",
        "Fields": [
			{
				"IntroName": "Sizeof",
				"KernelName": "sizeof",
			},
			{
				"IntroName": "ListOffset",
				"KernelName": "list",
			},
			{
				"IntroName": "NameOffset",
				"KernelName": "name",
			},
			{
				"IntroName": "SymbolsOffset",
				"KernelName": "syms",
			},
			{
				"IntroName": "NumberOfSymbolsOffset",
				"KernelName": "num_syms",
			},
			{
				"IntroName": "GplSymbolsOffset",
				"KernelName": "gpl_syms",
			},
			{
				"IntroName": "NumberOfGplSymbolsOffset",
				"KernelName": "num_gpl_syms",
			},
			{
				"IntroName": "InitOffset",
				"KernelName": "init",
			},
			{
				"IntroName": "ModuleInitOffset",
				"KernelName": "module_init",
			},
			{
				"IntroName": "ModuleCoreOffset",
				"KernelName": "module_core",
			},
			{
				"IntroName": "InitSizeOffset",
				"KernelName": "init_size",
			},
			{
				"IntroName": "CoreSizeOffset",
				"KernelName": "core_size",
			},
			{
				"IntroName": "InitTextSizeOffset",
				"KernelName": "init_text_size",
			},
			{
				"IntroName": "CoreTextSizeOffset",
				"KernelName": "core_text_size",
			},
			{
				"IntroName": "InitRoSizeOffset",
				"KernelName": "init_ro_size",
			},
			{
				"IntroName": "CoreRoSizeOffset",
				"KernelName": "core_ro_size",
			},
			{
				"IntroName": "CoreLayoutOffset",
				"KernelName": "core_layout",
			},
			{
				"IntroName": "InitLayoutOffset",
				"KernelName": "init_layout",
			},
            {
                "IntroName": "StateOffset",
                "KernelName": "state",
            },
            {
                "IntroName": "MkobjOffset",
                "KernelName": "mkobj",
            },
        ]
    },
    {
        "IntroName": "ModuleKobject",
        "KernelName": "struct module_kobject",
        "Fields": [
            {
                "IntroName": "KobjOffset",
                "KernelName": "kobj",
            },
        ]
    },
    {
        "IntroName": "Kobject",
        "KernelName": "struct kobject",
        "Fields": [
            {
                "IntroName": "NameOffset",
                "KernelName": "name",
            },
            {
                "IntroName": "ParentOffset",
                "KernelName": "parent",
            },
        ]
    },
	{
		"IntroName": "Binprm",
		"KernelName": "struct linux_binprm",
		"Fields": [
			{
				"IntroName": "Sizeof",
				"KernelName": "sizeof",
			},
			{
				"IntroName": "MmOffset",
				"KernelName": "mm",
			},
			{
				"IntroName": "FileOffset",
				"KernelName": "file",
			},
			{
				"IntroName": "CredOffset",
				"KernelName": "cred",
			},
			{
				"IntroName": "FilenameOffset",
				"KernelName": "filename",
			},
			{
				"IntroName": "InterpOffset",
				"KernelName": "interp",
			},
			{
				"IntroName": "Vma",
				"KernelName": "vma",
			},
			{
				"IntroName": "Argc",
				"KernelName": "argc",
			},
		]
	},
	{
		"IntroName": "Vma",
		"KernelName": "struct vm_area_struct",
		"Fields": [
			{
				"IntroName": "VmaStartOffset",
				"KernelName": "vm_start",
			},
			{
				"IntroName": "VmaEndOffset",
				"KernelName": "vm_end",
			},
			{
				"IntroName": "VmNextOffset",
				"KernelName": "vm_next",
			},
			{
				"IntroName": "VmPrevOffset",
				"KernelName": "vm_prev",
			},
			{
				"IntroName": "MmOffset",
				"KernelName": "vm_mm",
			},
			{
				"IntroName": "FlagsOffset",
				"KernelName": "vm_flags",
			},
			{
				"IntroName": "FileOffset",
				"KernelName": "vm_file",
			},
			{
				"IntroName": "RbNodeOffset",
				"KernelName": "vm_rb",
			},
		]
	},
	{
		"IntroName": "Dentry",
		"KernelName": "struct dentry",
		"Fields": [
			{
				"IntroName": "ParentOffset",
				"KernelName": "d_parent",
			},
			{
				"IntroName": "NameOffset",
				"KernelName": "d_name",
			},
			{
				"IntroName": "DinameOffset",
				"KernelName": "d_iname",
			},
			{
				"IntroName": "InodeOffset",
				"KernelName": "d_inode",
			},
		]
	},
	{
		"IntroName": "MmStruct",
		"KernelName": "struct mm_struct",
		"Fields": [
			{
				"IntroName": "PgdOffset",
				"KernelName": "pgd",
			},
			{
				"IntroName": "MmUsersOffset",
				"KernelName": "mm_users",
			},
			{
				"IntroName": "MmCountOffset",
				"KernelName": "mm_count",
			},
			{
				"IntroName": "MmListOffset",
				"KernelName": "mmlist",
			},
			{
				"IntroName": "StartCodeOffset",
				"KernelName": "start_code",
			},
			{
				"IntroName": "EndCodeOffset",
				"KernelName": "end_code",
			},
			{
				"IntroName": "StartDataOffset",
				"KernelName": "start_data",
			},
			{
				"IntroName": "EndDataOffset",
				"KernelName": "end_data",
			},
			{
				"IntroName": "FlagsOffset",
				"KernelName": "flags",
			},
			{
				"IntroName": "ExeFileOffset",
				"KernelName": "exe_file",
			},
			{
				"IntroName": "VmaOffset",
				"KernelName": "mmap",
			},
			{
				"IntroName": "StartStack",
				"KernelName": "start_stack",
			},
			{
				"IntroName": "RbNodeOffset",
				"KernelName": "mm_rb",
			},
		]
	},
	{
		"IntroName": "TaskStruct",
		"KernelName": "struct task_struct",
		"Fields": [
			{
				"IntroName": "StackOffset",
				"KernelName": "stack",
			},
			{
				"IntroName": "UsageOffset",
				"KernelName": "usage",
			},
			{
				"IntroName": "FlagsOffset",
				"KernelName": "flags",
			},
			{
				"IntroName": "TasksOffset",
				"KernelName": "tasks",
			},
			{
				"IntroName": "PidOffset",
				"KernelName": "pid",
			},
			{
				"IntroName": "TgidOffset",
				"KernelName": "tgid",
			},
			{
				"IntroName": "RealParentOffset",
				"KernelName": "real_parent",
			},
			{
				"IntroName": "ParentOffset",
				"KernelName": "parent",
			},
			{
				"IntroName": "MmOffset",
				"KernelName": "mm",
			},
			{
				"IntroName": "StartTimeOffset",
				"KernelName": "start_time",
			},
			{
				"IntroName": "CommOffset",
				"KernelName": "comm",
			},
			{
				"IntroName": "SignalOffset",
				"KernelName": "signal",
			},
			{
				"IntroName": "ExitCodeOffset",
				"KernelName": "exit_code",
			},
			{
				"IntroName": "ThreadNodeOffset",
				"KernelName": "thread_node",
			},
			{
				"IntroName": "ThreadGroupOffset",
				"KernelName": "thread_group",
			},
			{
				"IntroName": "CredOffset",
				"KernelName": "cred",
			},
			{
				"IntroName": "FsOffset",
				"KernelName": "fs",
			},
			{
				"IntroName": "FilesOffset",
				"KernelName": "files",
			},
			{
				"IntroName": "NsProxyOffset",
				"KernelName": "nsproxy",
			},
			{
				"IntroName": "GroupLeader",
				"KernelName": "group_leader",
			},
			{
				"IntroName": "ExitSignal",
				"KernelName": "exit_signal",
			},
            {
                "IntroName": "InExecve",
                "KernelName": "in_execve"
            },
            {
                "IntroName": "InExecveBit",
                "Lambda": (lambda input_dict: get_bit_pos(input_dict, "struct task_struct", "in_execve"))
            },
            {
                "IntroName": "ThreadStructSp",
                "Lambda": (lambda input_dict: input_dict["struct thread_struct"]["sp"])
            },
			{
				"IntroName": "AltStackSp",
				"KernelName": "sas_ss_sp",
			},
		]
	},
	{
		"IntroName": "Fs",
		"KernelName": "struct fs_struct",
		"Fields": [
			{
				"IntroName": "Sizeof",
				"KernelName": "sizeof",
			},
			{
				"IntroName": "RootOffset",
				"KernelName": "root",
			},
			{
				"IntroName": "PwdOffset",
				"KernelName": "pwd",
			},
		]
	},
	{
		"IntroName": "FdTable",
		"KernelName": "struct fdtable",
		"Fields": [
			{
				"IntroName": "MaxFdsOffset",
				"KernelName": "max_fds",
			},
			{
				"IntroName": "FdOffset",
				"KernelName": "fd",
			},
		]
	},
	{
		"IntroName": "Files",
		"KernelName": "struct files_struct",
		"Fields": [
			{
				"IntroName": "Sizeof",
				"KernelName": "sizeof",
			},
			{
				"IntroName": "FdtOffset",
				"KernelName": "fdt",
			},
		]
	},
	{
		"IntroName": "Inode",
		"KernelName": "struct inode",
		"Fields": [
			{
				"IntroName": "Sizeof",
				"KernelName": "sizeof",
			},
			{
				"IntroName": "ImodeOffset",
				"KernelName": "i_mode",
			},
			{
				"IntroName": "UidOffset",
				"KernelName": "i_uid",
			},
			{
				"IntroName": "GidOffset",
				"KernelName": "i_gid",
			},
		]
	},
	{
		"IntroName": "Socket",
		"KernelName": "struct socket",
		"Fields": [
			{
				"IntroName": "StateOffset",
				"KernelName": "state",
			},
			{
				"IntroName": "TypeOffset",
				"KernelName": "type",
			},
			{
				"IntroName": "FlagsOffset",
				"KernelName": "flags",
			},
			{
				"IntroName": "SkOffset",
				"KernelName": "sk",
			},
		]
	},
	{
		"IntroName": "Sock",
		"KernelName": "struct sock_common",
		"Fields": [
			{
				"IntroName": "Sizeof",
				"KernelName": "sizeof",
			},
			{
				"IntroName": "NumOffset",
				"KernelName": "skc_num",
			},
			{
				"IntroName": "DportOffset",
				"KernelName": "skc_dport",
			},
			{
				"IntroName": "DaddrOffset",
				"KernelName": "skc_daddr",
			},
			{
				"IntroName": "RcvSaddrOffset",
				"KernelName": "skc_rcv_saddr",
			},
			{
				"IntroName": "FamilyOffset",
				"KernelName": "skc_family",
			},
			{
				"IntroName": "StateOffset",
				"KernelName": "skc_state",
			},
			{
				"IntroName": "ProtoOffset",
				"KernelName": "skc_prot",
			},
			{
				"IntroName": "V6DaddrOffset",
				"KernelName": "skc_v6_daddr",
			},
			{
				"IntroName": "V6RcvSaddrOffset",
				"KernelName": "skc_v6_rcv_saddr",
			},
		]
	},
	{
		"IntroName": "Cred",
		"KernelName": "struct cred",
		"Fields": [
			{
				"IntroName": "Sizeof",
				"KernelName": "sizeof",
			},
			{
				"IntroName": "UsageOffset",
				"KernelName": "usage",
			},
			{
				"IntroName": "RcuOffset",
				"KernelName": "rcu",
			},
			{
				"IntroName": "UidOffset",
				"KernelName": "uid",
			},
			{
				"IntroName": "GidOffset",
				"KernelName": "gid",
			},
			{
				"IntroName": "SuidOffset",
				"KernelName": "suid",
			},
			{
				"IntroName": "SgidOffset",
				"KernelName": "sgid",
			},
			{
				"IntroName": "EuidOffset",
				"KernelName": "euid",
			},
			{
				"IntroName": "EgidOffset",
				"KernelName": "egid",
			},
			{
				"IntroName": "FsuidOffset",
				"KernelName": "fsuid",
			},
			{
				"IntroName": "FsgidOffset",
				"KernelName": "fsgid",
			},
			{
				"IntroName": "SecureBitsOffset",
				"KernelName": "securebits",
			},
			{
				"IntroName": "CapInheritableOffset",
				"KernelName": "cap_inheritable",
			},
			{
				"IntroName": "CapPermittedOffset",
				"KernelName": "cap_permitted",
			},
			{
				"IntroName": "CapEffectiveOffset",
				"KernelName": "cap_effective",
			},
			{
				"IntroName": "CapBsetOffset",
				"KernelName": "cap_bset",
			},
			{
				"IntroName": "CapAmbientOffset",
				"KernelName": "cap_ambient",
			},
			{
				"IntroName": "SecurityOffset",
				"KernelName": "security",
			},
			{
				"IntroName": "UserOffset",
				"KernelName": "user",
			},
			{
				"IntroName": "UserNsOffset",
				"KernelName": "user_ns",
			},
			{
				"IntroName": "GroupInfoOffset",
				"KernelName": "group_info",
			},
		]
	},
	{
		"IntroName": "NsProxy",
		"KernelName": "struct nsproxy",
		"Fields": [
			{
				"IntroName": "CountOffset",
				"KernelName": "count",
			},
			{
				"IntroName": "UtsOffset",
				"KernelName": "uts_ns",
			},
			{
				"IntroName": "IpcOffset",
				"KernelName": "ipc_ns",
			},
			{
				"IntroName": "MntOffset",
				"KernelName": "mnt_ns",
			},
			{
				"IntroName": "PidOffset",
				"KernelName": "pid_ns_for_children",
			},
			{
				"IntroName": "NetOffset",
				"KernelName": "net_ns",
			},
		]
	},
	{
		"IntroName": "Ungrouped",
		"KernelName": None,
        "Fields": [
            {
                "IntroName": "FileDentryOffset",
                "Chain": [("struct file", "f_path"), ("struct path", "dentry")]
            },
            {
                "IntroName": "ProtoNameOffset",
                "Chain": [("struct proto", "name")]
            },
            {
                "IntroName": "SignalListHeadOffset",
                "Chain": [("struct signal_struct", "thread_head")]
            },
            {
                "IntroName": "SocketAllocVfsInodeOffset",
                "Chain": [("struct socket_alloc", "vfs_inode")]
            },
            {
                "IntroName": "Running",
                "Lambda": (lambda input_dict: input_dict["__SYSTEM_STATE_RUNNING__"])
            },
            {
                "IntroName": "FilePathOffset",
                "Chain": [("struct file", "f_path")]
            },
            {
                "IntroName": "SignalNrThreadsOffset",
                "Chain": [("struct signal_struct", "nr_threads")]
            },
            {
                # struct rq::cfs
                "IntroName": "RqCfsOffset",
                "Chain": [("struct rq", "cfs")]
            },
            {
                # struct cfs_rq::tasks_timeline
                "IntroName": "CfsRqTasksTimelineOffset",
                "Chain": [("struct cfs_rq", "tasks_timeline")]
            },
            {
                # struct cfs_rq::curr
                "IntroName": "CfsRqCurrOffset",
                "Chain": [("struct cfs_rq", "curr")]
            },
            {
                # struct net::nf
                "IntroName": "InitNetNfOffset",
                "Chain": [("struct net", "nf")]
            },
            {
                # struct netns_nf::hooks_ipv4
                "IntroName": "NetnsNfHooksIpv4Offset",
                "Chain": [("struct netns_nf", "hooks_ipv4")]
            },
            {
                # struct netns_nf::hooks_ipv6
                "IntroName": "NetnsNfHooksIpv6Offset",
                "Chain": [("struct netns_nf", "hooks_ipv6")]
            },
            {
                # struct netns_nf::hooks_arp
                "IntroName": "NetnsNfHooksArpOffset",
                "Chain": [("struct netns_nf", "hooks_arp")]
            },
            {
                # struct netns_nf::hooks_bridge
                "IntroName": "NetnsNfHooksBridgeOffset",
                "Chain": [("struct netns_nf", "hooks_bridge")]
            },
            {
                # struct netns_nf::hooks_decnet
                "IntroName": "NetnsNfHooksDecnetOffset",
                "Chain": [("struct netns_nf", "hooks_decnet")]
            },
            {
                # struct nf_hook_entries::hooks
                "IntroName": "NfHookEntriesHooksOffset",
                "Lambda": (lambda input_dict: input_dict["struct nf_hook_entries"]["hooks"])
            },
            {
                # sizeof(struct nf_hook_entry)
                "IntroName": "NfHookEntrySize",
                "Lambda": (lambda input_dict: input_dict["struct nf_hook_entry"]["sizeof"])
            },
            {
                # struct nf_hook_entry::hook
                "IntroName": "NfHookEntryHookOffset",
                "Lambda": (lambda input_dict: input_dict["struct nf_hook_entry"]["hook"])
            },
            #
            # 若干静态/全局对象相对于内核文本起始 (_stext) 的偏移:
            #  - tcp4_seq_ops / tcp6_seq_ops        (/proc/net/tcp, /proc/net/tcp6 的 seq_operations)
            #  - udp_seq_ops / udp6_seq_ops         (/proc/net/udp, /proc/net/udp6 的 seq_operations)
            #  - proc_modules_operations            (/proc/modules 的 file_operations)
            #  - proc_root_operations               (/proc 根目录的 file_operations)
            #
            # 这些值为 (uintptr)&obj - (uintptr)&_stext, 由运行时通过 gGuest.KernelVa +
            # offset 复原 GVA; 若某符号在当前内核版本不存在, 这里会填 0。
            #
            {
                "IntroName": "Tcp4SeqOpsOffset",
                "Lambda": (lambda input_dict: input_dict.get("__TCP4_SEQ_OPS_OFFSET__", 0))
            },
            {
                "IntroName": "Tcp6SeqOpsOffset",
                "Lambda": (lambda input_dict: input_dict.get("__TCP6_SEQ_OPS_OFFSET__", 0))
            },
            {
                "IntroName": "UdpSeqOpsOffset",
                "Lambda": (lambda input_dict: input_dict.get("__UDP_SEQ_OPS_OFFSET__", 0))
            },
            {
                "IntroName": "Udp6SeqOpsOffset",
                "Lambda": (lambda input_dict: input_dict.get("__UDP6_SEQ_OPS_OFFSET__", 0))
            },
            {
                "IntroName": "ProcModulesFopsOffset",
                "Lambda": (lambda input_dict: input_dict.get("__PROC_MODULES_FOPS_OFFSET__", 0))
            },
            {
                "IntroName": "ProcRootFopsOffset",
	        "Lambda": (lambda input_dict: input_dict.get("__PROC_ROOT_FOPS_OFFSET__", 0))
	    },
	    #
	    # CV‑7: Socket DKOM 相关辅助偏移:
            #  - tcp_hashinfo::hashinfo.ehash / ehash_mask;
            #  - struct inet_ehash_bucket / hlist_nulls_head / hlist_nulls_node 链表字段;
            #  - udp_table::hash / mask 以及 struct udp_hslot::head;
            #  - struct sock::__sk_common.skc_node (或 inet_sock_common.skc_node)。
            #
	    {
	        # offsetof(struct tcp_hashinfo, hashinfo.ehash)
	        "IntroName": "TcpHashinfoEhashOffset",
	        "Lambda": (lambda input_dict: (
	            # Newer kernels may have a wrapper struct tcp_hashinfo containing an inet_hashinfo named "hashinfo".
	            add_if_present(get_struct_field(input_dict, "struct tcp_hashinfo", "hashinfo"),
	                           get_struct_field(input_dict, "struct inet_hashinfo", "ehash"))
	            if "struct tcp_hashinfo" in input_dict
	            # Ubuntu 5.4 (e.g. 5.4.0-150-generic) uses: struct inet_hashinfo tcp_hashinfo;
	            else get_struct_field(input_dict, "struct inet_hashinfo", "ehash")
	        ))
	    },
	    {
	        # offsetof(struct tcp_hashinfo, hashinfo.ehash_mask)
	        "IntroName": "TcpHashinfoEhashMaskOffset",
	        "Lambda": (lambda input_dict: (
	            add_if_present(get_struct_field(input_dict, "struct tcp_hashinfo", "hashinfo"),
	                           get_struct_field(input_dict, "struct inet_hashinfo", "ehash_mask"))
	            if "struct tcp_hashinfo" in input_dict
	            else get_struct_field(input_dict, "struct inet_hashinfo", "ehash_mask")
	        ))
	    },
	    {
	        # sizeof(struct inet_ehash_bucket)
	        "IntroName": "InetEhashBucketSize",
                "Lambda": (lambda input_dict:
                           input_dict.get("struct inet_ehash_bucket", {}).get("sizeof", 0))
            },
	    {
	        # offsetof(struct inet_ehash_bucket, chain)
	        "IntroName": "InetEhashBucketChainOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct inet_ehash_bucket", "chain"))
	    },
	    {
	        # offsetof(struct hlist_nulls_head, first)
	        "IntroName": "HlistNullsHeadFirstOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct hlist_nulls_head", "first"))
	    },
	    {
	        # offsetof(struct hlist_nulls_node, next)
	        "IntroName": "HlistNullsNodeNextOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct hlist_nulls_node", "next"))
	    },
	    {
	        # offsetof(struct udp_table, hash)
	        "IntroName": "UdpTableHashOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct udp_table", "hash"))
	    },
	    {
	        # offsetof(struct udp_table, mask)
	        "IntroName": "UdpTableMaskOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct udp_table", "mask"))
	    },
	    {
	        # offsetof(struct udp_hslot, head)
	        "IntroName": "UdpHslotHeadOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct udp_hslot", "head"))
	    },
	    {
	        # sizeof(struct udp_hslot)
	        "IntroName": "UdpHslotSize",
                "Lambda": (lambda input_dict:
                           input_dict.get("struct udp_hslot", {}).get("sizeof", 0))
            },
	    {
	        # offsetof(struct hlist_head, first)
	        "IntroName": "HlistHeadFirstOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct hlist_head", "first"))
	    },
	    {
	        # offsetof(struct hlist_node, next)
	        "IntroName": "HlistNodeNextOffset",
	        "Lambda": (lambda input_dict:
	                   get_struct_field(input_dict, "struct hlist_node", "next"))
	    },
	    {
	        # offsetof(struct sock, __sk_common.skc_node) 或 __sk_common.skc_nulls_node。
	        "IntroName": "SockSkcNodeOffset",
	        "Lambda": (lambda input_dict: (
	            add_if_present(get_struct_field(input_dict, "struct sock", "__sk_common"),
	                           get_struct_field(input_dict, "struct sock_common", "skc_node"))
	            if get_struct_field(input_dict, "struct sock_common", "skc_node") != MISSING_DWORD
	            else add_if_present(get_struct_field(input_dict, "struct sock", "__sk_common"),
	                                get_struct_field(input_dict, "struct inet_sock_common", "skc_node"))
	        ))
	    },
	    #
	    # CV‑10: LSM hook 视图相关辅助偏移:
	    #  - sizeof(struct security_hook_heads)：视作若干 struct list_head 的数组;
            #  - struct list_head.next/prev/sizeof – 遍历每个 hook 链表;
            #  - struct security_hook_list.list / hook / lsm – 还原 hook 条目并提取回调地址。
            #
            {
                "IntroName": "SecurityHookHeadsSize",
                "Lambda": (lambda input_dict:
                           input_dict.get("struct security_hook_heads", {}).get("sizeof", 0))
            },
            {
                "IntroName": "ListHeadSize",
                "Lambda": (lambda input_dict:
                           input_dict.get("struct list_head", {}).get("sizeof", 0))
            },
            {
                "IntroName": "ListHeadNextOffset",
                "Lambda": (lambda input_dict:
                           get_struct_field(input_dict, "struct list_head", "next"))
            },
            {
                "IntroName": "ListHeadPrevOffset",
                "Lambda": (lambda input_dict:
                           input_dict.get("struct list_head", {}).get("prev", 0))
            },
            {
                "IntroName": "SecurityHookListListOffset",
                "Lambda": (lambda input_dict:
                           get_struct_field(input_dict, "struct security_hook_list", "list"))
            },
            {
                "IntroName": "SecurityHookListHookOffset",
                "Lambda": (lambda input_dict:
                           input_dict.get("struct security_hook_list", {}).get("hook", 0))
            },
            {
                "IntroName": "SecurityHookListLsmOffset",
                "Lambda": (lambda input_dict:
                           input_dict.get("struct security_hook_list", {}).get("lsm", 0))
            },
        ]
	},
]

def get_bit_pos(input_dict, structure, bit):
    # This is a little awkward because we assume the dictionary is sorted. No one can guarantee this. But it works.

    bitfield_offset = input_dict[structure][bit]
    pos = 0
    for member, offset in input_dict[structure].items():
        if member == bit:
            break
        if offset == bitfield_offset:
            pos += 1
        if offset > bitfield_offset:
            raise Exception("Something is wrong.")

    return pos

def is_config_set(cfg_file, config):
    line = "^%s=y$" % config
    return not subprocess.call(['/bin/grep', '-q', line, cfg_file])

def create_bindings(input_dict, config):
    result = []
    for struct in bindings:
        f = []
        for field in struct["Fields"]:
            t = (field["IntroName"],)
            if "Value" in field:
                t += (field["Value"],)
            elif "KernelName" in field:
                try:
                    t += (input_dict[struct["KernelName"]][field["KernelName"]],)
                except KeyError:
                    t += (0, )
                    pass
            elif "Lambda" in field:
                t += (field["Lambda"](input_dict),)
            elif "Config" in field:
                t += (is_config_set(config, field["Config"]),)
            elif "Chain" in field:
                offset = 0
                for level in field["Chain"]:
                    offset += input_dict[level[0]][level[1]]
                t += (offset,)
            else:
                raise Exception("Something is not ok with this: ", field)
            f.append(t)

        result.append((struct["IntroName"], f))
    return result

def generate_hooks(functions):
    result = "hooks:\n"
    for func in functions:
        result += "\t- !intro_update_lix_hook\n"
        result += "\t\tname: " + func + "\n"
        result += "\t\thandler: 0\n\t\tskip_on_boot: 0\n\n"
    return result

def generate_yaml_string(content, version):
    result = "!intro_update_lix_supported_os\n"
    result += "version: " + version + "\n\n"

    result += "fields: !opaque_structures\n\ttype: lix_fields\n\tos_structs:\n"

    for struct in content:
        result += "\t\t" + struct[0] + ": !opaque_fields\n"
        for field in struct[1]:
            result += "\t\t\t" + field[0] + ": 0x%04x%s\n" % (field[1], " # " + field[2] if len(field) > 2 else "")

    return result

def main():
    if len(sys.argv) < 4:
        print("Use %s <input file> <output file> <config file>" % sys.argv[0])
        return

    inp = sys.argv[1]
    outp = sys.argv[2]
    cfg = sys.argv[3]

    if cfg.endswith(".gz"):
        print("Please decompress %s first" % cfg)
        return

    with open(inp, "r") as f:
        input_js = json.load(f)

    bindings = create_bindings(input_js, cfg)

    result = generate_yaml_string(bindings, input_js["_KERNEL_VERSION_"])
    result += generate_hooks(input_js["_FUNCTIONS_"])

    result = result.replace('\t', '    ')

    with open(outp, "w") as f:
        f.write(result)

    print("Output written to %s" % outp)

main()
