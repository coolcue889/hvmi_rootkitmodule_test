	.file	"handlers.c"
	.intel_syntax noprefix
# GNU C17 (Ubuntu 9.4.0-1ubuntu1~20.04.2) version 9.4.0 (x86_64-linux-gnu)
#	compiled by GNU C version 9.4.0, GMP version 6.2.0, MPFR version 4.0.2, MPC version 1.1.0, isl version isl-0.22.1-GMP

# GGC heuristics: --param ggc-min-expand=100 --param ggc-min-heapsize=131072
# options passed:  -I ../../../../../include/public/
# -imultiarch x86_64-linux-gnu handlers.c -m64 -masm=intel
# -mgeneral-regs-only -march=nehalem -Os -Wall -Wextra
# -Wno-unused-parameter -fverbose-asm -ffreestanding -fno-jump-tables -fPIE
# -fomit-frame-pointer -fno-stack-protector -fasynchronous-unwind-tables
# -Wformat-security -fstack-clash-protection -fcf-protection
# options enabled:  -fPIC -fPIE -faggressive-loop-optimizations
# -fassume-phsa -fasynchronous-unwind-tables -fauto-inc-dec
# -fbranch-count-reg -fcaller-saves -fcode-hoisting
# -fcombine-stack-adjustments -fcommon -fcompare-elim -fcprop-registers
# -fcrossjumping -fcse-follow-jumps -fdefer-pop
# -fdelete-null-pointer-checks -fdevirtualize -fdevirtualize-speculatively
# -fdwarf2-cfi-asm -fearly-inlining -feliminate-unused-debug-types
# -fexpensive-optimizations -fforward-propagate -ffp-int-builtin-inexact
# -ffunction-cse -fgcse -fgcse-lm -fgnu-runtime -fgnu-unique
# -fguess-branch-probability -fhoist-adjacent-loads -fident -fif-conversion
# -fif-conversion2 -findirect-inlining -finline -finline-atomics
# -finline-functions -finline-functions-called-once
# -finline-small-functions -fipa-bit-cp -fipa-cp -fipa-icf
# -fipa-icf-functions -fipa-icf-variables -fipa-profile -fipa-pure-const
# -fipa-ra -fipa-reference -fipa-reference-addressable -fipa-sra
# -fipa-stack-alignment -fipa-vrp -fira-hoist-pressure
# -fira-share-save-slots -fira-share-spill-slots
# -fisolate-erroneous-paths-dereference -fivopts -fkeep-static-consts
# -fleading-underscore -flifetime-dse -flra-remat -flto-odr-type-merging
# -fmath-errno -fmerge-constants -fmerge-debug-strings
# -fmove-loop-invariants -fomit-frame-pointer -foptimize-sibling-calls
# -fpartial-inlining -fpeephole -fpeephole2 -fplt -fprefetch-loop-arrays
# -free -freg-struct-return -freorder-blocks -freorder-blocks-and-partition
# -freorder-functions -frerun-cse-after-loop
# -fsched-critical-path-heuristic -fsched-dep-count-heuristic
# -fsched-group-heuristic -fsched-interblock -fsched-last-insn-heuristic
# -fsched-rank-heuristic -fsched-spec -fsched-spec-insn-heuristic
# -fsched-stalled-insns-dep -fschedule-fusion -fschedule-insns2
# -fsemantic-interposition -fshow-column -fshrink-wrap
# -fshrink-wrap-separate -fsigned-zeros -fsplit-ivs-in-unroller
# -fsplit-wide-types -fssa-backprop -fssa-phiopt -fstack-clash-protection
# -fstdarg-opt -fstore-merging -fstrict-aliasing
# -fstrict-volatile-bitfields -fsync-libcalls -fthread-jumps
# -ftoplevel-reorder -ftrapping-math -ftree-bit-ccp -ftree-builtin-call-dce
# -ftree-ccp -ftree-ch -ftree-coalesce-vars -ftree-copy-prop -ftree-cselim
# -ftree-dce -ftree-dominator-opts -ftree-dse -ftree-forwprop -ftree-fre
# -ftree-loop-if-convert -ftree-loop-im -ftree-loop-ivcanon
# -ftree-loop-optimize -ftree-parallelize-loops= -ftree-phiprop -ftree-pre
# -ftree-pta -ftree-reassoc -ftree-scev-cprop -ftree-sink -ftree-slsr
# -ftree-sra -ftree-switch-conversion -ftree-tail-merge -ftree-ter
# -ftree-vrp -funit-at-a-time -funwind-tables -fverbose-asm
# -fzero-initialized-in-bss -m128bit-long-double -m64 -malign-stringops
# -mavx256-split-unaligned-load -mavx256-split-unaligned-store -mcx16
# -mfp-ret-in-387 -mfxsr -mgeneral-regs-only -mglibc -mieee-fp
# -mlong-double-80 -mno-fancy-math-387 -mno-sse4 -mpopcnt -mpush-args
# -mred-zone -msahf -mstv -mtls-direct-seg-refs -mvzeroupper

	.text
	.align 16
	.type	vmcall, @function
vmcall:
.LFB1:
	.cfi_startproc
	mov	eax, edi	#, tmp102
	push	rdi	#
	.cfi_def_cfa_offset 16
	.cfi_offset 5, -16
	push	rsi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 4, -24
	push	rbx	#
	.cfi_def_cfa_offset 32
	.cfi_offset 3, -32
	mov	rbx, rax	#,
# handlers.c:143:     return  (hypercall_info.Detours[id].EnableOptions == -1ULL)
	imul	rax, rax, 88	# tmp89, id,
# handlers.c:150: {
	push	rcx	#
	.cfi_def_cfa_offset 40
	.cfi_offset 2, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
# handlers.c:143:     return  (hypercall_info.Detours[id].EnableOptions == -1ULL)
	lea	rdx, hypercall_info[rip]	# tmp87,
	mov	rsi, QWORD PTR 96[rdx+rax]	# _8, hypercall_info.Detours[id_5(D)].EnableOptions
# handlers.c:144:         || ((hypercall_info.Detours[id].EnableOptions & hypercall_info.ProtectionOptions) != 0);
	cmp	rsi, -1	# _8,
	je	.L2	#,
# handlers.c:151:     if (!is_detour_enabled(id)) {
	and	rsi, QWORD PTR hypercall_info[rip]	# <retval>, hypercall_info.ProtectionOptions
	je	.L1	#,
.L2:
# handlers.c:157:     asm volatile("vmcall" : "+S" (_out_param), "+a"(_out_value) : "D"(24), "b"(id): );
	xor	esi, esi	# _out_param
	mov	eax, 34	# _out_value,
	mov	edi, 24	# tmp95,
#APP
# 157 "handlers.c" 1
	vmcall	
# 0 "" 2
# handlers.c:160:     volatile struct inactive_task_frame _reserved = { 0 };
#NO_APP
	lea	rdi, -56[rsp]	# tmp98,
	mov	ecx, 14	# tmp100,
	xor	eax, eax	# tmp99
	rep stosd
.L1:
# handlers.c:164: }
	pop	rdx	#
	.cfi_def_cfa_offset 40
	mov	rax, rsi	#, <retval>
	pop	rcx	#
	.cfi_def_cfa_offset 32
	pop	rbx	#
	.cfi_def_cfa_offset 24
	pop	rsi	#
	.cfi_def_cfa_offset 16
	pop	rdi	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE1:
	.size	vmcall, .-vmcall
	.align 16
	.globl	d_path
	.type	d_path, @function
d_path:
.LFB2:
	.cfi_startproc
	endbr64	
	push	r11	#
	.cfi_def_cfa_offset 16
	.cfi_offset 11, -16
	push	r10	#
	.cfi_def_cfa_offset 24
	.cfi_offset 10, -24
	push	r9	#
	.cfi_def_cfa_offset 32
	.cfi_offset 9, -32
	push	r8	#
	.cfi_def_cfa_offset 40
	.cfi_offset 8, -40
	push	rdi	#
	.cfi_def_cfa_offset 48
	.cfi_offset 5, -48
	push	rsi	#
	.cfi_def_cfa_offset 56
	.cfi_offset 4, -56
	push	rcx	#
	.cfi_def_cfa_offset 64
	.cfi_offset 2, -64
	push	rdx	#
	.cfi_def_cfa_offset 72
	.cfi_offset 1, -72
	sub	rsp, 8	#,
	.cfi_def_cfa_offset 80
# handlers.c:170:     void *path = (void *)((unsigned long)hypercall_info.OsSpecificFields.PercpuMemPtr + (current_cpu * PAGE_SIZE));
	mov	esi, DWORD PTR hypercall_info[rip+3796]	# hypercall_info.OsSpecificFields.CurrentCpuOffset, hypercall_info.OsSpecificFields.CurrentCpuOffset
#APP
# 170 "handlers.c" 1
	mov esi, gs:[rsi]	# ret, hypercall_info.OsSpecificFields.CurrentCpuOffset
# 0 "" 2
# handlers.c:172:     return hypercall_info.OsSpecificFields.DPathFnPtr(path_struct, path, PAGE_SIZE);
#NO_APP
	mov	edx, 4096	#,
# handlers.c:170:     void *path = (void *)((unsigned long)hypercall_info.OsSpecificFields.PercpuMemPtr + (current_cpu * PAGE_SIZE));
	sal	esi, 12	#,
# handlers.c:170:     void *path = (void *)((unsigned long)hypercall_info.OsSpecificFields.PercpuMemPtr + (current_cpu * PAGE_SIZE));
	add	rsi, QWORD PTR hypercall_info[rip+3800]	# path, hypercall_info.OsSpecificFields.PercpuMemPtr
# handlers.c:172:     return hypercall_info.OsSpecificFields.DPathFnPtr(path_struct, path, PAGE_SIZE);
	call	[QWORD PTR hypercall_info[rip+3808]]	# hypercall_info.OsSpecificFields.DPathFnPtr
# handlers.c:173: }
	add	rsp, 8	#,
	.cfi_def_cfa_offset 72
	pop	rdx	#
	.cfi_def_cfa_offset 64
	pop	rcx	#
	.cfi_def_cfa_offset 56
	pop	rsi	#
	.cfi_def_cfa_offset 48
	pop	rdi	#
	.cfi_def_cfa_offset 40
	pop	r8	#
	.cfi_def_cfa_offset 32
	pop	r9	#
	.cfi_def_cfa_offset 24
	pop	r10	#
	.cfi_def_cfa_offset 16
	pop	r11	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE2:
	.size	d_path, .-d_path
	.align 16
	.globl	_memcpy
	.type	_memcpy, @function
_memcpy:
.LFB3:
	.cfi_startproc
	endbr64	
	push	rdi	#
	.cfi_def_cfa_offset 16
	.cfi_offset 5, -16
	mov	rax, rdi	# dest, tmp89
	push	rsi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 4, -24
	push	rcx	#
	.cfi_def_cfa_offset 32
	.cfi_offset 2, -32
# handlers.c:182:     while (len--)
	xor	ecx, ecx	# ivtmp.139
# handlers.c:178: {
	push	rdx	#
	.cfi_def_cfa_offset 40
	.cfi_offset 1, -40
.L15:
# handlers.c:182:     while (len--)
	cmp	rdx, rcx	# len, ivtmp.139
	je	.L18	#,
# handlers.c:184:         *d++ = *s++;
	mov	dil, BYTE PTR [rsi+rcx]	# _1, MEM[base: src_7(D), index: ivtmp.139_14, offset: 0B]
# handlers.c:184:         *d++ = *s++;
	mov	BYTE PTR [rax+rcx], dil	# MEM[base: dest_6(D), index: ivtmp.139_14, offset: 0B], _1
	inc	rcx	# ivtmp.139
	jmp	.L15	#
.L18:
# handlers.c:188: }
	pop	rdx	#
	.cfi_def_cfa_offset 32
	pop	rcx	#
	.cfi_def_cfa_offset 24
	pop	rsi	#
	.cfi_def_cfa_offset 16
	pop	rdi	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE3:
	.size	_memcpy, .-_memcpy
	.align 16
	.globl	store_regs
	.type	store_regs, @function
store_regs:
.LFB4:
	.cfi_startproc
	endbr64	
	push	rdi	#
	.cfi_def_cfa_offset 16
	.cfi_offset 5, -16
	push	rsi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 4, -24
	push	rdx	#
	.cfi_def_cfa_offset 32
	.cfi_offset 1, -32
	push	rax	#
	.cfi_def_cfa_offset 40
	.cfi_offset 0, -40
	sub	rsp, 224	#,
	.cfi_def_cfa_offset 264
# handlers.c:196:     regs.Rax = __read_reg("rax");
#APP
# 196 "handlers.c" 1
	mov rax, rax	# val
	
# 0 "" 2
# handlers.c:196:     regs.Rax = __read_reg("rax");
#NO_APP
	mov	QWORD PTR [rsp], rax	# regs.Rax, val
# handlers.c:197:     regs.Rcx = __read_reg("rcx");
#APP
# 197 "handlers.c" 1
	mov rax, rcx	# val
	
# 0 "" 2
# handlers.c:197:     regs.Rcx = __read_reg("rcx");
#NO_APP
	mov	QWORD PTR 8[rsp], rax	# regs.Rcx, val
# handlers.c:198:     regs.Rdx = __read_reg("rdx");
#APP
# 198 "handlers.c" 1
	mov rax, rdx	# val
	
# 0 "" 2
# handlers.c:198:     regs.Rdx = __read_reg("rdx");
#NO_APP
	mov	QWORD PTR 16[rsp], rax	# regs.Rdx, val
# handlers.c:199:     regs.Rbx = __read_reg("rbx");
#APP
# 199 "handlers.c" 1
	mov rax, rbx	# val
	
# 0 "" 2
# handlers.c:199:     regs.Rbx = __read_reg("rbx");
#NO_APP
	mov	QWORD PTR 24[rsp], rax	# regs.Rbx, val
# handlers.c:200:     regs.Rsp = __read_reg("rsp");
#APP
# 200 "handlers.c" 1
	mov rax, rsp	# val
	
# 0 "" 2
# handlers.c:200:     regs.Rsp = __read_reg("rsp");
#NO_APP
	mov	QWORD PTR 32[rsp], rax	# regs.Rsp, val
# handlers.c:201:     regs.Rbp = __read_reg("rbp");
#APP
# 201 "handlers.c" 1
	mov rax, rbp	# val
	
# 0 "" 2
# handlers.c:201:     regs.Rbp = __read_reg("rbp");
#NO_APP
	mov	QWORD PTR 40[rsp], rax	# regs.Rbp, val
# handlers.c:202:     regs.Rsi = __read_reg("rsi");
#APP
# 202 "handlers.c" 1
	mov rax, rsi	# val
	
# 0 "" 2
# handlers.c:202:     regs.Rsi = __read_reg("rsi");
#NO_APP
	mov	QWORD PTR 48[rsp], rax	# regs.Rsi, val
# handlers.c:203:     regs.Rdi = __read_reg("rdi");
#APP
# 203 "handlers.c" 1
	mov rax, rdi	# val
	
# 0 "" 2
# handlers.c:203:     regs.Rdi = __read_reg("rdi");
#NO_APP
	mov	QWORD PTR 56[rsp], rax	# regs.Rdi, val
# handlers.c:204:     regs.R8 = __read_reg("r8");
#APP
# 204 "handlers.c" 1
	mov rax, r8	# val
	
# 0 "" 2
# handlers.c:204:     regs.R8 = __read_reg("r8");
#NO_APP
	mov	QWORD PTR 64[rsp], rax	# regs.R8, val
# handlers.c:205:     regs.R9 = __read_reg("r9");
#APP
# 205 "handlers.c" 1
	mov rax, r9	# val
	
# 0 "" 2
# handlers.c:205:     regs.R9 = __read_reg("r9");
#NO_APP
	mov	QWORD PTR 72[rsp], rax	# regs.R9, val
# handlers.c:206:     regs.R10 = __read_reg("r10");
#APP
# 206 "handlers.c" 1
	mov rax, r10	# val
	
# 0 "" 2
# handlers.c:206:     regs.R10 = __read_reg("r10");
#NO_APP
	mov	QWORD PTR 80[rsp], rax	# regs.R10, val
# handlers.c:207:     regs.R11 = __read_reg("r11");
#APP
# 207 "handlers.c" 1
	mov rax, r11	# val
	
# 0 "" 2
# handlers.c:207:     regs.R11 = __read_reg("r11");
#NO_APP
	mov	QWORD PTR 88[rsp], rax	# regs.R11, val
# handlers.c:208:     regs.R12 = __read_reg("r12");
#APP
# 208 "handlers.c" 1
	mov rax, r12	# val
	
# 0 "" 2
# handlers.c:208:     regs.R12 = __read_reg("r12");
#NO_APP
	mov	QWORD PTR 96[rsp], rax	# regs.R12, val
# handlers.c:209:     regs.R13 = __read_reg("r13");
#APP
# 209 "handlers.c" 1
	mov rax, r13	# val
	
# 0 "" 2
# handlers.c:209:     regs.R13 = __read_reg("r13");
#NO_APP
	mov	QWORD PTR 104[rsp], rax	# regs.R13, val
# handlers.c:210:     regs.R14 = __read_reg("r14");
#APP
# 210 "handlers.c" 1
	mov rax, r14	# val
	
# 0 "" 2
# handlers.c:210:     regs.R14 = __read_reg("r14");
#NO_APP
	mov	QWORD PTR 112[rsp], rax	# regs.R14, val
# handlers.c:211:     regs.R15 = __read_reg("r15");
#APP
# 211 "handlers.c" 1
	mov rax, r15	# val
	
# 0 "" 2
# handlers.c:213:     void *dst = (void *)((unsigned long)hypercall_info.OsSpecificFields.PercpuMemPtr + (current_cpu * PAGE_SIZE));
#NO_APP
	mov	edi, DWORD PTR hypercall_info[rip+3796]	# hypercall_info.OsSpecificFields.CurrentCpuOffset, hypercall_info.OsSpecificFields.CurrentCpuOffset
# handlers.c:211:     regs.R15 = __read_reg("r15");
	mov	QWORD PTR 120[rsp], rax	# regs.R15, val
# handlers.c:213:     void *dst = (void *)((unsigned long)hypercall_info.OsSpecificFields.PercpuMemPtr + (current_cpu * PAGE_SIZE));
#APP
# 213 "handlers.c" 1
	mov edi, gs:[rdi]	# ret, hypercall_info.OsSpecificFields.CurrentCpuOffset
# 0 "" 2
# handlers.c:213:     void *dst = (void *)((unsigned long)hypercall_info.OsSpecificFields.PercpuMemPtr + (current_cpu * PAGE_SIZE));
#NO_APP
	sal	edi, 12	#,
# handlers.c:213:     void *dst = (void *)((unsigned long)hypercall_info.OsSpecificFields.PercpuMemPtr + (current_cpu * PAGE_SIZE));
	add	rdi, QWORD PTR hypercall_info[rip+3800]	# dst, hypercall_info.OsSpecificFields.PercpuMemPtr
# handlers.c:214:     _memcpy(dst, &regs, sizeof(regs));
	mov	rsi, rsp	# tmp126,
	mov	edx, 224	#,
	call	_memcpy	#
# handlers.c:215: }
	add	rsp, 224	#,
	.cfi_def_cfa_offset 40
	pop	rax	#
	.cfi_def_cfa_offset 32
	pop	rdx	#
	.cfi_def_cfa_offset 24
	pop	rsi	#
	.cfi_def_cfa_offset 16
	pop	rdi	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE4:
	.size	store_regs, .-store_regs
	.align 16
	.globl	commit_creds
	.type	commit_creds, @function
commit_creds:
.LFB5:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	mov	r9, rdi	# creds, tmp110
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
# handlers.c:222:     void *current = current_task;
	mov	r8d, DWORD PTR hypercall_info[rip+3792]	# hypercall_info.OsSpecificFields.CurrentTaskOffset, hypercall_info.OsSpecificFields.CurrentTaskOffset
# handlers.c:221: {
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rdx	#
	.cfi_def_cfa_offset 40
	.cfi_offset 1, -40
	push	rax	#
	.cfi_def_cfa_offset 48
	.cfi_offset 0, -48
# handlers.c:222:     void *current = current_task;
#APP
# 222 "handlers.c" 1
	mov r8, gs:[r8]	# ret, hypercall_info.OsSpecificFields.CurrentTaskOffset
# 0 "" 2
# handlers.c:224:     if (!hypercall_info.OsSpecificFields.Info.CredAltered) {
#NO_APP
	cmp	DWORD PTR hypercall_info[rip+3712], 0	# hypercall_info.OsSpecificFields.Info.CredAltered,
	jne	.L22	#,
# handlers.c:225:         uint32_t *in_execve = (uint32_t *)((unsigned long)(current) + hypercall_info.OsSpecificFields.Task.InExecve);
	mov	eax, DWORD PTR hypercall_info[rip+3756]	# hypercall_info.OsSpecificFields.Task.InExecve, hypercall_info.OsSpecificFields.Task.InExecve
# handlers.c:227:         if ((*in_execve & BIT(hypercall_info.OsSpecificFields.Task.InExecveBit))) {
	mov	edx, DWORD PTR [r8+rax]	# *in_execve_18, *in_execve_18
# handlers.c:227:         if ((*in_execve & BIT(hypercall_info.OsSpecificFields.Task.InExecveBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3760]	# hypercall_info.OsSpecificFields.Task.InExecveBit, hypercall_info.OsSpecificFields.Task.InExecveBit
	bt	rdx, rax	# *in_execve_18, hypercall_info.OsSpecificFields.Task.InExecveBit
	jc	.L21	#,
.L22:
# handlers.c:232:     vmcall_2(det_commit_creds, current, creds);
	xor	edi, edi	#
	call	vmcall	#
.L21:
# handlers.c:233: }
	pop	rax	#
	.cfi_def_cfa_offset 40
	pop	rdx	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE5:
	.size	commit_creds, .-commit_creds
	.align 16
	.globl	kallsyms_lookup_name
	.type	kallsyms_lookup_name, @function
kallsyms_lookup_name:
.LFB6:
	.cfi_startproc
	endbr64	
# handlers.c:240:     if (!name)
	test	rdi, rdi	# name
	je	.L31	#,
# handlers.c:239: {
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# name, tmp86
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
# handlers.c:250:     vmcall_1(det_kallsyms_lookup_name, name);
	mov	edi, 1	#,
	call	vmcall	#
# handlers.c:253: }
	pop	rdi	#
	.cfi_def_cfa_offset 16
	xor	eax, eax	#
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
.L31:
	.cfi_restore 5
	.cfi_restore 8
	xor	eax, eax	#
	ret	
	.cfi_endproc
.LFE6:
	.size	kallsyms_lookup_name, .-kallsyms_lookup_name
	.align 16
	.globl	nf_register_net_hook
	.type	nf_register_net_hook, @function
nf_register_net_hook:
.LFB7:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	mov	r9, rsi	# ops, tmp89
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	mov	r8, rdi	# tmp88, net
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
# handlers.c:264:     vmcall_2(det_nf_register_net_hook, net, ops);
	mov	edi, 31	#,
	call	vmcall	#
# handlers.c:268: }
	pop	rsi	#
	.cfi_def_cfa_offset 32
	xor	eax, eax	#
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE7:
	.size	nf_register_net_hook, .-nf_register_net_hook
	.align 16
	.globl	nf_unregister_net_hook
	.type	nf_unregister_net_hook, @function
nf_unregister_net_hook:
.LFB8:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	mov	r9, rsi	# ops, tmp87
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	mov	r8, rdi	# tmp86, net
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rax	#
	.cfi_def_cfa_offset 48
	.cfi_offset 0, -48
# handlers.c:275:     vmcall_2(det_nf_unregister_net_hook, net, ops);
	mov	edi, 32	#,
	call	vmcall	#
# handlers.c:276: }
	pop	rax	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE8:
	.size	nf_unregister_net_hook, .-nf_unregister_net_hook
	.align 16
	.globl	register_ftrace_function
	.type	register_ftrace_function, @function
register_ftrace_function:
.LFB9:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp86, ops
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
# handlers.c:282:     vmcall_1(det_register_ftrace_function, ops);
	mov	edi, 36	#,
	call	vmcall	#
# handlers.c:284: }
	pop	rdi	#
	.cfi_def_cfa_offset 16
	xor	eax, eax	#
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE9:
	.size	register_ftrace_function, .-register_ftrace_function
	.align 16
	.globl	unregister_ftrace_function
	.type	unregister_ftrace_function, @function
unregister_ftrace_function:
.LFB10:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp86, ops
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
# handlers.c:291:     vmcall_1(det_unregister_ftrace_function, ops);
	mov	edi, 37	#,
	call	vmcall	#
# handlers.c:293: }
	pop	rdi	#
	.cfi_def_cfa_offset 16
	xor	eax, eax	#
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE10:
	.size	unregister_ftrace_function, .-unregister_ftrace_function
	.align 16
	.globl	register_kprobe
	.type	register_kprobe, @function
register_kprobe:
.LFB11:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp86, p
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
# handlers.c:300:     vmcall_1(det_register_kprobe, p);
	mov	edi, 38	#,
	call	vmcall	#
# handlers.c:302: }
	pop	rdi	#
	.cfi_def_cfa_offset 16
	xor	eax, eax	#
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE11:
	.size	register_kprobe, .-register_kprobe
	.align 16
	.globl	unregister_kprobe
	.type	unregister_kprobe, @function
unregister_kprobe:
.LFB12:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp84, p
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
	push	rax	#
	.cfi_def_cfa_offset 32
	.cfi_offset 0, -32
# handlers.c:309:     vmcall_1(det_unregister_kprobe, p);
	mov	edi, 39	#,
	call	vmcall	#
# handlers.c:310: }
	pop	rax	#
	.cfi_def_cfa_offset 24
	pop	rdi	#
	.cfi_def_cfa_offset 16
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE12:
	.size	unregister_kprobe, .-unregister_kprobe
	.align 16
	.globl	register_kretprobe
	.type	register_kretprobe, @function
register_kretprobe:
.LFB13:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp86, rp
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
# handlers.c:317:     vmcall_1(det_register_kretprobe, rp);
	mov	edi, 40	#,
	call	vmcall	#
# handlers.c:319: }
	pop	rdi	#
	.cfi_def_cfa_offset 16
	xor	eax, eax	#
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE13:
	.size	register_kretprobe, .-register_kretprobe
	.align 16
	.globl	unregister_kretprobe
	.type	unregister_kretprobe, @function
unregister_kretprobe:
.LFB14:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp84, rp
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
	push	rax	#
	.cfi_def_cfa_offset 32
	.cfi_offset 0, -32
# handlers.c:326:     vmcall_1(det_unregister_kretprobe, rp);
	mov	edi, 41	#,
	call	vmcall	#
# handlers.c:327: }
	pop	rax	#
	.cfi_def_cfa_offset 24
	pop	rdi	#
	.cfi_def_cfa_offset 16
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE14:
	.size	unregister_kretprobe, .-unregister_kretprobe
	.align 16
	.globl	__x64_sys_getdents64
	.type	__x64_sys_getdents64, @function
__x64_sys_getdents64:
.LFB15:
	.cfi_startproc
	endbr64	
# handlers.c:337:     if (!regs)
	test	rdi, rdi	# regs
	je	.L62	#,
# handlers.c:332: {
	push	r11	#
	.cfi_def_cfa_offset 16
	.cfi_offset 11, -16
	push	r10	#
	.cfi_def_cfa_offset 24
	.cfi_offset 10, -24
	push	r9	#
	.cfi_def_cfa_offset 32
	.cfi_offset 9, -32
	push	r8	#
	.cfi_def_cfa_offset 40
	.cfi_offset 8, -40
# handlers.c:355:     void *current = current_task;
	mov	r8d, DWORD PTR hypercall_info[rip+3792]	# hypercall_info.OsSpecificFields.CurrentTaskOffset, hypercall_info.OsSpecificFields.CurrentTaskOffset
# handlers.c:332: {
	push	rdi	#
	.cfi_def_cfa_offset 48
	.cfi_offset 5, -48
	push	rdx	#
	.cfi_def_cfa_offset 56
	.cfi_offset 1, -56
# handlers.c:342:     const unsigned long dx = *(unsigned long *)(regs + 0x60);   // count
	mov	r11, QWORD PTR 96[rdi]	# dx, *_2
# handlers.c:343:     const unsigned long si = *(unsigned long *)(regs + 0x68);   // dirent
	mov	r10, QWORD PTR 104[rdi]	# si, *_4
# handlers.c:355:     void *current = current_task;
#APP
# 355 "handlers.c" 1
	mov r8, gs:[r8]	# ret, hypercall_info.OsSpecificFields.CurrentTaskOffset
# 0 "" 2
# handlers.c:357:     if (current && dirent && count != 0)
#NO_APP
	test	r10, r10	# si
	setne	dl	#, tmp108
# handlers.c:357:     if (current && dirent && count != 0)
	test	r11d, r11d	# dx
	setne	al	#, tmp110
	test	dl, al	# tmp108, tmp110
	je	.L51	#,
	test	r8, r8	# ret
	je	.L51	#,
# handlers.c:344:     const unsigned long di = *(unsigned long *)(regs + 0x70);   // fd
	mov	r9, QWORD PTR 112[rdi]	# di, *_6
# handlers.c:359:         vmcall_4(det___x64_sys_getdents64, current, fd, dirent, count);
	mov	r11d, r11d	# __p4, dx
	mov	edi, 35	#,
	call	vmcall	#
.L51:
# handlers.c:364: }
	pop	rdx	#
	.cfi_def_cfa_offset 48
	xor	eax, eax	#
	pop	rdi	#
	.cfi_def_cfa_offset 40
	pop	r8	#
	.cfi_def_cfa_offset 32
	pop	r9	#
	.cfi_def_cfa_offset 24
	pop	r10	#
	.cfi_def_cfa_offset 16
	pop	r11	#
	.cfi_def_cfa_offset 8
	ret	
.L62:
	.cfi_restore 1
	.cfi_restore 5
	.cfi_restore 8
	.cfi_restore 9
	.cfi_restore 10
	.cfi_restore 11
	xor	eax, eax	#
	ret	
	.cfi_endproc
.LFE15:
	.size	__x64_sys_getdents64, .-__x64_sys_getdents64
	.align 16
	.globl	module_param_sysfs_setup
	.type	module_param_sysfs_setup, @function
module_param_sysfs_setup:
.LFB16:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp84, module
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
	push	rax	#
	.cfi_def_cfa_offset 32
	.cfi_offset 0, -32
# handlers.c:370:     vmcall_1(det_module_param_sysfs_setup, module);
	mov	edi, 3	#,
	call	vmcall	#
# handlers.c:371: }
	pop	rax	#
	.cfi_def_cfa_offset 24
	pop	rdi	#
	.cfi_def_cfa_offset 16
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE16:
	.size	module_param_sysfs_setup, .-module_param_sysfs_setup
	.align 16
	.globl	module_param_sysfs_remove
	.type	module_param_sysfs_remove, @function
module_param_sysfs_remove:
.LFB17:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp84, module
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
	push	rax	#
	.cfi_def_cfa_offset 32
	.cfi_offset 0, -32
# handlers.c:378:     vmcall_1(det_module_param_sysfs_remove, module);
	mov	edi, 4	#,
	call	vmcall	#
# handlers.c:379: }
	pop	rax	#
	.cfi_def_cfa_offset 24
	pop	rdi	#
	.cfi_def_cfa_offset 16
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE17:
	.size	module_param_sysfs_remove, .-module_param_sysfs_remove
	.align 16
	.globl	wake_up_new_task
	.type	wake_up_new_task, @function
wake_up_new_task:
.LFB18:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	mov	r9, rdi	# task, tmp91
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
# handlers.c:386:     vmcall_2(det_wake_up_new_task, current_task, task);
	mov	r8d, DWORD PTR hypercall_info[rip+3792]	# hypercall_info.OsSpecificFields.CurrentTaskOffset, hypercall_info.OsSpecificFields.CurrentTaskOffset
# handlers.c:385: {
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rax	#
	.cfi_def_cfa_offset 40
	.cfi_offset 0, -40
# handlers.c:386:     vmcall_2(det_wake_up_new_task, current_task, task);
#APP
# 386 "handlers.c" 1
	mov r8, gs:[r8]	# ret, hypercall_info.OsSpecificFields.CurrentTaskOffset
# 0 "" 2
#NO_APP
	mov	edi, 5	#,
	call	vmcall	#
# handlers.c:387: }
	pop	rax	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE18:
	.size	wake_up_new_task, .-wake_up_new_task
	.align 16
	.globl	flush_old_exec
	.type	flush_old_exec, @function
flush_old_exec:
.LFB19:
	.cfi_startproc
	endbr64	
	push	r10	#
	.cfi_def_cfa_offset 16
	.cfi_offset 10, -16
	push	r9	#
	.cfi_def_cfa_offset 24
	.cfi_offset 9, -24
	push	r8	#
	.cfi_def_cfa_offset 32
	.cfi_offset 8, -32
# handlers.c:396:     void *current = current_task;
	mov	r8d, DWORD PTR hypercall_info[rip+3792]	# hypercall_info.OsSpecificFields.CurrentTaskOffset, hypercall_info.OsSpecificFields.CurrentTaskOffset
# handlers.c:393: {
	push	rdi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 5, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
# handlers.c:394:     unsigned long file = *(unsigned long *)(binprm + hypercall_info.OsSpecificFields.Binprm.FileOffset);
	mov	edx, DWORD PTR hypercall_info[rip+3764]	# hypercall_info.OsSpecificFields.Binprm.FileOffset, hypercall_info.OsSpecificFields.Binprm.FileOffset
# handlers.c:394:     unsigned long file = *(unsigned long *)(binprm + hypercall_info.OsSpecificFields.Binprm.FileOffset);
	add	rdx, rdi	# _4, binprm
# handlers.c:396:     void *current = current_task;
#APP
# 396 "handlers.c" 1
	mov r8, gs:[r8]	# ret, hypercall_info.OsSpecificFields.CurrentTaskOffset
# 0 "" 2
#NO_APP
	xor	eax, eax	# <retval>
# handlers.c:406:     if (!current) {
	test	r8, r8	# ret
	je	.L71	#,
	mov	r9, rdi	# binprm, tmp108
# handlers.c:394:     unsigned long file = *(unsigned long *)(binprm + hypercall_info.OsSpecificFields.Binprm.FileOffset);
	mov	rdi, QWORD PTR [rdx]	# file, *_4
# handlers.c:410:     if (!file) {
	test	rdi, rdi	# file
	je	.L73	#,
# handlers.c:414:     path_struct = file + hypercall_info.OsSpecificFields.File.PathOffset;
	mov	eax, DWORD PTR hypercall_info[rip+3772]	# hypercall_info.OsSpecificFields.File.PathOffset, hypercall_info.OsSpecificFields.File.PathOffset
# handlers.c:414:     path_struct = file + hypercall_info.OsSpecificFields.File.PathOffset;
	add	rdi, rax	# file, hypercall_info.OsSpecificFields.File.PathOffset
.L73:
# handlers.c:417:     return vmcall_3(det_flush_old_exec, current, binprm, d_path((void *)path_struct));
	call	d_path	#
	mov	r10, rax	# tmp109,
	mov	edi, 6	#,
	call	vmcall	#
.L71:
# handlers.c:418: }
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rdi	#
	.cfi_def_cfa_offset 32
	pop	r8	#
	.cfi_def_cfa_offset 24
	pop	r9	#
	.cfi_def_cfa_offset 16
	pop	r10	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE19:
	.size	flush_old_exec, .-flush_old_exec
	.align 16
	.globl	begin_new_exec
	.type	begin_new_exec, @function
begin_new_exec:
.LFB20:
	.cfi_startproc
	endbr64	
	push	r10	#
	.cfi_def_cfa_offset 16
	.cfi_offset 10, -16
	push	r9	#
	.cfi_def_cfa_offset 24
	.cfi_offset 9, -24
	push	r8	#
	.cfi_def_cfa_offset 32
	.cfi_offset 8, -32
# handlers.c:427:     void *current = current_task;
	mov	r8d, DWORD PTR hypercall_info[rip+3792]	# hypercall_info.OsSpecificFields.CurrentTaskOffset, hypercall_info.OsSpecificFields.CurrentTaskOffset
# handlers.c:424: {
	push	rdi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 5, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
# handlers.c:425:     unsigned long file = *(unsigned long *)(binprm + hypercall_info.OsSpecificFields.Binprm.FileOffset);
	mov	edx, DWORD PTR hypercall_info[rip+3764]	# hypercall_info.OsSpecificFields.Binprm.FileOffset, hypercall_info.OsSpecificFields.Binprm.FileOffset
# handlers.c:425:     unsigned long file = *(unsigned long *)(binprm + hypercall_info.OsSpecificFields.Binprm.FileOffset);
	add	rdx, rdi	# _4, binprm
# handlers.c:427:     void *current = current_task;
#APP
# 427 "handlers.c" 1
	mov r8, gs:[r8]	# ret, hypercall_info.OsSpecificFields.CurrentTaskOffset
# 0 "" 2
#NO_APP
	xor	eax, eax	# <retval>
# handlers.c:430:     if (!current) {
	test	r8, r8	# ret
	je	.L80	#,
	mov	r9, rdi	# binprm, tmp108
# handlers.c:425:     unsigned long file = *(unsigned long *)(binprm + hypercall_info.OsSpecificFields.Binprm.FileOffset);
	mov	rdi, QWORD PTR [rdx]	# file, *_4
# handlers.c:434:     if (!file) {
	test	rdi, rdi	# file
	je	.L82	#,
# handlers.c:438:     path_struct = file + hypercall_info.OsSpecificFields.File.PathOffset;
	mov	eax, DWORD PTR hypercall_info[rip+3772]	# hypercall_info.OsSpecificFields.File.PathOffset, hypercall_info.OsSpecificFields.File.PathOffset
# handlers.c:438:     path_struct = file + hypercall_info.OsSpecificFields.File.PathOffset;
	add	rdi, rax	# file, hypercall_info.OsSpecificFields.File.PathOffset
.L82:
# handlers.c:441:     return vmcall_3(det_begin_new_exec, current, binprm, d_path((void *)path_struct));
	call	d_path	#
	mov	r10, rax	# tmp109,
	mov	edi, 7	#,
	call	vmcall	#
.L80:
# handlers.c:442: }
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rdi	#
	.cfi_def_cfa_offset 32
	pop	r8	#
	.cfi_def_cfa_offset 24
	pop	r9	#
	.cfi_def_cfa_offset 16
	pop	r10	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE20:
	.size	begin_new_exec, .-begin_new_exec
	.align 16
	.globl	do_exit
	.type	do_exit, @function
do_exit:
.LFB21:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
# handlers.c:449:     void *current = current_task;
	mov	r8d, DWORD PTR hypercall_info[rip+3792]	# hypercall_info.OsSpecificFields.CurrentTaskOffset, hypercall_info.OsSpecificFields.CurrentTaskOffset
# handlers.c:448: {
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rax	#
	.cfi_def_cfa_offset 40
	.cfi_offset 0, -40
# handlers.c:449:     void *current = current_task;
#APP
# 449 "handlers.c" 1
	mov r8, gs:[r8]	# ret, hypercall_info.OsSpecificFields.CurrentTaskOffset
# 0 "" 2
# handlers.c:452:     if (!current) {
#NO_APP
	test	r8, r8	# ret
	je	.L89	#,
	mov	r9, rdi	# code, tmp91
# handlers.c:456:     vmcall_2(det_do_exit, current, code);
	mov	edi, 8	#,
	call	vmcall	#
.L89:
# handlers.c:457: }
	pop	rax	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE21:
	.size	do_exit, .-do_exit
	.align 16
	.globl	arch_ptrace
	.type	arch_ptrace, @function
arch_ptrace:
.LFB22:
	.cfi_startproc
	endbr64	
# handlers.c:473:     return 0;
	xor	eax, eax	# <retval>
# handlers.c:465:         || request == PTRACE_POKETEXT
	cmp	rsi, 19	# request,
	ja	.L100	#,
# handlers.c:463: {
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	mov	r9, rsi	# request, tmp99
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
# handlers.c:464:     if (request == PTRACE_POKEDATA
	mov	edx, 565296	# tmp94,
	bt	rdx, rsi	# tmp94, request
	jnc	.L95	#,
	mov	r8, rdi	# child, tmp98
# handlers.c:470:         return vmcall_2(det_arch_ptrace, child, request);
	mov	edi, 9	#,
	call	vmcall	#
.L95:
# handlers.c:474: }
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
.L100:
	.cfi_restore 1
	.cfi_restore 4
	.cfi_restore 5
	.cfi_restore 8
	.cfi_restore 9
	ret	
	.cfi_endproc
.LFE22:
	.size	arch_ptrace, .-arch_ptrace
	.align 16
	.globl	process_vm_rw_core
	.type	process_vm_rw_core, @function
process_vm_rw_core:
.LFB23:
	.cfi_startproc
	endbr64	
# handlers.c:483:         return 0;
	xor	eax, eax	# <retval>
# handlers.c:482:     if (!vm_write) {
	test	r9d, r9d	# tmp99
	je	.L108	#,
# handlers.c:481: {
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
# handlers.c:486:     void *current = current_task;
	mov	r8d, DWORD PTR hypercall_info[rip+3792]	# hypercall_info.OsSpecificFields.CurrentTaskOffset, hypercall_info.OsSpecificFields.CurrentTaskOffset
# handlers.c:481: {
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
# handlers.c:486:     void *current = current_task;
#APP
# 486 "handlers.c" 1
	mov r8, gs:[r8]	# ret, hypercall_info.OsSpecificFields.CurrentTaskOffset
# 0 "" 2
# handlers.c:489:     if (!current) {
#NO_APP
	test	r8, r8	# ret
	je	.L103	#,
# handlers.c:493:     return vmcall_2(det_process_vm_rw_core, current, pid);
	movsx	r9, edi	# __p2, pid
	mov	edi, 11	#,
	call	vmcall	#
.L103:
# handlers.c:494: }
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
.L108:
	.cfi_restore 5
	.cfi_restore 8
	.cfi_restore 9
	ret	
	.cfi_endproc
.LFE23:
	.size	process_vm_rw_core, .-process_vm_rw_core
	.align 16
	.globl	__vma_link_rb
	.type	__vma_link_rb, @function
__vma_link_rb:
.LFB24:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
	push	rax	#
	.cfi_def_cfa_offset 56
	.cfi_offset 0, -56
# handlers.c:501:     long mm_flags = *(long *)((long)(mm) + hypercall_info.OsSpecificFields.Mm.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3744]	# hypercall_info.OsSpecificFields.Mm.FlagsOffset, hypercall_info.OsSpecificFields.Mm.FlagsOffset
# handlers.c:503:     if (!(mm_flags & BIT(hypercall_info.OsSpecificFields.Mm.ProtectionBit))) {
	mov	rdx, QWORD PTR [rdi+rax]	# *_5, *_5
# handlers.c:503:     if (!(mm_flags & BIT(hypercall_info.OsSpecificFields.Mm.ProtectionBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3752]	# hypercall_info.OsSpecificFields.Mm.ProtectionBit, hypercall_info.OsSpecificFields.Mm.ProtectionBit
	bt	rdx, rax	# *_5, hypercall_info.OsSpecificFields.Mm.ProtectionBit
	jnc	.L111	#,
# handlers.c:507:     long file = *(long *)((long)(vma) + hypercall_info.OsSpecificFields.Vma.FileOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3724]	# hypercall_info.OsSpecificFields.Vma.FileOffset, hypercall_info.OsSpecificFields.Vma.FileOffset
	mov	r8, rsi	# vma, tmp124
# handlers.c:508:     if (file) {
	cmp	QWORD PTR [rax+rsi], 0	# *_14,
	jne	.L111	#,
# handlers.c:512:     long vm_flags = *(long *)((long)(vma) + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:513:     if (!(vm_flags & VM_EXEC)) {
	test	BYTE PTR [rsi+rax], 4	# *_18,
	je	.L111	#,
	mov	r9, rdi	# mm, tmp123
# handlers.c:517:     vmcall_2(det___vma_link_rb, vma, mm);
	mov	edi, 12	#,
	call	vmcall	#
.L111:
# handlers.c:518: }
	pop	rax	#
	.cfi_def_cfa_offset 48
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE24:
	.size	__vma_link_rb, .-__vma_link_rb
	.align 16
	.globl	change_protection
	.type	change_protection, @function
change_protection:
.LFB25:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
	push	rax	#
	.cfi_def_cfa_offset 56
	.cfi_offset 0, -56
# handlers.c:526:     long file = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FileOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3724]	# hypercall_info.OsSpecificFields.Vma.FileOffset, hypercall_info.OsSpecificFields.Vma.FileOffset
# handlers.c:527:     if (file) {
	cmp	QWORD PTR [rax+rdi], 0	# *_4,
	jne	.L120	#,
# handlers.c:531:     long mm = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.MmOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3716]	# hypercall_info.OsSpecificFields.Vma.MmOffset, hypercall_info.OsSpecificFields.Vma.MmOffset
	mov	r8, rdi	# vma, tmp136
# handlers.c:531:     long mm = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.MmOffset);
	mov	r9, QWORD PTR [rax+rdi]	# mm, *_8
# handlers.c:532:     long mm_flags = *(long *)(mm + hypercall_info.OsSpecificFields.Mm.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3744]	# hypercall_info.OsSpecificFields.Mm.FlagsOffset, hypercall_info.OsSpecificFields.Mm.FlagsOffset
# handlers.c:534:     if (!(mm_flags & BIT(hypercall_info.OsSpecificFields.Mm.ProtectionBit))) {
	mov	rdx, QWORD PTR [rax+r9]	# *_12, *_12
# handlers.c:534:     if (!(mm_flags & BIT(hypercall_info.OsSpecificFields.Mm.ProtectionBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3752]	# hypercall_info.OsSpecificFields.Mm.ProtectionBit, hypercall_info.OsSpecificFields.Mm.ProtectionBit
	bt	rdx, rax	# *_12, hypercall_info.OsSpecificFields.Mm.ProtectionBit
	jnc	.L120	#,
# handlers.c:538:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:540:     if (((vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && !(vm_flags & VM_EXEC))
	mov	esi, DWORD PTR hypercall_info[rip+3740]	# hypercall_info.OsSpecificFields.Vma.ProtectionBit, hypercall_info.OsSpecificFields.Vma.ProtectionBit
# handlers.c:538:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	rdx, QWORD PTR [rax+rdi]	# vm_flags, *_20
	mov	rax, rdx	# _42, vm_flags
	and	eax, 4	# _42,
# handlers.c:540:     if (((vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && !(vm_flags & VM_EXEC))
	bt	rdx, rsi	# vm_flags, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	jnc	.L122	#,
# handlers.c:540:     if (((vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && !(vm_flags & VM_EXEC))
	test	rax, rax	# _42
	je	.L123	#,
	jmp	.L120	#
.L122:
# handlers.c:541:         || (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && (vm_flags & VM_EXEC))) {
	test	rax, rax	# _42
	je	.L120	#,
.L123:
# handlers.c:544:         vmcall_2(det_change_protection, vma, mm);
	mov	edi, 13	#,
	call	vmcall	#
.L120:
# handlers.c:546: }
	pop	rax	#
	.cfi_def_cfa_offset 48
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE25:
	.size	change_protection, .-change_protection
	.align 16
	.globl	pre_vma_adjust
	.type	pre_vma_adjust, @function
pre_vma_adjust:
.LFB26:
	.cfi_startproc
	endbr64	
	push	rdi	#
	.cfi_def_cfa_offset 16
	.cfi_offset 5, -16
	push	rsi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 4, -24
	push	rdx	#
	.cfi_def_cfa_offset 32
	.cfi_offset 1, -32
# handlers.c:557:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	edx, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:554: {
	push	rax	#
	.cfi_def_cfa_offset 40
	.cfi_offset 0, -40
# handlers.c:554: {
	mov	rax, QWORD PTR 40[rsp]	# skip_call, skip_call
# handlers.c:555:     *skip_call = 1;
	mov	QWORD PTR [rax], 1	# *skip_call_21(D),
# handlers.c:558:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	rsi, QWORD PTR [rdx+rdi]	# *_4, *_4
# handlers.c:558:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	edx, DWORD PTR hypercall_info[rip+3740]	# hypercall_info.OsSpecificFields.Vma.ProtectionBit, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	bt	rsi, rdx	# *_4, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	jnc	.L134	#,
# handlers.c:562:     *saved_vma = vma;
	mov	rdx, QWORD PTR 48[rsp]	# saved_vma, saved_vma
	mov	QWORD PTR [rdx], rdi	# *saved_vma_25(D), vma
# handlers.c:563:     *next = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.VmNextOffset);
	mov	edx, DWORD PTR hypercall_info[rip+3728]	# hypercall_info.OsSpecificFields.Vma.VmNextOffset, hypercall_info.OsSpecificFields.Vma.VmNextOffset
# handlers.c:563:     *next = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.VmNextOffset);
	mov	rsi, QWORD PTR [rdx+rdi]	# _13, *_12
# handlers.c:563:     *next = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.VmNextOffset);
	mov	rdx, QWORD PTR 56[rsp]	# next, next
	mov	QWORD PTR [rdx], rsi	# *next_27(D), _13
# handlers.c:564:     *prev = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.VmPrevOffset);
	mov	edx, DWORD PTR hypercall_info[rip+3732]	# hypercall_info.OsSpecificFields.Vma.VmPrevOffset, hypercall_info.OsSpecificFields.Vma.VmPrevOffset
# handlers.c:564:     *prev = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.VmPrevOffset);
	mov	rsi, QWORD PTR [rdx+rdi]	# _18, *_17
# handlers.c:564:     *prev = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.VmPrevOffset);
	mov	rdx, QWORD PTR 64[rsp]	# prev, prev
	mov	QWORD PTR [rdx], rsi	# *prev_29(D), _18
# handlers.c:565:     *skip_call = 0;
	mov	QWORD PTR [rax], 0	# *skip_call_21(D),
.L134:
# handlers.c:568: }
	pop	rax	#
	.cfi_def_cfa_offset 32
	pop	rdx	#
	.cfi_def_cfa_offset 24
	pop	rsi	#
	.cfi_def_cfa_offset 16
	pop	rdi	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE26:
	.size	pre_vma_adjust, .-pre_vma_adjust
	.align 16
	.globl	vma_adjust
	.type	vma_adjust, @function
vma_adjust:
.LFB27:
	.cfi_startproc
	endbr64	
	push	r11	#
	.cfi_def_cfa_offset 16
	.cfi_offset 11, -16
	push	r10	#
	.cfi_def_cfa_offset 24
	.cfi_offset 10, -24
	push	r9	#
	.cfi_def_cfa_offset 32
	.cfi_offset 9, -32
	push	r8	#
	.cfi_def_cfa_offset 40
	.cfi_offset 8, -40
	push	rdi	#
	.cfi_def_cfa_offset 48
	.cfi_offset 5, -48
	push	rax	#
	.cfi_def_cfa_offset 56
	.cfi_offset 0, -56
# handlers.c:577:     long mm = *(long *)(saved_vma + hypercall_info.OsSpecificFields.Vma.MmOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3716]	# hypercall_info.OsSpecificFields.Vma.MmOffset, hypercall_info.OsSpecificFields.Vma.MmOffset
# handlers.c:575: {
	mov	r8, QWORD PTR 64[rsp]	# saved_vma, saved_vma
# handlers.c:577:     long mm = *(long *)(saved_vma + hypercall_info.OsSpecificFields.Vma.MmOffset);
	mov	r9, QWORD PTR [rax+r8]	# mm, *_4
# handlers.c:579:     vmcall_4(det_vma_adjust, svma, mm, next, prev);
	mov	r10, QWORD PTR 72[rsp]	# __p3, next
	mov	r11, QWORD PTR 80[rsp]	# __p4, prev
	mov	edi, 14	#,
	call	vmcall	#
# handlers.c:580:     vmcall_4(det___vma_adjust, svma, mm, next, prev);
	mov	r10, QWORD PTR 72[rsp]	# __p3, next
	mov	r11, QWORD PTR 80[rsp]	# __p4, prev
	mov	edi, 15	#,
	call	vmcall	#
# handlers.c:581: }
	pop	rax	#
	.cfi_def_cfa_offset 48
	pop	rdi	#
	.cfi_def_cfa_offset 40
	pop	r8	#
	.cfi_def_cfa_offset 32
	pop	r9	#
	.cfi_def_cfa_offset 24
	pop	r10	#
	.cfi_def_cfa_offset 16
	pop	r11	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE27:
	.size	vma_adjust, .-vma_adjust
	.align 16
	.globl	vma_rb_erase
	.type	vma_rb_erase, @function
vma_rb_erase:
.LFB28:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rdx	#
	.cfi_def_cfa_offset 40
	.cfi_offset 1, -40
	push	rax	#
	.cfi_def_cfa_offset 48
	.cfi_offset 0, -48
# handlers.c:588:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:589:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	rdx, QWORD PTR [rax+rdi]	# *_4, *_4
# handlers.c:589:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3740]	# hypercall_info.OsSpecificFields.Vma.ProtectionBit, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	bt	rdx, rax	# *_4, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	jnc	.L142	#,
	mov	r8, rdi	# vma, tmp117
# handlers.c:593:     vmcall_2(det_vma_rb_erase, vma, *(long *)(vma + hypercall_info.OsSpecificFields.Vma.MmOffset));
	mov	eax, DWORD PTR hypercall_info[rip+3716]	# hypercall_info.OsSpecificFields.Vma.MmOffset, hypercall_info.OsSpecificFields.Vma.MmOffset
	mov	r9, QWORD PTR [rax+rdi]	# __p2, *_13
	mov	edi, 16	#,
	call	vmcall	#
# handlers.c:594:     vmcall_2(det___vma_rb_erase, vma, *(long *)(vma + hypercall_info.OsSpecificFields.Vma.MmOffset));
	mov	eax, DWORD PTR hypercall_info[rip+3716]	# hypercall_info.OsSpecificFields.Vma.MmOffset, hypercall_info.OsSpecificFields.Vma.MmOffset
	mov	r9, QWORD PTR [rax+r8]	# __p2, *_19
	mov	edi, 17	#,
	call	vmcall	#
.L142:
# handlers.c:595: }
	pop	rax	#
	.cfi_def_cfa_offset 40
	pop	rdx	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE28:
	.size	vma_rb_erase, .-vma_rb_erase
	.align 16
	.globl	expand_downwards
	.type	expand_downwards, @function
expand_downwards:
.LFB29:
	.cfi_startproc
	endbr64	
	push	r10	#
	.cfi_def_cfa_offset 16
	.cfi_offset 10, -16
	push	r9	#
	.cfi_def_cfa_offset 24
	.cfi_offset 9, -24
	push	r8	#
	.cfi_def_cfa_offset 32
	.cfi_offset 8, -32
	push	rdi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 5, -40
	push	rsi	#
	.cfi_def_cfa_offset 48
	.cfi_offset 4, -48
	push	rdx	#
	.cfi_def_cfa_offset 56
	.cfi_offset 1, -56
	push	rax	#
	.cfi_def_cfa_offset 64
	.cfi_offset 0, -64
# handlers.c:602:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:603:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	rdx, QWORD PTR [rax+rdi]	# *_4, *_4
# handlers.c:603:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3740]	# hypercall_info.OsSpecificFields.Vma.ProtectionBit, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	bt	rdx, rax	# *_4, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	jnc	.L148	#,
	mov	r8, rdi	# vma, tmp109
	mov	r10, rsi	# address, tmp110
# handlers.c:607:     vmcall_3(det_expand_downwards, vma, *(long *)(vma + hypercall_info.OsSpecificFields.Vma.MmOffset), address);
	mov	eax, DWORD PTR hypercall_info[rip+3716]	# hypercall_info.OsSpecificFields.Vma.MmOffset, hypercall_info.OsSpecificFields.Vma.MmOffset
	mov	r9, QWORD PTR [rax+rdi]	# __p2, *_13
	mov	edi, 18	#,
	call	vmcall	#
.L148:
# handlers.c:608: }
	pop	rax	#
	.cfi_def_cfa_offset 56
	pop	rdx	#
	.cfi_def_cfa_offset 48
	pop	rsi	#
	.cfi_def_cfa_offset 40
	pop	rdi	#
	.cfi_def_cfa_offset 32
	pop	r8	#
	.cfi_def_cfa_offset 24
	pop	r9	#
	.cfi_def_cfa_offset 16
	pop	r10	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE29:
	.size	expand_downwards, .-expand_downwards
	.align 16
	.globl	complete_signal
	.type	complete_signal, @function
complete_signal:
.LFB30:
	.cfi_startproc
	endbr64	
	push	r10	#
	.cfi_def_cfa_offset 16
	.cfi_offset 10, -16
	push	r9	#
	.cfi_def_cfa_offset 24
	.cfi_offset 9, -24
	push	r8	#
	.cfi_def_cfa_offset 32
	.cfi_offset 8, -32
	push	rdi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 5, -40
	push	rsi	#
	.cfi_def_cfa_offset 48
	.cfi_offset 4, -48
	push	rcx	#
	.cfi_def_cfa_offset 56
	.cfi_offset 2, -56
	mov	ecx, edi	# sig, tmp99
	push	rdx	#
	.cfi_def_cfa_offset 64
	.cfi_offset 1, -64
# handlers.c:616:         && sig != SIGILL
	cmp	edi, 11	# sig,
	ja	.L155	#,
# handlers.c:615:     if (sig != SIGQUIT
	mov	eax, 2520	# tmp95,
	bt	rax, rdi	# tmp95, sig
	jc	.L156	#,
.L155:
	mov	r8d, ecx	# <retval>, sig
	jmp	.L154	#
.L156:
	mov	r8, rsi	# task, tmp100
# handlers.c:625:     int new_sig = vmcall_3(det_complete_signal, task, sig, type);
	movsx	r9, edi	# __p2, sig
	mov	r10d, edx	# __p3, type
	mov	edi, 19	#,
	call	vmcall	#
# handlers.c:625:     int new_sig = vmcall_3(det_complete_signal, task, sig, type);
	mov	r8d, eax	# <retval>, _20
# handlers.c:626:     return new_sig ? new_sig : sig;
	test	eax, eax	# _20
	je	.L155	#,
.L154:
# handlers.c:627: }
	pop	rdx	#
	.cfi_def_cfa_offset 56
	mov	eax, r8d	#, <retval>
	pop	rcx	#
	.cfi_def_cfa_offset 48
	pop	rsi	#
	.cfi_def_cfa_offset 40
	pop	rdi	#
	.cfi_def_cfa_offset 32
	pop	r8	#
	.cfi_def_cfa_offset 24
	pop	r9	#
	.cfi_def_cfa_offset 16
	pop	r10	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE30:
	.size	complete_signal, .-complete_signal
	.align 16
	.globl	text_poke
	.type	text_poke, @function
text_poke:
.LFB31:
	.cfi_startproc
	endbr64	
	push	r10	#
	.cfi_def_cfa_offset 16
	.cfi_offset 10, -16
	mov	r10, rdx	# len, tmp89
	push	r9	#
	.cfi_def_cfa_offset 24
	.cfi_offset 9, -24
	mov	r9, rsi	# opcode, tmp88
	push	r8	#
	.cfi_def_cfa_offset 32
	.cfi_offset 8, -32
	mov	r8, rdi	# addr, tmp87
	push	rdi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 5, -40
	push	rsi	#
	.cfi_def_cfa_offset 48
	.cfi_offset 4, -48
	push	rdx	#
	.cfi_def_cfa_offset 56
	.cfi_offset 1, -56
	push	rax	#
	.cfi_def_cfa_offset 64
	.cfi_offset 0, -64
# handlers.c:634:     vmcall_3(det_text_poke, addr, opcode, len);
	mov	edi, 20	#,
	call	vmcall	#
# handlers.c:635:     vmcall_3(det___text_poke, addr, opcode, len);
	mov	edi, 21	#,
	call	vmcall	#
# handlers.c:636: }
	pop	rax	#
	.cfi_def_cfa_offset 56
	pop	rdx	#
	.cfi_def_cfa_offset 48
	pop	rsi	#
	.cfi_def_cfa_offset 40
	pop	rdi	#
	.cfi_def_cfa_offset 32
	pop	r8	#
	.cfi_def_cfa_offset 24
	pop	r9	#
	.cfi_def_cfa_offset 16
	pop	r10	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE31:
	.size	text_poke, .-text_poke
	.align 16
	.globl	ftrace_write
	.type	ftrace_write, @function
ftrace_write:
.LFB32:
	.cfi_startproc
	endbr64	
	push	r10	#
	.cfi_def_cfa_offset 16
	.cfi_offset 10, -16
	push	r9	#
	.cfi_def_cfa_offset 24
	.cfi_offset 9, -24
	mov	r9, rsi	# val, tmp88
	push	r8	#
	.cfi_def_cfa_offset 32
	.cfi_offset 8, -32
	mov	r8, rdi	# tmp87, ip
	push	rdi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 5, -40
	push	rsi	#
	.cfi_def_cfa_offset 48
	.cfi_offset 4, -48
	push	rdx	#
	.cfi_def_cfa_offset 56
	.cfi_offset 1, -56
	push	rax	#
	.cfi_def_cfa_offset 64
	.cfi_offset 0, -64
# handlers.c:643:     vmcall_3(det_ftrace_write, ip, val, size);
	movsx	r10, edx	# __p3, size
	mov	edi, 22	#,
	call	vmcall	#
# handlers.c:644: }
	pop	rax	#
	.cfi_def_cfa_offset 56
	pop	rdx	#
	.cfi_def_cfa_offset 48
	pop	rsi	#
	.cfi_def_cfa_offset 40
	pop	rdi	#
	.cfi_def_cfa_offset 32
	pop	r8	#
	.cfi_def_cfa_offset 24
	pop	r9	#
	.cfi_def_cfa_offset 16
	pop	r10	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE32:
	.size	ftrace_write, .-ftrace_write
	.align 16
	.globl	panic
	.type	panic, @function
panic:
.LFB33:
	.cfi_startproc
	endbr64	
	push	rdi	#
	.cfi_def_cfa_offset 16
	.cfi_offset 5, -16
# handlers.c:651:     vmcall(det_panic);
	mov	edi, 23	#,
# handlers.c:650: {
	push	rax	#
	.cfi_def_cfa_offset 24
	.cfi_offset 0, -24
# handlers.c:651:     vmcall(det_panic);
	call	vmcall	#
# handlers.c:652: }
	pop	rax	#
	.cfi_def_cfa_offset 16
	pop	rdi	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE33:
	.size	panic, .-panic
	.align 16
	.globl	crash_kexec
	.type	crash_kexec, @function
crash_kexec:
.LFB34:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	mov	r9, rsi	# regs, tmp87
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	mov	r8, rdi	# tmp86, code
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rax	#
	.cfi_def_cfa_offset 48
	.cfi_offset 0, -48
# handlers.c:659:     vmcall_2(det_crash_kexec, code, regs);
	mov	edi, 24	#,
	call	vmcall	#
# handlers.c:660: }
	pop	rax	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE34:
	.size	crash_kexec, .-crash_kexec
	.align 16
	.globl	do_init_module
	.type	do_init_module, @function
do_init_module:
.LFB35:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp84, module
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
	push	rax	#
	.cfi_def_cfa_offset 32
	.cfi_offset 0, -32
# handlers.c:667:     vmcall_1(det_do_init_module, module);
	mov	edi, 25	#,
	call	vmcall	#
# handlers.c:668: }
	pop	rax	#
	.cfi_def_cfa_offset 24
	pop	rdi	#
	.cfi_def_cfa_offset 16
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE35:
	.size	do_init_module, .-do_init_module
	.align 16
	.globl	free_module
	.type	free_module, @function
free_module:
.LFB36:
	.cfi_startproc
	endbr64	
	push	r8	#
	.cfi_def_cfa_offset 16
	.cfi_offset 8, -16
	mov	r8, rdi	# tmp84, module
	push	rdi	#
	.cfi_def_cfa_offset 24
	.cfi_offset 5, -24
	push	rax	#
	.cfi_def_cfa_offset 32
	.cfi_offset 0, -32
# handlers.c:675:     vmcall_1(det_free_module, module);
	mov	edi, 26	#,
	call	vmcall	#
# handlers.c:676: }
	pop	rax	#
	.cfi_def_cfa_offset 24
	pop	rdi	#
	.cfi_def_cfa_offset 16
	pop	r8	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE36:
	.size	free_module, .-free_module
	.align 16
	.globl	arch_jump_label_transform
	.type	arch_jump_label_transform, @function
arch_jump_label_transform:
.LFB37:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	mov	r8, rdi	# tmp86, entry
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rax	#
	.cfi_def_cfa_offset 48
	.cfi_offset 0, -48
# handlers.c:683:     vmcall_2(det_arch_jump_label_transform, entry, type);
	mov	r9d, esi	# __p2, type
	mov	edi, 2	#,
	call	vmcall	#
# handlers.c:684: }
	pop	rax	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE37:
	.size	arch_jump_label_transform, .-arch_jump_label_transform
	.align 16
	.globl	__access_remote_vm
	.type	__access_remote_vm, @function
__access_remote_vm:
.LFB38:
	.cfi_startproc
	endbr64	
	push	r12	#
	.cfi_def_cfa_offset 16
	.cfi_offset 12, -16
	mov	r12d, r9d	#, tmp98
	push	r11	#
	.cfi_def_cfa_offset 24
	.cfi_offset 11, -24
	push	r10	#
	.cfi_def_cfa_offset 32
	.cfi_offset 10, -32
	push	r9	#
	.cfi_def_cfa_offset 40
	.cfi_offset 9, -40
	push	r8	#
	.cfi_def_cfa_offset 48
	.cfi_offset 8, -48
	push	rdi	#
	.cfi_def_cfa_offset 56
	.cfi_offset 5, -56
	push	rsi	#
	.cfi_def_cfa_offset 64
	.cfi_offset 4, -64
	push	rcx	#
	.cfi_def_cfa_offset 72
	.cfi_offset 2, -72
	push	rdx	#
	.cfi_def_cfa_offset 80
	.cfi_offset 1, -80
	push	rax	#
	.cfi_def_cfa_offset 88
	.cfi_offset 0, -88
# handlers.c:692:     if ((gup_flags & 1) == 0) {
	test	r12b, 1	# gup_flags,
	je	.L173	#,
	movsx	r11, r8d	#, tmp97
	mov	r10, rcx	# buf, tmp96
# handlers.c:696:     vmcall_5(det___access_remote_vm, mm, addr, buf, len, gup_flags);
	mov	r8, rsi	# __p1, mm
	mov	r9, rdx	# __p2, addr
	mov	edi, 27	#,
	call	vmcall	#
.L173:
# handlers.c:697: }
	pop	rax	#
	.cfi_def_cfa_offset 80
	pop	rdx	#
	.cfi_def_cfa_offset 72
	pop	rcx	#
	.cfi_def_cfa_offset 64
	pop	rsi	#
	.cfi_def_cfa_offset 56
	pop	rdi	#
	.cfi_def_cfa_offset 48
	pop	r8	#
	.cfi_def_cfa_offset 40
	pop	r9	#
	.cfi_def_cfa_offset 32
	pop	r10	#
	.cfi_def_cfa_offset 24
	pop	r11	#
	.cfi_def_cfa_offset 16
	pop	r12	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE38:
	.size	__access_remote_vm, .-__access_remote_vm
	.align 16
	.globl	do_munmap_rb_erase
	.type	do_munmap_rb_erase, @function
do_munmap_rb_erase:
.LFB39:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
	push	rax	#
	.cfi_def_cfa_offset 56
	.cfi_offset 0, -56
# handlers.c:704:     unsigned long vma = vma_vm_rb - hypercall_info.OsSpecificFields.Vma.Rb;
	mov	eax, DWORD PTR hypercall_info[rip+3736]	# hypercall_info.OsSpecificFields.Vma.Rb, hypercall_info.OsSpecificFields.Vma.Rb
# handlers.c:704:     unsigned long vma = vma_vm_rb - hypercall_info.OsSpecificFields.Vma.Rb;
	sub	rdi, rax	# tmp110, hypercall_info.OsSpecificFields.Vma.Rb
# handlers.c:706:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:708:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	rdx, QWORD PTR [rax+rdi]	# *_8, *_8
# handlers.c:708:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3740]	# hypercall_info.OsSpecificFields.Vma.ProtectionBit, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	bt	rdx, rax	# *_8, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	jnc	.L179	#,
	mov	r9, rsi	# mm_mm_rb, tmp111
	mov	r8, rdi	# vma, tmp110
# handlers.c:712:     vmcall_2(det_do_munmap_rb_erase, vma, mm);
# handlers.c:705:     unsigned long mm = mm_mm_rb - hypercall_info.OsSpecificFields.Mm.Rb;
	mov	eax, DWORD PTR hypercall_info[rip+3748]	# _3, hypercall_info.OsSpecificFields.Mm.Rb
# handlers.c:705:     unsigned long mm = mm_mm_rb - hypercall_info.OsSpecificFields.Mm.Rb;
	sub	r9, rax	# __p2, _3
# handlers.c:712:     vmcall_2(det_do_munmap_rb_erase, vma, mm);
	mov	edi, 29	#,
	call	vmcall	#
.L179:
# handlers.c:713: }
	pop	rax	#
	.cfi_def_cfa_offset 48
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE39:
	.size	do_munmap_rb_erase, .-do_munmap_rb_erase
	.align 16
	.globl	vma_adjust_rb_erase
	.type	vma_adjust_rb_erase, @function
vma_adjust_rb_erase:
.LFB40:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
	push	rax	#
	.cfi_def_cfa_offset 56
	.cfi_offset 0, -56
# handlers.c:720:     unsigned long vma = vma_vm_rb - hypercall_info.OsSpecificFields.Vma.Rb;
	mov	eax, DWORD PTR hypercall_info[rip+3736]	# hypercall_info.OsSpecificFields.Vma.Rb, hypercall_info.OsSpecificFields.Vma.Rb
# handlers.c:720:     unsigned long vma = vma_vm_rb - hypercall_info.OsSpecificFields.Vma.Rb;
	sub	rdi, rax	# tmp110, hypercall_info.OsSpecificFields.Vma.Rb
# handlers.c:722:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:724:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	rdx, QWORD PTR [rax+rdi]	# *_8, *_8
# handlers.c:724:     if (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3740]	# hypercall_info.OsSpecificFields.Vma.ProtectionBit, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	bt	rdx, rax	# *_8, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	jnc	.L185	#,
	mov	r9, rsi	# mm_mm_rb, tmp111
	mov	r8, rdi	# vma, tmp110
# handlers.c:728:     vmcall_2(det_vma_adjust_rb_erase, vma, mm);
# handlers.c:721:     unsigned long mm = mm_mm_rb - hypercall_info.OsSpecificFields.Mm.Rb;
	mov	eax, DWORD PTR hypercall_info[rip+3748]	# _3, hypercall_info.OsSpecificFields.Mm.Rb
# handlers.c:721:     unsigned long mm = mm_mm_rb - hypercall_info.OsSpecificFields.Mm.Rb;
	sub	r9, rax	# __p2, _3
# handlers.c:728:     vmcall_2(det_vma_adjust_rb_erase, vma, mm);
	mov	edi, 30	#,
	call	vmcall	#
.L185:
# handlers.c:729: }
	pop	rax	#
	.cfi_def_cfa_offset 48
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE40:
	.size	vma_adjust_rb_erase, .-vma_adjust_rb_erase
	.align 16
	.globl	mprotect_fixup_vma_wants_writenotify
	.type	mprotect_fixup_vma_wants_writenotify, @function
mprotect_fixup_vma_wants_writenotify:
.LFB41:
	.cfi_startproc
	endbr64	
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
	push	rdx	#
	.cfi_def_cfa_offset 48
	.cfi_offset 1, -48
	push	rax	#
	.cfi_def_cfa_offset 56
	.cfi_offset 0, -56
# handlers.c:736:     long file = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FileOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3724]	# hypercall_info.OsSpecificFields.Vma.FileOffset, hypercall_info.OsSpecificFields.Vma.FileOffset
# handlers.c:737:     if (file) {
	cmp	QWORD PTR [rax+rdi], 0	# *_4,
	jne	.L191	#,
# handlers.c:741:     long mm = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.MmOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3716]	# hypercall_info.OsSpecificFields.Vma.MmOffset, hypercall_info.OsSpecificFields.Vma.MmOffset
	mov	r8, rdi	# vma, tmp130
# handlers.c:741:     long mm = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.MmOffset);
	mov	r9, QWORD PTR [rax+rdi]	# mm, *_8
# handlers.c:742:     long mm_flags = *(long *)(mm + hypercall_info.OsSpecificFields.Mm.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3744]	# hypercall_info.OsSpecificFields.Mm.FlagsOffset, hypercall_info.OsSpecificFields.Mm.FlagsOffset
# handlers.c:744:     if (!(mm_flags & BIT(hypercall_info.OsSpecificFields.Mm.ProtectionBit))) {
	mov	rdx, QWORD PTR [rax+r9]	# *_12, *_12
# handlers.c:744:     if (!(mm_flags & BIT(hypercall_info.OsSpecificFields.Mm.ProtectionBit))) {
	mov	eax, DWORD PTR hypercall_info[rip+3752]	# hypercall_info.OsSpecificFields.Mm.ProtectionBit, hypercall_info.OsSpecificFields.Mm.ProtectionBit
	bt	rdx, rax	# *_12, hypercall_info.OsSpecificFields.Mm.ProtectionBit
	jnc	.L191	#,
# handlers.c:748:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	eax, DWORD PTR hypercall_info[rip+3720]	# hypercall_info.OsSpecificFields.Vma.FlagsOffset, hypercall_info.OsSpecificFields.Vma.FlagsOffset
# handlers.c:750:     if (((vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && !(vm_flags & VM_EXEC))
	mov	esi, DWORD PTR hypercall_info[rip+3740]	# hypercall_info.OsSpecificFields.Vma.ProtectionBit, hypercall_info.OsSpecificFields.Vma.ProtectionBit
# handlers.c:748:     long vm_flags = *(long *)(vma + hypercall_info.OsSpecificFields.Vma.FlagsOffset);
	mov	rdx, QWORD PTR [rax+rdi]	# vm_flags, *_20
	mov	rax, rdx	# _41, vm_flags
	and	eax, 4	# _41,
# handlers.c:750:     if (((vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && !(vm_flags & VM_EXEC))
	bt	rdx, rsi	# vm_flags, hypercall_info.OsSpecificFields.Vma.ProtectionBit
	jnc	.L193	#,
# handlers.c:750:     if (((vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && !(vm_flags & VM_EXEC))
	test	rax, rax	# _41
	je	.L194	#,
	jmp	.L191	#
.L193:
# handlers.c:751:         || (!(vm_flags & BIT(hypercall_info.OsSpecificFields.Vma.ProtectionBit)) && (vm_flags & VM_EXEC))) {
	test	rax, rax	# _41
	je	.L191	#,
.L194:
# handlers.c:754:         vmcall_2(det_mprotect_fixup_vma_wants_writenotify, vma, mm);
	mov	edi, 28	#,
	call	vmcall	#
.L191:
# handlers.c:756: }
	pop	rax	#
	.cfi_def_cfa_offset 48
	pop	rdx	#
	.cfi_def_cfa_offset 40
	pop	rsi	#
	.cfi_def_cfa_offset 32
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
	.cfi_endproc
.LFE41:
	.size	mprotect_fixup_vma_wants_writenotify, .-mprotect_fixup_vma_wants_writenotify
	.align 16
	.globl	__x64_sys_bpf
	.type	__x64_sys_bpf, @function
__x64_sys_bpf:
.LFB42:
	.cfi_startproc
	endbr64	
# handlers.c:774:     if (!regs)
	test	rdi, rdi	# regs
	je	.L211	#,
# handlers.c:762: {
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
# handlers.c:781:     const unsigned long di = *(unsigned long *)(regs + 0x70);   // cmd
	mov	r8, QWORD PTR 112[rdi]	# di, *_4
# handlers.c:792:     if (cmd == 5 /* BPF_PROG_LOAD */ ||
	cmp	r8d, 27	# di,
	ja	.L206	#,
# handlers.c:792:     if (cmd == 5 /* BPF_PROG_LOAD */ ||
	mov	eax, 134742304	# tmp97,
	bt	rax, r8	# tmp97, di
	jnc	.L206	#,
# handlers.c:780:     const unsigned long si = *(unsigned long *)(regs + 0x68);   // attr
	mov	r9, QWORD PTR 104[rdi]	# si, *_2
# handlers.c:797:         vmcall_2(det___x64_sys_bpf, cmd, attr);
	movsx	r8, r8d	# __p1, di
	mov	edi, 33	#,
	call	vmcall	#
.L206:
# handlers.c:801: }
	pop	rdi	#
	.cfi_def_cfa_offset 24
	xor	eax, eax	#
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
.L211:
	.cfi_restore 5
	.cfi_restore 8
	.cfi_restore 9
	xor	eax, eax	#
	ret	
	.cfi_endproc
.LFE42:
	.size	__x64_sys_bpf, .-__x64_sys_bpf
	.align 16
	.globl	sys_bpf
	.type	sys_bpf, @function
sys_bpf:
.LFB43:
	.cfi_startproc
	endbr64	
# handlers.c:811:     if (cmd == 5 /* BPF_PROG_LOAD */ ||
	cmp	edi, 27	# cmd,
	ja	.L217	#,
# handlers.c:811:     if (cmd == 5 /* BPF_PROG_LOAD */ ||
	mov	eax, 134742304	# tmp93,
	bt	rax, rdi	# tmp93, cmd
	jnc	.L217	#,
# handlers.c:807: {
	push	r9	#
	.cfi_def_cfa_offset 16
	.cfi_offset 9, -16
	mov	r9, rsi	# attr, tmp98
	push	r8	#
	.cfi_def_cfa_offset 24
	.cfi_offset 8, -24
# handlers.c:816:         vmcall_2(det_sys_bpf, cmd, attr);
	movsx	r8, edi	# __p1, cmd
# handlers.c:807: {
	push	rdi	#
	.cfi_def_cfa_offset 32
	.cfi_offset 5, -32
	push	rsi	#
	.cfi_def_cfa_offset 40
	.cfi_offset 4, -40
# handlers.c:816:         vmcall_2(det_sys_bpf, cmd, attr);
	mov	edi, 34	#,
	call	vmcall	#
# handlers.c:820: }
	pop	rsi	#
	.cfi_def_cfa_offset 32
	xor	eax, eax	#
	pop	rdi	#
	.cfi_def_cfa_offset 24
	pop	r8	#
	.cfi_def_cfa_offset 16
	pop	r9	#
	.cfi_def_cfa_offset 8
	ret	
.L217:
	.cfi_restore 4
	.cfi_restore 5
	.cfi_restore 8
	.cfi_restore 9
	xor	eax, eax	#
	ret	
	.cfi_endproc
.LFE43:
	.size	sys_bpf, .-sys_bpf
	.globl	__asm_defines
	.type	__asm_defines, @function
__asm_defines:
.LFB44:
	.cfi_startproc
	endbr64	
# handlers.c:826:     def_detour_asm_vars(commit_creds);
#APP
# 826 "handlers.c" 1
	#define commit_creds_jmp 88	#
# 0 "" 2
# handlers.c:827:     def_detour_asm_vars(kallsyms_lookup_name);
# 827 "handlers.c" 1
	#define kallsyms_lookup_name_jmp 176	#
# 0 "" 2
# handlers.c:828:     def_detour_asm_vars(arch_jump_label_transform);
# 828 "handlers.c" 1
	#define arch_jump_label_transform_jmp 264	#
# 0 "" 2
# handlers.c:829:     def_detour_asm_vars(module_param_sysfs_setup);
# 829 "handlers.c" 1
	#define module_param_sysfs_setup_jmp 352	#
# 0 "" 2
# handlers.c:830:     def_detour_asm_vars(module_param_sysfs_remove);
# 830 "handlers.c" 1
	#define module_param_sysfs_remove_jmp 440	#
# 0 "" 2
# handlers.c:831:     def_detour_asm_vars(wake_up_new_task);
# 831 "handlers.c" 1
	#define wake_up_new_task_jmp 528	#
# 0 "" 2
# handlers.c:832:     def_detour_asm_vars(flush_old_exec);
# 832 "handlers.c" 1
	#define flush_old_exec_jmp 616	#
# 0 "" 2
# handlers.c:833:     def_detour_asm_vars(begin_new_exec);
# 833 "handlers.c" 1
	#define begin_new_exec_jmp 704	#
# 0 "" 2
# handlers.c:834:     def_detour_asm_vars(do_exit);
# 834 "handlers.c" 1
	#define do_exit_jmp 792	#
# 0 "" 2
# handlers.c:835:     def_detour_asm_vars(arch_ptrace);
# 835 "handlers.c" 1
	#define arch_ptrace_jmp 880	#
# 0 "" 2
# handlers.c:836:     def_detour_asm_vars(compat_arch_ptrace);
# 836 "handlers.c" 1
	#define compat_arch_ptrace_jmp 968	#
# 0 "" 2
# handlers.c:837:     def_detour_asm_vars(process_vm_rw_core);
# 837 "handlers.c" 1
	#define process_vm_rw_core_jmp 1056	#
# 0 "" 2
# handlers.c:838:     def_detour_asm_vars(__vma_link_rb);
# 838 "handlers.c" 1
	#define __vma_link_rb_jmp 1144	#
# 0 "" 2
# handlers.c:839:     def_detour_asm_vars(change_protection);
# 839 "handlers.c" 1
	#define change_protection_jmp 1232	#
# 0 "" 2
# handlers.c:840:     def_detour_asm_vars(vma_adjust);
# 840 "handlers.c" 1
	#define vma_adjust_jmp 1320	#
# 0 "" 2
# handlers.c:841:     def_detour_asm_vars(__vma_adjust);
# 841 "handlers.c" 1
	#define __vma_adjust_jmp 1408	#
# 0 "" 2
# handlers.c:842:     def_detour_asm_vars(vma_rb_erase);
# 842 "handlers.c" 1
	#define vma_rb_erase_jmp 1496	#
# 0 "" 2
# handlers.c:843:     def_detour_asm_vars(__vma_rb_erase);
# 843 "handlers.c" 1
	#define __vma_rb_erase_jmp 1584	#
# 0 "" 2
# handlers.c:844:     def_detour_asm_vars(expand_downwards);
# 844 "handlers.c" 1
	#define expand_downwards_jmp 1672	#
# 0 "" 2
# handlers.c:845:     def_detour_asm_vars(complete_signal);
# 845 "handlers.c" 1
	#define complete_signal_jmp 1760	#
# 0 "" 2
# handlers.c:846:     def_detour_asm_vars(text_poke);
# 846 "handlers.c" 1
	#define text_poke_jmp 1848	#
# 0 "" 2
# handlers.c:847:     def_detour_asm_vars(__text_poke);
# 847 "handlers.c" 1
	#define __text_poke_jmp 1936	#
# 0 "" 2
# handlers.c:848:     def_detour_asm_vars(ftrace_write);
# 848 "handlers.c" 1
	#define ftrace_write_jmp 2024	#
# 0 "" 2
# handlers.c:849:     def_detour_asm_vars(panic);
# 849 "handlers.c" 1
	#define panic_jmp 2112	#
# 0 "" 2
# handlers.c:850:     def_detour_asm_vars(crash_kexec);
# 850 "handlers.c" 1
	#define crash_kexec_jmp 2200	#
# 0 "" 2
# handlers.c:851:     def_detour_asm_vars(do_init_module);
# 851 "handlers.c" 1
	#define do_init_module_jmp 2288	#
# 0 "" 2
# handlers.c:852:     def_detour_asm_vars(free_module);
# 852 "handlers.c" 1
	#define free_module_jmp 2376	#
# 0 "" 2
# handlers.c:853:     def_detour_asm_vars(__access_remote_vm);
# 853 "handlers.c" 1
	#define __access_remote_vm_jmp 2464	#
# 0 "" 2
# handlers.c:855:     def_detour_hijack_asm_vars(mprotect_fixup, vma_wants_writenotify);
# 855 "handlers.c" 1
	#define mprotect_fixup_vma_wants_writenotify_jmp 2552	#
# 0 "" 2
# handlers.c:856:     def_detour_hijack_asm_vars(do_munmap, rb_erase);
# 856 "handlers.c" 1
	#define do_munmap_rb_erase_jmp 2640	#
# 0 "" 2
# handlers.c:857:     def_detour_hijack_asm_vars(vma_adjust, rb_erase);
# 857 "handlers.c" 1
	#define vma_adjust_rb_erase_jmp 2728	#
# 0 "" 2
# handlers.c:858:     def_detour_asm_vars(nf_register_net_hook);
# 858 "handlers.c" 1
	#define nf_register_net_hook_jmp 2816	#
# 0 "" 2
# handlers.c:859:     def_detour_asm_vars(nf_unregister_net_hook);
# 859 "handlers.c" 1
	#define nf_unregister_net_hook_jmp 2904	#
# 0 "" 2
# handlers.c:860:     def_detour_asm_vars(__x64_sys_bpf);
# 860 "handlers.c" 1
	#define __x64_sys_bpf_jmp 2992	#
# 0 "" 2
# handlers.c:861:     def_detour_asm_vars(sys_bpf);
# 861 "handlers.c" 1
	#define sys_bpf_jmp 3080	#
# 0 "" 2
# handlers.c:862:     def_detour_asm_vars(__x64_sys_getdents64);
# 862 "handlers.c" 1
	#define __x64_sys_getdents64_jmp 3168	#
# 0 "" 2
# handlers.c:863:     def_detour_asm_vars(register_ftrace_function);
# 863 "handlers.c" 1
	#define register_ftrace_function_jmp 3256	#
# 0 "" 2
# handlers.c:864:     def_detour_asm_vars(unregister_ftrace_function);
# 864 "handlers.c" 1
	#define unregister_ftrace_function_jmp 3344	#
# 0 "" 2
# handlers.c:865:     def_detour_asm_vars(register_kprobe);
# 865 "handlers.c" 1
	#define register_kprobe_jmp 3432	#
# 0 "" 2
# handlers.c:866:     def_detour_asm_vars(unregister_kprobe);
# 866 "handlers.c" 1
	#define unregister_kprobe_jmp 3520	#
# 0 "" 2
# handlers.c:867:     def_detour_asm_vars(register_kretprobe);
# 867 "handlers.c" 1
	#define register_kretprobe_jmp 3608	#
# 0 "" 2
# handlers.c:868:     def_detour_asm_vars(unregister_kretprobe);
# 868 "handlers.c" 1
	#define unregister_kretprobe_jmp 3696	#
# 0 "" 2
# handlers.c:869: }
#NO_APP
	ret	
	.cfi_endproc
.LFE44:
	.size	__asm_defines, .-__asm_defines
	.globl	hypercall_info
	.section	.detours,"aw"
	.align 32
	.type	hypercall_info, @object
	.size	hypercall_info, 3816
hypercall_info:
# DetoursCount:
	.zero	8
	.quad	42
# Detours:
# Name:
	.string	"commit_creds"
	.zero	19
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	commit_creds_trampoline
# RelocatedCode:
	.quad	commit_creds_reloc
	.zero	16
# Name:
	.string	"kallsyms_lookup_name"
	.zero	11
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	kallsyms_lookup_name_trampoline
# RelocatedCode:
	.quad	kallsyms_lookup_name_reloc
	.zero	16
# Name:
	.string	"arch_jump_label_transform"
	.zero	6
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	arch_jump_label_transform_trampoline
# RelocatedCode:
	.quad	arch_jump_label_transform_reloc
	.zero	16
# Name:
	.string	"module_param_sysfs_setup"
	.zero	7
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	module_param_sysfs_setup_trampoline
# RelocatedCode:
	.quad	module_param_sysfs_setup_reloc
	.zero	16
# Name:
	.string	"module_param_sysfs_remove"
	.zero	6
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	module_param_sysfs_remove_trampoline
# RelocatedCode:
	.quad	module_param_sysfs_remove_reloc
	.zero	16
# Name:
	.string	"wake_up_new_task"
	.zero	15
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	wake_up_new_task_trampoline
# RelocatedCode:
	.quad	wake_up_new_task_reloc
	.zero	16
# Name:
	.string	"flush_old_exec"
	.zero	17
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	flush_old_exec_trampoline
# RelocatedCode:
	.quad	flush_old_exec_reloc
	.zero	16
# Name:
	.string	"begin_new_exec"
	.zero	17
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	begin_new_exec_trampoline
# RelocatedCode:
	.quad	begin_new_exec_reloc
	.zero	16
# Name:
	.string	"do_exit"
	.zero	24
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	do_exit_trampoline
# RelocatedCode:
	.quad	do_exit_reloc
	.zero	16
# Name:
	.string	"arch_ptrace"
	.zero	20
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	arch_ptrace_trampoline
# RelocatedCode:
	.quad	arch_ptrace_reloc
	.zero	16
# Name:
	.string	"compat_arch_ptrace"
	.zero	13
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	compat_arch_ptrace_trampoline
# RelocatedCode:
	.quad	compat_arch_ptrace_reloc
	.zero	16
# Name:
	.string	"process_vm_rw_core"
	.zero	13
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	process_vm_rw_core_trampoline
# RelocatedCode:
	.quad	process_vm_rw_core_reloc
	.zero	16
# Name:
	.string	"__vma_link_rb"
	.zero	18
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	__vma_link_rb_trampoline
# RelocatedCode:
	.quad	__vma_link_rb_reloc
	.zero	16
# Name:
	.string	"change_protection"
	.zero	14
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	change_protection_trampoline
# RelocatedCode:
	.quad	change_protection_reloc
	.zero	16
# Name:
	.string	"vma_adjust"
	.zero	21
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	vma_adjust_trampoline
# RelocatedCode:
	.quad	vma_adjust_reloc
	.zero	16
# Name:
	.string	"__vma_adjust"
	.zero	19
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	__vma_adjust_trampoline
# RelocatedCode:
	.quad	__vma_adjust_reloc
	.zero	16
# Name:
	.string	"vma_rb_erase"
	.zero	19
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	vma_rb_erase_trampoline
# RelocatedCode:
	.quad	vma_rb_erase_reloc
	.zero	16
# Name:
	.string	"__vma_rb_erase"
	.zero	17
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	__vma_rb_erase_trampoline
# RelocatedCode:
	.quad	__vma_rb_erase_reloc
	.zero	16
# Name:
	.string	"expand_downwards"
	.zero	15
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	expand_downwards_trampoline
# RelocatedCode:
	.quad	expand_downwards_reloc
	.zero	16
# Name:
	.string	"complete_signal"
	.zero	16
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	complete_signal_trampoline
# RelocatedCode:
	.quad	complete_signal_reloc
	.zero	16
# Name:
	.string	"text_poke"
	.zero	22
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	text_poke_trampoline
# RelocatedCode:
	.quad	text_poke_reloc
	.zero	16
# Name:
	.string	"__text_poke"
	.zero	20
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	__text_poke_trampoline
# RelocatedCode:
	.quad	__text_poke_reloc
	.zero	16
# Name:
	.string	"ftrace_write"
	.zero	19
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	ftrace_write_trampoline
# RelocatedCode:
	.quad	ftrace_write_reloc
	.zero	16
# Name:
	.string	"panic"
	.zero	26
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	panic_trampoline
# RelocatedCode:
	.quad	panic_reloc
	.zero	16
# Name:
	.string	"crash_kexec"
	.zero	20
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	crash_kexec_trampoline
# RelocatedCode:
	.quad	crash_kexec_reloc
	.zero	16
# Name:
	.string	"do_init_module"
	.zero	17
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	do_init_module_trampoline
# RelocatedCode:
	.quad	do_init_module_reloc
	.zero	16
# Name:
	.string	"free_module"
	.zero	20
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	free_module_trampoline
# RelocatedCode:
	.quad	free_module_reloc
	.zero	16
# Name:
	.string	"__access_remote_vm"
	.zero	13
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	__access_remote_vm_trampoline
# RelocatedCode:
	.quad	__access_remote_vm_reloc
	.zero	16
# Name:
	.string	"mprotect_fixup"
	.zero	17
# HijackName:
	.string	"vma_wants_writenotify"
	.zero	2
# Address:
	.quad	mprotect_fixup_vma_wants_writenotify_trampoline
# RelocatedCode:
	.quad	mprotect_fixup_vma_wants_writenotify_reloc
	.zero	16
# Name:
	.string	"do_munmap"
	.zero	22
# HijackName:
	.string	"rb_erase"
	.zero	15
# Address:
	.quad	do_munmap_rb_erase_trampoline
# RelocatedCode:
	.quad	do_munmap_rb_erase_reloc
	.zero	16
# Name:
	.string	"vma_adjust"
	.zero	21
# HijackName:
	.string	"rb_erase"
	.zero	15
# Address:
	.quad	vma_adjust_rb_erase_trampoline
# RelocatedCode:
	.quad	vma_adjust_rb_erase_reloc
	.zero	16
# Name:
	.string	"nf_register_net_hook"
	.zero	11
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	nf_register_net_hook_trampoline
# RelocatedCode:
	.quad	nf_register_net_hook_reloc
	.zero	16
# Name:
	.string	"nf_unregister_net_hook"
	.zero	9
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	nf_unregister_net_hook_trampoline
# RelocatedCode:
	.quad	nf_unregister_net_hook_reloc
	.zero	16
# Name:
	.string	"__x64_sys_bpf"
	.zero	18
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	__x64_sys_bpf_trampoline
# RelocatedCode:
	.quad	__x64_sys_bpf_reloc
	.zero	16
# Name:
	.string	"sys_bpf"
	.zero	24
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	sys_bpf_trampoline
# RelocatedCode:
	.quad	sys_bpf_reloc
	.zero	16
# Name:
	.string	"__x64_sys_getdents64"
	.zero	11
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	__x64_sys_getdents64_trampoline
# RelocatedCode:
	.quad	__x64_sys_getdents64_reloc
	.zero	16
# Name:
	.string	"register_ftrace_function"
	.zero	7
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	register_ftrace_function_trampoline
# RelocatedCode:
	.quad	register_ftrace_function_reloc
	.zero	16
# Name:
	.string	"unregister_ftrace_function"
	.zero	5
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	unregister_ftrace_function_trampoline
# RelocatedCode:
	.quad	unregister_ftrace_function_reloc
	.zero	16
# Name:
	.string	"register_kprobe"
	.zero	16
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	register_kprobe_trampoline
# RelocatedCode:
	.quad	register_kprobe_reloc
	.zero	16
# Name:
	.string	"unregister_kprobe"
	.zero	14
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	unregister_kprobe_trampoline
# RelocatedCode:
	.quad	unregister_kprobe_reloc
	.zero	16
# Name:
	.string	"register_kretprobe"
	.zero	13
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	register_kretprobe_trampoline
# RelocatedCode:
	.quad	register_kretprobe_reloc
	.zero	16
# Name:
	.string	"unregister_kretprobe"
	.zero	11
# HijackName:
	.string	""
	.string	""
	.zero	22
# Address:
	.quad	unregister_kretprobe_trampoline
# RelocatedCode:
	.quad	unregister_kretprobe_reloc
	.zero	16
	.zero	104
	.ident	"GCC: (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0"
	.section	.note.GNU-stack,"",@progbits
	.section	.note.gnu.property,"a"
	.align 8
	.long	 1f - 0f
	.long	 4f - 1f
	.long	 5
0:
	.string	 "GNU"
1:
	.align 8
	.long	 0xc0000002
	.long	 3f - 2f
2:
	.long	 0x3
3:
	.align 8
4:
