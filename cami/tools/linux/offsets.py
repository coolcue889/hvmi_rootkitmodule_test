import gdb
import sys
import json
from collections import OrderedDict
import re


functions = [
    "commit_creds",
    "arch_jump_label_transform",
    "module_param_sysfs_setup",
    "module_param_sysfs_remove",
    "wake_up_new_task",
    "flush_old_exec",
    "do_exit",
    "arch_ptrace",
    "compat_arch_ptrace",
    "process_vm_rw_core",
    "__vma_link_rb",
    "change_protection",
    "vma_adjust",
    "__vma_adjust",
    "vma_rb_erase",
    "__vma_rb_erase",
    "expand_downwards",
    "complete_signal",
    "text_poke",
    "__text_poke",
    "ftrace_write",
    "panic",
    "crash_kexec",
    "__access_remote_vm",
    "mprotect_fixup",
    "vma_adjust",
]

class Offsets(gdb.Command):
    #当在 GDB 中输入 all-offsets 时
    #GDB 会调用 Offsets 中实现的 invoke 方法来处理该命令
    def __init__(self):
        super (Offsets, self).__init__ ('all-offsets', gdb.COMMAND_DATA)

    #将一个 GDB/调试器返回的复合类型（struct）展平成“字段名 -> 字节偏移”映射
    #按字段逐个遍历并计算每个字段相对于父结构的字节偏移。

    def dump_struct(self, struct, fields=[], parent_offset=0):
        for field in struct.fields():
            offset  = parent_offset + field.bitpos // 8
            #如果字段无名（通常表示匿名或嵌套的子结构）
            # 递归展开子结构并把当前偏移当作父偏移传入
            if not field.name:
                self.dump_struct(field.type, fields, offset)
            else:
                fields[field.name] = offset

#获取指定结构体的字段偏移表，放到一个有序字典中
    def get_fields(self, name):
        #创建有序字典，按发现顺序保存字段名到字段偏移的映射
        mbrs = OrderedDict()
        st = None
        #使用gdb api按名称查找类型 返回结构体类型对象
        st = gdb.lookup_type(name)
        #生成映射
        self.dump_struct(st, fields=mbrs)
        #额外保存结构体的字节大小
        mbrs["sizeof"] = st.sizeof
        return mbrs


    def invoke(self, arg, from_tty):
        argv = gdb.string_to_argv(arg)
        if len(argv) != 1:
            raise gdb.GdbError("Please specify the output file.")

        structs = OrderedDict()

        output = {}
#info types用于列出调试符号表中的所有类型 并返回字符串
        names = gdb.execute("info types", to_string=True)
#匹配关键字 struct 后面跟一个空格作为前缀  
        rx = re.compile("struct [a-zA-Z_][A-Za-z0-9_]*")
        #在names中匹配所有以rx为前缀的子串
        structs = rx.findall(names)
#获取每个结构体的偏移量
        for struct in structs:
            try:
                output[struct] = self.get_fields(struct)
                #捕获所有异常 并打印出来 
            except Exception as e:
                print("Exception for [%s]. Will skip: " % struct, file=sys.stderr)
                print(e, file=sys.stderr)
                print("Will skip...", file=sys.stderr)
#在gdb里面获取内核版本号 并返回给变量ver
        ver = gdb.execute("p linux_banner", to_string=True)
#通过正则表达式匹配形式：major.minor.patch加后续的任意非空格字符
        rx = re.compile("[0-9]+\.[0-9]+\.[0-9]+[^ ]*")
        #查找匹配项
        ver = rx.findall(ver)

        output["_KERNEL_VERSION_"] = ver[0] + "*"
#以下都是通过gdb执行特定命令查找内核中的相关功能是否存在？
        try:
            vdso = gdb.execute("ptype vdso_image_64", to_string=True)
            output["__HAS_VDSO_IMAGE__"] = vdso.startswith("type = const struct vdso_image")
        except gdb.error:
            output["__HAS_VDSO_IMAGE__"] = False

        try:
            sizes = gdb.execute("ptype kallsyms_sizes", to_string=True)
            output["__HAS_KSYM_SIZE__"] = not sizes.startswith("No symbol \"kallsyms_sizes\"")
        except gdb.error:
            output["__HAS_KSYM_SIZE__"] = False

        try:
            altsyscall = gdb.execute("ptype do_syscall_64", to_string=True)
            output["__HAS_ALTERNATE_SYSCALL__"] = not altsyscall.startswith("No symbol \"do_syscall_64\"")
        except gdb.error:
            output["__HAS_ALTERNATE_SYSCALL__"] = False

        ksym_reduced_size = gdb.execute("ptype kallsyms_markers", to_string=True)
        output["__HAS_KSYM_REDUCED_SIZE__"] = ksym_reduced_size.startswith("type = const unsigned int")

        system_state_running = gdb.execute("p/d SYSTEM_RUNNING", to_string=True)
        output["__SYSTEM_STATE_RUNNING__"] = int(system_state_running.split('=')[1])

        thread_size = gdb.execute("p/d sizeof(init_thread_union)", to_string=True)
        output["__THREAD_SIZE__"] = int(thread_size.split('=')[1])

        output["_FUNCTIONS_"] = []

        for func in functions:
            try:
                out = gdb.execute("whatis " + func)
                output["_FUNCTIONS_"].append(func)
            except:
                pass


        with open(argv[0], "w") as outfile:
            json.dump(output, outfile, indent=4)

        return

Offsets()
    