# Annotate MIPS o32 Linux syscall sites with their syscall name.
# Usage: analyzeHeadless ... -postScript p330re_annotate_syscalls.py
#        or right-click the script in Ghidra's Script Manager -> Run.
#@category p330re

from ghidra.program.model.scalar import Scalar

# o32 syscall numbers (Linux). Extend this dict as needed — missing entries
# are annotated as "unknown" rather than silently skipped.
SYSCALLS = {
    4001: "sys_exit",       4002: "sys_fork",        4003: "sys_read",
    4004: "sys_write",      4005: "sys_open",        4006: "sys_close",
    4011: "sys_execve",     4020: "sys_getpid",      4023: "sys_setuid",
    4024: "sys_getuid",     4027: "sys_alarm",       4033: "sys_access",
    4036: "sys_sync",       4037: "sys_kill",        4039: "sys_mkdir",
    4041: "sys_dup",        4042: "sys_pipe",        4045: "sys_brk",
    4046: "sys_setgid",     4047: "sys_getgid",      4054: "sys_ioctl",
    4055: "sys_fcntl",      4063: "sys_dup2",        4064: "sys_getppid",
    4066: "sys_setsid",     4078: "sys_gettimeofday",4082: "sys_select",
    4085: "sys_readlink",   4090: "sys_mmap",        4091: "sys_munmap",
    4093: "sys_ftruncate",  4114: "sys_wait4",       4116: "sys_sysinfo",
    4120: "sys_clone",      4126: "sys_mprotect",    4129: "sys_init_module",
    4130: "sys_delete_module", 4134: "sys_getpgid",  4143: "sys_getdents",
    4145: "sys_flock",      4146: "sys_msync",       4147: "sys_readv",
    4148: "sys_writev",     4168: "sys_nanosleep",   4170: "sys_accept",
    4171: "sys_bind",       4172: "sys_connect",     4174: "sys_getsockname",
    4175: "sys_getsockopt", 4176: "sys_listen",      4177: "sys_recv",
    4178: "sys_recvfrom",   4180: "sys_send",        4181: "sys_sendmsg",
    4182: "sys_sendto",     4183: "sys_setsockopt",  4184: "sys_shutdown",
    4185: "sys_socket",     4186: "sys_socketpair",  4190: "sys_poll",
    4194: "sys_prctl",      4205: "sys_getcwd",      4212: "sys_mmap2",
    4221: "sys_getdents64", 4222: "sys_fcntl64",     4224: "sys_gettid",
    4240: "sys_futex",      4248: "sys_exit_group",  4250: "sys_epoll_create",
    4251: "sys_epoll_ctl",  4252: "sys_epoll_wait",  4254: "sys_set_tid_address",
    4264: "sys_clock_settime", 4265: "sys_clock_gettime",
    4291: "sys_openat",     4297: "sys_unlinkat",    4302: "sys_fchmodat",
    4304: "sys_pselect6",   4305: "sys_ppoll",       4306: "sys_unshare",
    4307: "sys_splice",     4308: "sys_sync_file_range", 4310: "sys_vmsplice",
    4311: "sys_move_pages", 4316: "sys_epoll_pwait", 4322: "sys_fallocate",
    4323: "sys_timerfd_create", 4325: "sys_timerfd_settime",
    4326: "sys_signalfd4",  4327: "sys_eventfd2",    4328: "sys_epoll_create1",
    4329: "sys_dup3",       4330: "sys_pipe2",        4331: "sys_inotify_init1",
    4332: "sys_preadv",     4333: "sys_pwritev",     4335: "sys_perf_event_open",
    4336: "sys_accept4",    4337: "sys_recvmmsg",    4339: "sys_fanotify_mark",
    4340: "sys_prlimit64",  4354: "sys_seccomp",     4355: "sys_getrandom",
    4356: "sys_memfd_create", 4357: "sys_bpf",       4358: "sys_execveat",
    4360: "sys_membarrier", 4361: "sys_mlock2",      4362: "sys_copy_file_range",
    4368: "sys_statx",
}

listing = currentProgram.getListing()
tx = currentProgram.startTransaction("annotate mips o32 syscalls")
annotated = 0
unresolved = 0
try:
    it = listing.getInstructions(True)
    while it.hasNext():
        instr = it.next()
        if instr.getMnemonicString().lower() != "syscall":
            continue

        # Walk back to the most recent `li $v0, X` in the same basic block.
        # 30 instructions is generous; syscall setup is normally 1-3.
        value = None
        prev = instr.getPrevious()
        steps = 0
        while prev is not None and steps < 30:
            if prev.getFlowType().isJump():
                break  # left the basic block
            if prev.getMnemonicString().lower() == "li":
                dst = prev.getOpObjects(0)
                src = prev.getOpObjects(1)
                if (len(dst) == 1 and str(dst[0]) == "v0"
                        and len(src) == 1 and isinstance(src[0], Scalar)):
                    value = int(src[0].getUnsignedValue())
                    break
            prev = prev.getPrevious()
            steps += 1

        if value is None:
            instr.setComment("syscall: <unresolved>")
            unresolved += 1
        else:
            name = SYSCALLS.get(value)
            instr.setComment("syscall: %s (%d)" % (name or "unknown", value))
            if name:
                annotated += 1
            else:
                unresolved += 1
finally:
    currentProgram.endTransaction(tx, True)

print("[p330re] annotated %d syscalls, %d unresolved" % (annotated, unresolved))