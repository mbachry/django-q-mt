import ctypes
import errno
import logging
import os
import platform

from ptrace.debugger import ProcessSignal, PtraceDebugger

logger = logging.getLogger('django-q.ptrace')

PTRACE_GETREGSET = 0x4204
PTRACE_SETREGSET = 0x4205
PTRACE_GET_SYSCALL_INFO = 0x420E
PTRACE_SYSCALL_INFO_ENTRY = 1
PTRACE_SYSCALL_INFO_EXIT = 2
NT_PRSTATUS = 1
NT_ARM_SYSTEM_CALL = 0x404
IS_ARM64 = platform.machine() in ('aarch64', 'arm64')


_libc = ctypes.CDLL(None, use_errno=True)
_libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
_libc.ptrace.restype = ctypes.c_long


class _Iovec(ctypes.Structure):
    _fields_ = [('iov_base', ctypes.c_void_p), ('iov_len', ctypes.c_size_t)]


class _UserPtRegs(ctypes.Structure):
    # struct user_pt_regs
    _fields_ = [
        ('regs', ctypes.c_uint64 * 31),  # regs[0] == x0
        ('sp', ctypes.c_uint64),
        ('pc', ctypes.c_uint64),
        ('pstate', ctypes.c_uint64),
    ]


class _SyscallEntry(ctypes.Structure):
    _fields_ = [('nr', ctypes.c_uint64), ('args', ctypes.c_uint64 * 6)]


class _SyscallExit(ctypes.Structure):
    _fields_ = [('rval', ctypes.c_int64), ('is_error', ctypes.c_uint8)]


class _SyscallSeccomp(ctypes.Structure):
    _fields_ = [('nr', ctypes.c_uint64), ('args', ctypes.c_uint64 * 6), ('ret_data', ctypes.c_uint32)]


class _SyscallInfoUnion(ctypes.Union):
    _fields_ = [('entry', _SyscallEntry), ('exit', _SyscallExit), ('seccomp', _SyscallSeccomp)]


class _PtraceSyscallInfo(ctypes.Structure):
    _fields_ = [
        ('op', ctypes.c_uint8),
        ('reserved', ctypes.c_uint8),
        ('flags', ctypes.c_uint16),
        ('arch', ctypes.c_uint32),
        ('instruction_pointer', ctypes.c_uint64),
        ('stack_pointer', ctypes.c_uint64),
        ('u', _SyscallInfoUnion),
    ]


def _raw_ptrace(op: int, tid: int, addr: int, data: int) -> int:
    ctypes.set_errno(0)
    res = _libc.ptrace(op, tid, addr, data)
    if res == -1:
        err = ctypes.get_errno()
        if err != 0:
            raise OSError(err, os.strerror(err))
    return res


def _set_syscall_nr(thread, nr: int) -> None:
    if IS_ARM64:
        scno = ctypes.c_int(nr)
        iov = _Iovec(ctypes.addressof(scno), ctypes.sizeof(scno))
        _raw_ptrace(PTRACE_SETREGSET, thread.pid, NT_ARM_SYSTEM_CALL, ctypes.addressof(iov))
    else:
        thread.setreg('orig_rax', ctypes.c_uint64(nr).value)


def _set_syscall_return(thread, val: int) -> None:
    u64 = ctypes.c_uint64(val).value
    if IS_ARM64:
        regs = _UserPtRegs()
        iov = _Iovec(ctypes.addressof(regs), ctypes.sizeof(regs))
        _raw_ptrace(PTRACE_GETREGSET, thread.pid, NT_PRSTATUS, ctypes.addressof(iov))
        regs.regs[0] = u64
        iov.iov_len = ctypes.sizeof(regs)
        _raw_ptrace(PTRACE_SETREGSET, thread.pid, NT_PRSTATUS, ctypes.addressof(iov))
    else:
        thread.setreg('rax', u64)


def unblock_thread(pid, tid, ret_err: int = -errno.ETIMEDOUT):
    debugger = PtraceDebugger()
    try:
        if tid != pid:
            debugger.addProcess(pid, False)
        thread = debugger.addProcess(tid, False, is_thread=True)

        thread.syscall()
        while True:
            try:
                debugger.waitSyscall()
            except ProcessSignal as e:
                e.process.syscall(e.signum)
                continue

            info = _PtraceSyscallInfo()
            _raw_ptrace(
                PTRACE_GET_SYSCALL_INFO,
                tid,
                ctypes.sizeof(info),
                ctypes.addressof(info),
            )
            if info.op == PTRACE_SYSCALL_INFO_ENTRY:
                _set_syscall_nr(thread, -1)
                _set_syscall_return(thread, ret_err)
                logger.info(f'thread {tid=} aborted syscall {info.u.entry.nr} -> {ret_err}')
                return
            if info.op == PTRACE_SYSCALL_INFO_EXIT:
                _set_syscall_return(thread, ret_err)
                logger.info(f'thread {tid=} overrode exiting syscall -> {ret_err}')
                return
    finally:
        debugger.quit()
