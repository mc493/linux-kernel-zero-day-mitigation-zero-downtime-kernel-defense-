#!/usr/bin/env python3
"""
block_ipv6_addrform.py — Zero-Dependency Ring-0 BPF_CGROUP_SETSOCKOPT Guard for CVE-2026-143466

Neutralizes CVE-2026-143466 (Use-After-Rebirth IPV6_ADDRFORM socket conversion UAF, CVSS 7.8,
no user namespace required) across both x86_64 and aarch64 Linux 5.3+ hosts with unified cgroup2
and CONFIG_CGROUP_BPF=y.

Usage:
  python3 ebpf/block_ipv6_addrform.py --status        # Non-destructive behavioral oracle
  sudo python3 ebpf/block_ipv6_addrform.py --apply    # Attach & pin 7-insn BPF_CGROUP_SETSOCKOPT
  sudo python3 ebpf/block_ipv6_addrform.py --retire   # Cleanly unlink after vendor kernel patch
"""

import argparse
import ctypes
import errno
import json
import os
import platform
import socket
import struct
import sys
from typing import Any, Dict

DEFAULT_PIN_PATH = "/sys/fs/bpf/kshield_cve_2026_143466"
DEFAULT_CGROUP2_ROOT = "/sys/fs/cgroup"

BPF_PROG_LOAD = 5
BPF_OBJ_PIN = 6
BPF_OBJ_GET = 7
BPF_LINK_CREATE = 28
BPF_PROG_TYPE_CGROUP_SOCKOPT = 25
BPF_CGROUP_SETSOCKOPT = 22
IPPROTO_IPV6 = 41
IPV6_ADDRFORM = 1

NR_BPF_MAP = {"x86_64": 321, "aarch64": 280, "arm64": 280}


def _insn(code: int, dst: int, src: int, off: int, imm: int) -> bytes:
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)


def build_ipv6_addrform_bpf_insns() -> bytes:
    """
    Returns a 7-instruction universal eBPF program (56 bytes) for BPF_CGROUP_SETSOCKOPT:
      - Reads struct bpf_sockopt->level (offset 24) and optname (offset 28)
      - Rejects (level == IPPROTO_IPV6(41) && optname == IPV6_ADDRFORM(1)) with -EPERM (return 0)
      - Permits all other socket options (return 1)
    """
    return b"".join([
        _insn(0xb7, 0, 0, 0, 1),                # 0: r0 = 1 (ALLOW)
        _insn(0x61, 2, 1, 24, 0),               # 1: r2 = *(u32 *)(r1 + 24) [ctx->level]
        _insn(0x55, 2, 0, 3, IPPROTO_IPV6),     # 2: if r2 != 41 goto +3 (insn 6)
        _insn(0x61, 2, 1, 28, 0),               # 3: r2 = *(u32 *)(r1 + 28) [ctx->optname]
        _insn(0x55, 2, 0, 1, IPV6_ADDRFORM),    # 4: if r2 != 1  goto +1 (insn 6)
        _insn(0xb7, 0, 0, 0, 0),                # 5: r0 = 0 (DENY -> -EPERM)
        _insn(0x95, 0, 0, 0, 0),                # 6: exit
    ])


def _bpf_syscall(cmd: int, attr_buf) -> int:
    arch = platform.machine()
    nr_bpf = NR_BPF_MAP.get(arch)
    if nr_bpf is None:
        raise OSError(errno.ENOSYS, f"Unsupported architecture for bpf(2): {arch}")
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ret = libc.syscall(nr_bpf, cmd, ctypes.byref(attr_buf), ctypes.sizeof(attr_buf))
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(ret)


def probe_ipv6_addrform() -> Dict[str, Any]:
    """
    Non-destructive behavioral oracle for CVE-2026-143466:
      - ENOPROTOOPT (92) -> PATCHED_KERNEL (IPV6_ADDRFORM removed upstream)
      - EPERM (1) / EACCES (13) -> BLOCKED (BPF_CGROUP_SETSOCKOPT or Seccomp active)
      - ENOTCONN (107) -> VULNERABLE_ACTIVE (kernel entered IPV6_ADDRFORM handler)
      - EAFNOSUPPORT (97) -> IPV6_DISABLED
    """
    out: Dict[str, Any] = {
        "cve": "CVE-2026-143466",
        "status": "UNKNOWN",
        "errno": None,
        "errno_name": None,
        "ipv6_v6only_ok": False,
    }
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError as e:
        out["errno"] = e.errno
        out["errno_name"] = errno.errorcode.get(e.errno, str(e.errno))
        out["status"] = "IPV6_DISABLED" if e.errno == errno.EAFNOSUPPORT else "SOCKET_ERROR"
        return out

    try:
        try:
            s.setsockopt(socket.IPPROTO_IPV6, IPV6_ADDRFORM, socket.AF_INET)
            out["status"] = "VULNERABLE_ACTIVE"
        except OSError as e:
            out["errno"] = e.errno
            out["errno_name"] = errno.errorcode.get(e.errno, str(e.errno))
            if e.errno == errno.ENOPROTOOPT:
                out["status"] = "PATCHED_KERNEL"
            elif e.errno in (errno.EPERM, errno.EACCES):
                out["status"] = "BLOCKED"
            elif e.errno == errno.ENOTCONN:
                out["status"] = "VULNERABLE_ACTIVE"
            else:
                out["status"] = f"ERR_{out['errno_name']}"

        try:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            out["ipv6_v6only_ok"] = True
        except OSError:
            out["ipv6_v6only_ok"] = False
    finally:
        s.close()

    return out


def attach_guard(pin_path: str = DEFAULT_PIN_PATH, cgroup_path: str = DEFAULT_CGROUP2_ROOT) -> Dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("Attaching BPF_CGROUP_SETSOCKOPT requires root privileges.")
    if not os.path.isdir(os.path.dirname(pin_path)):
        raise FileNotFoundError(f"bpffs not mounted: {os.path.dirname(pin_path)}")
    if not os.path.isdir(cgroup_path):
        raise FileNotFoundError(f"cgroup2 not mounted: {cgroup_path}")

    pin_bytes = pin_path.encode("utf-8")
    if os.path.exists(pin_path):
        gattr = ctypes.create_string_buffer(144)
        pbuf = ctypes.create_string_buffer(pin_bytes)
        struct.pack_into("Q", gattr, 0, ctypes.addressof(pbuf))
        try:
            fd = _bpf_syscall(BPF_OBJ_GET, gattr)
            os.close(fd)
            return {"action": "ALREADY_PINNED", "pin_path": pin_path, "probe": probe_ipv6_addrform()}
        except OSError:
            os.unlink(pin_path)

    prog = build_ipv6_addrform_bpf_insns()
    ibuf = ctypes.create_string_buffer(prog)
    lbuf = ctypes.create_string_buffer(b"Dual BSD/GPL")
    log_buf = ctypes.create_string_buffer(4096)

    attr = ctypes.create_string_buffer(144)
    struct.pack_into(
        "IIQQIIQ", attr, 0,
        BPF_PROG_TYPE_CGROUP_SOCKOPT, len(prog) // 8,
        ctypes.addressof(ibuf), ctypes.addressof(lbuf),
        1, len(log_buf), ctypes.addressof(log_buf),
    )
    attr[48:64] = b"kshield_143466\x00\x00"
    attr[68:72] = BPF_CGROUP_SETSOCKOPT.to_bytes(4, "little")

    try:
        pfd = _bpf_syscall(BPF_PROG_LOAD, attr)
    except OSError as e:
        vlog = log_buf.value.decode("utf-8", "replace").strip()
        raise OSError(e.errno, f"BPF_PROG_LOAD failed ({e.strerror}): {vlog}") from e

    cfd = os.open(cgroup_path, os.O_RDONLY)
    try:
        lattr = ctypes.create_string_buffer(144)
        struct.pack_into("IIII", lattr, 0, pfd, cfd, BPF_CGROUP_SETSOCKOPT, 0)
        lfd = _bpf_syscall(BPF_LINK_CREATE, lattr)
        try:
            pattr = ctypes.create_string_buffer(144)
            pbuf = ctypes.create_string_buffer(pin_bytes)
            struct.pack_into("QII", pattr, 0, ctypes.addressof(pbuf), lfd, 0)
            _bpf_syscall(BPF_OBJ_PIN, pattr)
        finally:
            os.close(lfd)
    finally:
        os.close(cfd)
        os.close(pfd)

    return {"action": "ATTACHED_AND_PINNED", "pin_path": pin_path, "probe": probe_ipv6_addrform()}


def retire_guard(pin_path: str = DEFAULT_PIN_PATH) -> Dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("Retiring pinned BPF link requires root privileges.")
    if os.path.exists(pin_path):
        os.unlink(pin_path)
        action = "RETIRED_UNLINKED"
    else:
        action = "NOT_PRESENT"
    return {"action": action, "pin_path": pin_path, "probe": probe_ipv6_addrform()}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Ring-0 BPF_CGROUP_SETSOCKOPT guard for CVE-2026-143466 (IPV6_ADDRFORM)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--status", action="store_true", help="Run non-destructive behavioral oracle (default)")
    g.add_argument("--apply", action="store_true", help="Attach and pin 7-insn BPF_CGROUP_SETSOCKOPT guard (root)")
    g.add_argument("--retire", action="store_true", help="Unlink pinned BPF link after kernel upgrade (root)")
    p.add_argument("--pin-path", default=DEFAULT_PIN_PATH, help=f"bpffs pin path (default: {DEFAULT_PIN_PATH})")
    p.add_argument("--cgroup-path", default=DEFAULT_CGROUP2_ROOT, help=f"cgroup2 root (default: {DEFAULT_CGROUP2_ROOT})")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    return p


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.apply:
            res = attach_guard(args.pin_path, args.cgroup_path)
        elif args.retire:
            res = retire_guard(args.pin_path)
        else:
            res = {
                "action": "STATUS",
                "pin_path": args.pin_path,
                "pin_exists": os.path.exists(args.pin_path),
                "probe": probe_ipv6_addrform(),
            }
    except (PermissionError, OSError) as e:
        if args.json:
            print(json.dumps({"error": str(e)}, indent=2))
        else:
            print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        pr = res["probe"]
        print(f"CVE-2026-143466 Guard | action={res['action']} | status={pr['status']} ({pr['errno_name']}) | IPV6_V6ONLY_OK={pr['ipv6_v6only_ok']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
