#!/usr/bin/env python3
"""
Unit tests for CVE-2026-143466 BPF_CGROUP_SETSOCKOPT guard, Seccomp profile invariants,
and Falco 0.45.2+ PT_ENUMFLAGS8 output formatting safety.
"""

import json
import os
import struct
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GUARD_PATH = os.path.join(REPO_ROOT, "ebpf", "block_ipv6_addrform.py")

loader = SourceFileLoader("block_ipv6_addrform", GUARD_PATH)
spec = spec_from_loader("block_ipv6_addrform", loader)
guard = module_from_spec(spec)
loader.exec_module(guard)


class TestCve2026143466Mitigations(unittest.TestCase):
    def test_universal_ebpf_bytecode_layout(self):
        prog = guard.build_ipv6_addrform_bpf_insns()
        self.assertEqual(len(prog), 7 * 8)
        insns = [struct.unpack_from("<BBhi", prog, i * 8) for i in range(7)]
        self.assertEqual(insns[0], (0xb7, 0x00, 0, 1))
        self.assertEqual(insns[1], (0x61, 0x12, 24, 0))
        self.assertEqual(insns[2], (0x55, 0x02, 3, 41))
        self.assertEqual(insns[3], (0x61, 0x12, 28, 0))
        self.assertEqual(insns[4], (0x55, 0x02, 1, 1))
        self.assertEqual(insns[5], (0xb7, 0x00, 0, 0))
        self.assertEqual(insns[6], (0x95, 0x00, 0, 0))

    def test_behavioral_probe_preserves_v6only(self):
        res = guard.probe_ipv6_addrform()
        self.assertEqual(res["cve"], "CVE-2026-143466")
        self.assertIn(res["status"], ("BLOCKED", "PATCHED_KERNEL", "VULNERABLE_ACTIVE", "IPV6_DISABLED"))
        if res["status"] != "IPV6_DISABLED":
            self.assertTrue(res["ipv6_v6only_ok"])

    def test_seccomp_profile_blocks_ipv6_addrform_with_enoprotoopt(self):
        profile_path = os.path.join(REPO_ROOT, "seccomp", "seccomp-kernel-cve-mitigation.json")
        with open(profile_path, "r", encoding="utf-8") as f:
            profile = json.load(f)
        match = any(
            "setsockopt" in r.get("names", [])
            and r.get("action") == "SCMP_ACT_ERRNO"
            and r.get("errnoRet") == 92
            and any(a.get("index") == 1 and a.get("value") == 41 for a in r.get("args", []))
            and any(a.get("index") == 2 and a.get("value") == 1 for a in r.get("args", []))
            for r in profile.get("syscalls", [])
        )
        self.assertTrue(match, "Missing CVE-2026-143466 setsockopt rule with errnoRet=92")

    def test_falco_rules_avoid_pt_enumflags8_rawarg_output_crash(self):
        rules_path = os.path.join(REPO_ROOT, "helm", "falco-rules-kernel-cve.yaml")
        with open(rules_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        output_lines = [ln for ln in lines if ln.lstrip().startswith("output:")]
        self.assertGreaterEqual(len(output_lines), 4)
        for ln in output_lines:
            self.assertNotIn("%evt.rawarg.level", ln)
            self.assertNotIn("%evt.rawarg.optname", ln)
        full_text = "".join(lines)
        self.assertIn("%evt.arg.level", full_text)
        self.assertIn("77515ab12e49", full_text)


if __name__ == "__main__":
    unittest.main()
