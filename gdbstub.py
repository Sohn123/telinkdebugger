#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""
gdbstub.py - host-side GDB Remote Serial Protocol (RSP) server for the
             Telink TLSR8251 (TC32 core), bridged over the Pico SWS debugger.

This lets `tc32-elf-gdb` (and therefore Ghidra's gdb agent) do LIVE debugging
of a TLSR8251 lock through the existing Raspberry Pi Pico SWS bridge. It is a
pure host-side program: it speaks RSP to gdb on a TCP socket, and the existing
bridge control protocol (see client.py / src/telinkdebugger.cpp) on the serial
side. No new firmware is required for Tier 1.

------------------------------------------------------------------------------
 CAPABILITY TIERS (see debugger-work/B-LIVE-DEBUG-PLAN.md)
------------------------------------------------------------------------------
 Tier 1 (THIS FILE, mechanism-independent, works now):
   - RSP transport: $..#xx framing, +/- ack, qSupported, target description
     XML (qXfer:features:read), ? stop reply, D detach, k kill, vCont?, c.
   - m/M memory read/write mapped to the bridge (SRAM/registers via swire
     R/W; flash via the SPI read path, read-only in v1).
   - halt/continue by writing the run-state register 0x602.

 Tier 2 (IMPLEMENTED here, under DOCUMENTED ASSUMPTIONS - see openocd-re-
         findings.md and the per-flag notes in build_arg_parser() below):
   - g/G/p/P   register read/write, via TWO pluggable backends selected with
               --reg-backend: "window" (a swire-accessible debug-register
               window at REG_WINDOW_BASE, the cheap/likely case, DEFAULT) or
               "spill" (code injection: run an assembled TC32 stub that dumps
               r0-r15+cpsr to a scratch SRAM buffer, then read it back).
   - Z0/z0     software breakpoints: patch a TC32 trap opcode (TRAP_OPCODE,
               default 0xce00 = TC32 permanently-undefined instruction),
               resume, poll halt-detect, restore. Reads via `m` are masked so
               gdb never sees the injected trap.
   - Z1/z1     hardware breakpoints: 4 slots written to comparator registers
               at HWBP_BASE. UNCONFIGURED BY DEFAULT -> empty packet so gdb
               falls back to software breakpoints.
   - s/S       single-step: SOFTWARE step by default (--step-mode sw): a
               minimal TC32 control-flow decoder computes the next PC(s),
               plants temporary software breakpoints there, resumes, catches
               the halt, removes them. --step-mode hw tries a configurable HW
               step and otherwise no-ops back to sw.

   EVERY Tier-2 mechanism rests on an assumption the bench has NOT yet
   confirmed (the dongle hid the swire-level HOW from the RE). Each assumption
   is a CONFIG constant + CLI flag with a safe default and a comment saying
   what to probe to confirm it; a loud startup WARNING lists them. ONLY --mock
   is validated in code; hardware validation is Alex's (see the runbook).

------------------------------------------------------------------------------
 ADDRESS MAP  (GDB address  ==  TLSR8251 physical address, per datasheet 2.1.1)
------------------------------------------------------------------------------
 The ELF / Ghidra use the chip's physical addresses. We translate each GDB
 address to a bridge operation:

   GDB range (phys)        Size     Target      Bridge access
   ---------------------------------------------------------------------------
   0x00000000-0x0007FFFF   512 KiB  Flash       SPI read path (read_flash_block);
                                                flash_off = gdb_addr. READ-ONLY v1.
   0x00800000-0x0083FFFF   256 KiB  Registers   swire R/W (R/W cmds);
                                                swire = (gdb_addr - 0x800000) & MASK
   0x00840000-0x00847FFF    32 KiB  SRAM        swire R/W (R/W cmds);
                                                swire = (gdb_addr - 0x840000) & MASK

 MASK is --swire-addr-mask, default 0xFFFF.

 IMPORTANT hardware/firmware caveat (open, for the RE / firmware pass):
   The current bridge control protocol carries a 16-BIT swire address
   (`R%04x%04x` / `read_hex_word`), and the firmware's write_address() forces
   the top byte to 0x00 even in 3-byte mode. So only a 16-bit swire window is
   reachable today, and the register and SRAM windows therefore ALIAS in swire
   space (both map from a 0-based offset). This mirrors what the existing tools
   already do (client.py read_ram reads SRAM from swire 0x0000; the firmware
   halts by writing swire 0x602). In practice, target one region per session.
   Full 24-bit addressing (so 0x800602 != 0x840602 != 0x000602) needs a
   firmware change (wider R/W field + a real top address byte); that is RE/
   firmware-pass work. When it lands, set --swire-addr-mask 0xFFFFFF and the
   per-region --*-swire-base flags; no code change here is required.
"""

import argparse
import logging
import socket
import sys
import threading

log = logging.getLogger("gdbstub")


# ----------------------------------------------------------------------------
# Run-state register values.
#
# These are the single biggest OPEN QUESTION from the RE (see
# B-LIVE-DEBUG-PLAN.md open question #2). They are NOT baked in: they are
# module defaults, overridable from the CLI, so Alex / the RE can set the
# right values without editing code.
#
#   RUNSTATE_REG  swire address of the run-state register.
#   HALT_VALUE    value that halts the core. 0x05 is what the CURRENT firmware
#                 writes (SWS_CPU_STOP in telinkdebugger.cpp) - a PLACEHOLDER.
#                 The Telink BDT suggests 0x06 ("stall"); unverified.
#   RESUME_VALUE  value that resumes. BDT "start" is 0x88 - UNVERIFIED guess.
#   STEP_VALUE    value for a single hardware step - UNVERIFIED; step is Tier 2.
# ----------------------------------------------------------------------------
RUNSTATE_REG = 0x602
HALT_VALUE = 0x05     # CONFIRMED (RE): EVK_MCU_Reset writes 0x602<-0x05
RESUME_VALUE = 0x88   # CONFIRMED (RE): EVK_MCU_Run   writes 0x602<-0x88
STEP_VALUE = 0x06     # UNVERIFIED: BDT "stall" candidate (HW step, Tier 2)
BOOT_VALUE = 0x84     # CONFIRMED (RE): EVK_MCU_Boot writes 0x602<-0x84
                      # (boot/run a stub already staged in SRAM)


# ----------------------------------------------------------------------------
# TIER 2 CONFIGURABLE ASSUMPTIONS.
#
# The dongle abstracted the swire-level HOW for registers / step / HW-bp, so
# the RE could NOT recover these. Each is a best-guess default here, overridable
# from the CLI without touching code. The comment on each says what to PROBE on
# the bench to confirm it. A loud startup WARNING re-lists the unverified ones.
# ----------------------------------------------------------------------------

# (1a) Register "window" backend: assume a swire-accessible debug-register
#      window exposes r0..r15(+cpsr) as 32-bit words once halted. REG_WINDOW_BASE
#      is the swire address of reg[0]; reg[i] is at REG_WINDOW_BASE + i*4.
#      BENCH PROBE: with the core halted, sweep swire 0x600-0x6ff reading 4-byte
#      words and look for a block of 17 that tracks known register values (e.g.
#      set sp/pc from gdb, or compare against a spill dump). 0x602 (run-state)
#      lives in this space, so a GPR/PC window plausibly sits nearby.
DEFAULT_REG_BACKEND = "window"
DEFAULT_REG_WINDOW_BASE = 0x6c0   # GUESS: just above the 0x602 run-state reg.

# (1b) Register "spill" backend: code injection. Stage SPILL_STUB in scratch
#      SRAM, run it (see SET-PC mechanism below), read the dumped buffer.
#      DEFAULT_SCRATCH_ADDR is a GDB-space (== physical) SRAM address where both
#      the stub and its spill buffer live; the stub's final word is patched with
#      the buffer's address. SPILL_BUF_OFFSET places the buffer after the stub.
#      BENCH PROBE: confirm this SRAM is free during a halt and that the SET-PC
#      mechanism actually transfers control to the stub (see below).
DEFAULT_SCRATCH_ADDR = 0x840000   # SRAM region base (see ADDRESS MAP).

# SPILL_STUB: assembled TC32 (tc32-elf-as). Source + .bin:
#   debugger-work/tc32-regspill-stub.s / .bin
# Dumps r0-r15(+cpsr) to the scratch buffer, then self-parks in a tight loop.
# The LAST 4 bytes are a little-endian buffer-address literal patched at load
# time (SPILL_STUB_BUFPTR_OFF). Caveats (best-effort, documented in the .s):
#   - sp is captured after a balanced push/pop (== entry sp);
#   - buf[15]/pc is the STUB's pc, NOT the debuggee pc (lost once we redirect);
#   - cpsr (tmrcs) capture is best-effort.
SPILL_STUB = bytes.fromhex(
    "c0640c0f3fd7036c385079504006b850"
    "4806f85050063851580678516006b851"
    "6806f8517006385278067852c86bb852"
    "fe87c046efbeadde"
)
SPILL_STUB_BUFPTR_OFF = 52         # offset of the 4-byte buffer-addr literal

# LOAD_STUB: assembled TC32 for spill-mode register WRITE (best-effort). Loads
# r0-r7 from the scratch buffer then parks; high regs / sp / lr / pc / cpsr are
# NOT restored. Source: debugger-work/tc32-regload-stub.s.
LOAD_STUB = bytes.fromhex("010f7fdf3f58fe87efbeadde")
LOAD_STUB_BUFPTR_OFF = 8

# SET-PC + RUN mechanism (shared by spill run-stub and, in theory, step/HW).
#   "boot":     write BOOT_VALUE (0x84) to the run-state reg. CONFIRMED (RE) to
#               "boot/run a stub staged in SRAM" - but the fixed SRAM ENTRY
#               address the core boots to is NOT known. ASSUMPTION: it is
#               DEFAULT_SCRATCH_ADDR, so the stub is staged there.
#               BENCH PROBE: stage a stub that writes a sentinel to a known
#               address, boot (0x602<-0x84), and see if the sentinel appears;
#               bisect the stage address to find the real boot entry.
#   "regwrite": write reg[15]=entry (needs the window backend), then resume.
#               Circular for spill-without-window; documented.
DEFAULT_SETPC_MODE = "boot"

# (2) SOFTWARE BREAKPOINT trap opcode. 0xce00 is the TC32 permanently-undefined
#     instruction (verified: tc32-elf-objdump decodes 0xce00 as "undefined
#     instruction"). ASSUMPTION: executing it halts the core back to the
#     debugger rather than vectoring to a firmware exception handler.
#     BENCH PROBE: plant it, continue, and confirm halt-detect fires AT the
#     planted address. If it instead vectors away, switch TRAP_OPCODE to a real
#     breakpoint/service opcode once identified (e.g. a tserv/SWI variant).
TRAP_OPCODE = 0xce00

# (3) HARDWARE BREAKPOINTS: 4 comparator slots (RE: indices 0..3). The target
#     debug registers are UNKNOWN (dongle-internal). UNCONFIGURED by default:
#     HWBP_BASE=None -> Z1 returns the empty packet so gdb uses software bp.
#     When known, set --hwbp-base and the per-slot stride/control layout.
#     BENCH PROBE: find the comparator address + enable registers (likely in
#     the 0x600 debug-register space); set one to a known PC and confirm a hit.
DEFAULT_HWBP_BASE = None
DEFAULT_HWBP_SLOT_STRIDE = 0x08   # bytes between slot N and slot N+1
DEFAULT_HWBP_ADDR_OFF = 0x00      # within a slot: offset of the 32-bit address
DEFAULT_HWBP_CTRL_OFF = 0x04      # within a slot: offset of the control byte
DEFAULT_HWBP_CTRL_ENABLE = 0x01   # value written to the control byte to enable

# HALT DETECTION: how we poll "am I halted?". ASSUMPTION: read a status byte
# over swire and test it. Defaults mirror the RE's box convention (status in[0]:
# 0x08 == running) applied to the run-state reg - UNVERIFIED on a bare 8251.
#   halted  <=>  (read(HALT_STATUS_REG) & HALT_RUNNING_MASK) != HALT_RUNNING_VAL
# BENCH PROBE: halt, read HALT_STATUS_REG; resume, read again; find a byte/bit
# that differs. Set --halt-status-reg / --halt-running-mask / --halt-running-val
# accordingly. (If 0x602 reads back as the last written value, use
# --halt-running-val 0x88 with mask 0xff.)
DEFAULT_HALT_STATUS_REG = 0x602
DEFAULT_HALT_RUNNING_MASK = 0xFF
DEFAULT_HALT_RUNNING_VAL = 0x08
DEFAULT_HALT_POLL_TIMEOUT = 2.0   # seconds to wait for a halt after a resume
DEFAULT_HALT_POLL_INTERVAL = 0.02

# Mock-execution safety bound (walk at most this many instructions per resume).
MOCK_MAX_STEPS = 256

# Default GDB-address-space region layout (see the ADDRESS MAP table above).
DEFAULT_FLASH_BASE = 0x00000000
DEFAULT_FLASH_SIZE = 0x00080000   # 512 KiB
DEFAULT_REG_BASE = 0x00800000
DEFAULT_REG_SIZE = 0x00040000     # 256 KiB register space
DEFAULT_SRAM_BASE = 0x00840000
DEFAULT_SRAM_SIZE = 0x00008000    # 32 KiB SRAM

DEFAULT_SWIRE_ADDR_MASK = 0xFFFF  # 16-bit swire window (current firmware)

# TC32 register description. Order IS the g/G packet order. 17 regs x 4 bytes.
# r11=fp, r12=ip, r13=sp, r14=lr, r15=pc, then cpsr. Confirm exact order with
# `maint print c-tdesc` once gdb runs (needs AUR ncurses5-compat-libs).
TC32_REGS = [
    ("r0", "uint32"), ("r1", "uint32"), ("r2", "uint32"), ("r3", "uint32"),
    ("r4", "uint32"), ("r5", "uint32"), ("r6", "uint32"), ("r7", "uint32"),
    ("r8", "uint32"), ("r9", "uint32"), ("r10", "uint32"),
    ("fp", "uint32"),          # r11
    ("ip", "uint32"),          # r12
    ("sp", "data_ptr"),        # r13
    ("lr", "code_ptr"),        # r14
    ("pc", "code_ptr"),        # r15
    ("cpsr", "uint32"),
]
REG_COUNT = len(TC32_REGS)
REG_BYTES = REG_COUNT * 4


def build_target_xml():
    """Target description served via qXfer:features:read:target.xml."""
    lines = [
        '<?xml version="1.0"?>',
        '<!DOCTYPE target SYSTEM "gdb-target.dtd">',
        '<target version="1.0">',
        "  <architecture>tc32</architecture>",
        '  <feature name="org.gnu.gdb.tc32.core">',
    ]
    for name, rtype in TC32_REGS:
        lines.append(
            '    <reg name="%s" bitsize="32" type="%s"/>' % (name, rtype)
        )
    lines.append("  </feature>")
    lines.append("</target>")
    return "\n".join(lines) + "\n"


TARGET_XML = build_target_xml()


# ============================================================================
# Address map: pure, hardware-independent translation of GDB addresses to
# bridge operations. Unit-testable without any hardware.
# ============================================================================
class Region:
    FLASH = "flash"
    SWIRE = "swire"

    def __init__(self, name, kind, gdb_base, size, readonly=False,
                 swire_base=0x0000):
        self.name = name
        self.kind = kind
        self.gdb_base = gdb_base
        self.size = size
        self.readonly = readonly
        self.swire_base = swire_base

    @property
    def gdb_end(self):
        return self.gdb_base + self.size

    def contains(self, addr):
        return self.gdb_base <= addr < self.gdb_end


class AddressMap:
    def __init__(self, regions, swire_mask=DEFAULT_SWIRE_ADDR_MASK):
        self.regions = list(regions)
        self.swire_mask = swire_mask

    def find(self, addr):
        for r in self.regions:
            if r.contains(addr):
                return r
        return None

    def clamp_len(self, region, addr, length):
        """Clamp a length so [addr, addr+length) stays inside one region."""
        return min(length, region.gdb_end - addr)

    def to_swire(self, region, addr):
        """GDB address -> 16/24-bit swire address for the R/W commands."""
        return (region.swire_base + (addr - region.gdb_base)) & self.swire_mask

    def to_flash_off(self, region, addr):
        return addr - region.gdb_base


def default_address_map(args):
    regions = [
        Region("flash", Region.FLASH, args.flash_base, args.flash_size,
               readonly=True),
        Region("registers", Region.SWIRE, args.reg_base, args.reg_size,
               swire_base=args.reg_swire_base),
        Region("sram", Region.SWIRE, args.sram_base, args.sram_size,
               swire_base=args.sram_swire_base),
    ]
    return AddressMap(regions, swire_mask=args.swire_addr_mask)


# ============================================================================
# Tier-2 config: a flat bag of the documented assumptions, built from the CLI.
# Passed to the targets (register/bp mechanism) and to the stub (bookkeeping).
# ============================================================================
class Tier2Config:
    def __init__(self, args):
        self.reg_backend = args.reg_backend
        self.reg_window_base = args.reg_window_base
        self.scratch_addr = args.scratch_addr
        self.setpc_mode = args.setpc_mode
        self.boot_value = args.boot_value
        self.trap_opcode = args.trap_opcode
        self.step_mode = args.step_mode
        self.hwbp_base = args.hwbp_base
        self.hwbp_slot_stride = args.hwbp_slot_stride
        self.hwbp_addr_off = args.hwbp_addr_off
        self.hwbp_ctrl_off = args.hwbp_ctrl_off
        self.hwbp_ctrl_enable = args.hwbp_ctrl_enable
        self.halt_status_reg = args.halt_status_reg
        self.halt_running_mask = args.halt_running_mask
        self.halt_running_val = args.halt_running_val
        self.halt_timeout = args.halt_timeout
        self.halt_interval = args.halt_interval

    @property
    def trap_bytes(self):
        """Trap opcode as little-endian bytes (TC32 is little-endian)."""
        return bytes([self.trap_opcode & 0xFF, (self.trap_opcode >> 8) & 0xFF])


# ============================================================================
# Minimal TC32 control-flow decoder (for SOFTWARE single-step).
#
# TC32 is ARM-Thumb-like. Encodings below were CONFIRMED by assembling with the
# local tc32-elf-as and reading the bytes back (see debugger-work notes), NOT
# guessed from ARM Thumb:
#   unconditional branch "tj"   : 0x8000 | imm11            (mask 0xF800)
#   conditional branch "tj<cc>" : 0xC000 | cond<<8 | imm8   (mask 0xF000);
#                                 cond 0xE = undefined, 0xF = service(swi)
#   branch-link "tjl" (32-bit)  : H1 0x9000|imm[22:12], H2 0x9800|imm[11:1]
#   branch-exchange "tjex Rm"   : 0x0700 | Rm<<3            (mask 0xFF80)
#   pop with pc "tpop {..,pc}"  : 0x6D00 | reglist          (mask 0xFF00)
# All relative targets use the Thumb rule target = (pc_of_instr + 4) + off*2.
#
# Returns a dict:
#   {"size": 2|4, "fallthrough": addr, "targets": [addrs], "kind": str}
# "targets" is every POSSIBLE next PC (for planting step breakpoints).
# "fallthrough"/"taken" let the mock pick one concrete successor to execute.
# Unknown / computed-PC instructions -> fall-through only, with kind "unknown".
# ============================================================================
def _sign_extend(value, bits):
    if value & (1 << (bits - 1)):
        value -= (1 << bits)
    return value


def tc32_decode(pc, read_u16, read_reg):
    """Decode the control flow of the instruction at pc. read_u16(addr)->int,
    read_reg(n)->int (n in 0..16). See module comment for the return shape."""
    op = read_u16(pc) & 0xFFFF
    size = 2
    fall = pc + 2
    taken = None
    kind = "seq"

    if (op & 0xF800) == 0x9000:
        # 32-bit branch-link (tjl). Target = pc+4 + signed offset.
        h2 = read_u16(pc + 2) & 0xFFFF
        size = 4
        fall = pc + 4
        if (h2 & 0xF800) == 0x9800:
            off = (((op & 0x7FF) << 12) | ((h2 & 0x7FF) << 1))
            off = _sign_extend(off, 23)
            taken = (pc + 4 + off) & 0xFFFFFFFF
            kind = "call"
        else:
            kind = "unknown"  # unrecognised 32-bit form -> fall-through only
    elif (op & 0xF800) == 0x8000:
        # unconditional branch (tj)
        off = _sign_extend(op & 0x7FF, 11)
        taken = (pc + 4 + off * 2) & 0xFFFFFFFF
        fall = None
        kind = "branch"
    elif (op & 0xF000) == 0xC000:
        cond = (op >> 8) & 0xF
        if cond < 0xE:
            off = _sign_extend(op & 0xFF, 8)
            taken = (pc + 4 + off * 2) & 0xFFFFFFFF
            kind = "cond"
        # cond 0xE (undefined) / 0xF (service): leave as fall-through
    elif (op & 0xFF80) == 0x0700:
        # branch-exchange (tjex Rm) - return/indirect. Target from a register.
        rm = (op >> 3) & 0xF
        taken = read_reg(rm) & 0xFFFFFFFE
        fall = None
        kind = "bx"
    elif (op & 0xFF00) == 0x6D00:
        # pop {..., pc}: pc loaded from top of the popped block.
        reglist = op & 0xFF
        count = bin(reglist).count("1")
        sp = read_reg(13)
        popped = read_u16(sp + count * 4) | (read_u16(sp + count * 4 + 2) << 16)
        taken = popped & 0xFFFFFFFE
        fall = None
        kind = "return"

    targets = []
    if fall is not None:
        targets.append(fall & 0xFFFFFFFF)
    if taken is not None and taken not in targets:
        targets.append(taken)
    if not targets:  # pure computed-PC we couldn't resolve
        targets = [pc + size]
        kind = "unknown"
    return {"size": size, "fallthrough": fall, "taken": taken,
            "targets": targets, "kind": kind}


# ============================================================================
# Target backends. The Target interface is the clean seam between the RSP
# layer and "how we actually talk to silicon". BridgeTarget drives the real
# Pico bridge; MockTarget is an in-memory fake so the RSP layer is fully
# testable with no hardware.
# ============================================================================
class Target:
    """Abstract target. GDB-address-space in, bytes out.

    Subclasses MUST provide the hardware primitives: read_memory, write_memory,
    halt, resume, boot, is_halted. The Tier-2 register/HW-bp/halt-wait logic
    here is written once against those primitives (see openocd-re-findings.md
    and the Tier2Config assumptions).
    """

    def __init__(self, amap, cfg):
        self.amap = amap
        self.cfg = cfg

    # ---- primitives subclasses implement -----------------------------------
    def read_memory(self, addr, length):
        raise NotImplementedError

    def write_memory(self, addr, data):
        """Return True on success, False if the region is unwritable/unmapped."""
        raise NotImplementedError

    def halt(self):
        raise NotImplementedError

    def resume(self):
        raise NotImplementedError

    def boot(self):
        """Boot/run a stub staged in SRAM (run-state <- BOOT_VALUE)."""
        raise NotImplementedError

    def is_halted(self):
        """Poll whether the core is halted (Tier-2 halt detection)."""
        raise NotImplementedError

    # ---- halt-wait ---------------------------------------------------------
    def wait_halt(self, timeout=None):
        """Poll is_halted() until True or timeout. Returns True if halted."""
        import time
        if timeout is None:
            timeout = self.cfg.halt_timeout
        deadline = time.monotonic() + timeout
        while True:
            if self.is_halted():
                return True
            if time.monotonic() >= deadline:
                log.warning("wait_halt: timed out after %.2fs (halt-detect "
                            "is an ASSUMPTION - check --halt-* flags)", timeout)
                return False
            time.sleep(self.cfg.halt_interval)

    # ---- registers: dispatch to the selected backend -----------------------
    def _u32le(self, b):
        return int.from_bytes(b, "little")

    def read_registers(self):
        if self.cfg.reg_backend == "spill":
            return self._regs_read_spill()
        return self._regs_read_window()

    def write_registers(self, data):
        if len(data) < REG_BYTES:
            return False
        vals = [self._u32le(data[i * 4:i * 4 + 4]) for i in range(REG_COUNT)]
        if self.cfg.reg_backend == "spill":
            return self._regs_write_spill(vals)
        return self._regs_write_window(vals)

    def read_register(self, regnum):
        if regnum < 0 or regnum >= REG_COUNT:
            return None
        all_regs = self.read_registers()
        if all_regs is None:
            return None
        return all_regs[regnum * 4:regnum * 4 + 4]

    def write_register(self, regnum, value_bytes):
        if regnum < 0 or regnum >= REG_COUNT:
            return False
        if self.cfg.reg_backend == "spill":
            # Best-effort: fold into a full write via the buffer.
            cur = self.read_registers()
            if cur is None:
                return False
            buf = bytearray(cur)
            buf[regnum * 4:regnum * 4 + 4] = value_bytes[:4]
            vals = [self._u32le(buf[i * 4:i * 4 + 4]) for i in range(REG_COUNT)]
            return self._regs_write_spill(vals)
        # window: a single 32-bit swire write.
        return self.write_memory_swire(
            self.cfg.reg_window_base + regnum * 4, value_bytes[:4])

    # ---- (1a) window backend: reg[i] at REG_WINDOW_BASE + i*4 (swire) ------
    def _regs_read_window(self):
        data = self.read_memory_swire(self.cfg.reg_window_base, REG_BYTES)
        if data is None or len(data) < REG_BYTES:
            return None
        return bytes(data[:REG_BYTES])

    def _regs_write_window(self, vals):
        for i, v in enumerate(vals):
            if not self.write_memory_swire(
                    self.cfg.reg_window_base + i * 4,
                    (v & 0xFFFFFFFF).to_bytes(4, "little")):
                return False
        return True

    # ---- (1b) spill backend: run an injected TC32 stub ---------------------
    def _spill_buf_addr(self):
        # Buffer sits just after the stub, word-aligned.
        off = (len(SPILL_STUB) + 3) & ~3
        return self.cfg.scratch_addr + off

    def _stage_stub(self, stub, bufptr_off, entry, buf_addr):
        patched = bytearray(stub)
        patched[bufptr_off:bufptr_off + 4] = buf_addr.to_bytes(4, "little")
        return self.write_memory(entry, bytes(patched))

    def _run_staged(self, entry):
        """SET-PC + RUN the staged stub, then wait for it to park and halt."""
        if self.cfg.setpc_mode == "regwrite":
            # Needs a working register write (window). Circular under spill.
            if not self._regs_write_window_pc(entry):
                return False
            self.resume()
        else:  # "boot": run-state <- BOOT_VALUE, core enters SRAM at `entry`
            self.boot()
        # The stub parks in a tight loop; we halt it after a settle, then read.
        self.wait_halt()
        return True

    def _regs_write_window_pc(self, pc):
        return self.write_memory_swire(
            self.cfg.reg_window_base + 15 * 4,
            (pc & 0xFFFFFFFF).to_bytes(4, "little"))

    def _regs_read_spill(self):
        entry = self.cfg.scratch_addr
        buf = self._spill_buf_addr()
        if not self._stage_stub(SPILL_STUB, SPILL_STUB_BUFPTR_OFF, entry, buf):
            return None
        if not self._run_staged(entry):
            return None
        data = self.read_memory(buf, REG_BYTES)
        if data is None or len(data) < REG_BYTES:
            return None
        return bytes(data[:REG_BYTES])

    def _regs_write_spill(self, vals):
        # Best-effort: write the buffer, run the LOAD stub (restores r0-r7 only).
        entry = self.cfg.scratch_addr
        buf = self._spill_buf_addr()
        payload = b"".join((v & 0xFFFFFFFF).to_bytes(4, "little") for v in vals)
        if not self.write_memory(buf, payload):
            return False
        if not self._stage_stub(LOAD_STUB, LOAD_STUB_BUFPTR_OFF, entry, buf):
            return False
        return self._run_staged(entry)

    # ---- (3) hardware breakpoints ------------------------------------------
    def set_hw_breakpoint(self, slot, addr):
        if self.cfg.hwbp_base is None:
            return False
        base = self.cfg.hwbp_base + slot * self.cfg.hwbp_slot_stride
        ok = self.write_memory_swire(base + self.cfg.hwbp_addr_off,
                                     (addr & 0xFFFFFFFF).to_bytes(4, "little"))
        ok = ok and self.write_memory_swire(
            base + self.cfg.hwbp_ctrl_off,
            bytes([self.cfg.hwbp_ctrl_enable & 0xFF]))
        return ok

    def clear_hw_breakpoint(self, slot, addr):
        if self.cfg.hwbp_base is None:
            return False
        base = self.cfg.hwbp_base + slot * self.cfg.hwbp_slot_stride
        return self.write_memory_swire(base + self.cfg.hwbp_ctrl_off,
                                       bytes([0x00]))

    def read_memory_swire(self, swire_addr, length):
        """Raw swire read of the debug-register space (register window). GDB
        address translation is bypassed: these are swire addresses directly."""
        raise NotImplementedError

    def write_memory_swire(self, swire_addr, data):
        """Raw swire write for debug registers (register window, HW-bp
        comparators). Subclasses override for the real bridge / mock space."""
        raise NotImplementedError


class Bridge:
    """
    Serial control-protocol client for the Pico SWS bridge. Mirrors the wire
    framing in client.py / src/telinkdebugger.cpp:

        i             connect/init     -> '#' comments then S (ok) / E (err)
        RXXXXYYYY     read YYYY bytes from swire addr XXXX (16-bit hex) -> hex, S
        WXXXXYYYY..   write YYYY bytes to swire addr XXXX, hex pairs    -> S
        r0 / r1       reset pin low / high
        g             take device out of reset (run)

    Every transaction is logged for debugging.
    """

    def __init__(self, port, baud=115200, timeout=2.0):
        import serial  # lazy: --mock must work without pyserial installed
        self.ser = serial.Serial(
            port, baud, serial.EIGHTBITS, serial.PARITY_NONE,
            serial.STOPBITS_ONE, timeout=timeout,
        )
        log.info("bridge: opened %s @ %d baud", port, baud)

    def _readchar(self):
        while True:
            c = self.ser.read()
            if c == b"":
                raise TimeoutError("serial read timeout (no response)")
            if c == b"#":  # comment line: skip to newline
                while c != b"\n":
                    c = self.ser.read()
                    if c == b"":
                        raise TimeoutError("serial read timeout (no response)")
                continue
            if c not in (b"\n", b"\r", b" "):
                return c

    def _readhex(self):
        h = bytearray()
        while True:
            c = self._readchar()
            if c == b"E":
                raise IOError("bridge protocol error (E)")
            if c == b"S":
                break
            h.append(c[0])
        return bytes.fromhex(h.decode("ascii"))

    def _wait_status(self):
        while True:
            c = self._readchar()
            if c == b"S":
                return True
            if c == b"E":
                return False

    def connect(self):
        log.debug("bridge TX: i (connect)")
        self.ser.write(b"i")
        ok = self._wait_status()
        log.info("bridge: connect -> %s", "S" if ok else "E")
        return ok

    def read_swire(self, swire_addr, length):
        cmd = b"R%04x%04x" % (swire_addr & 0xFFFF, length & 0xFFFF)
        log.debug("bridge TX: %s", cmd.decode())
        self.ser.write(cmd)
        data = self._readhex()
        log.debug("bridge RX: %d bytes", len(data))
        return data

    def write_swire(self, swire_addr, data):
        cmd = b"W%04x%04x" % (swire_addr & 0xFFFF, len(data) & 0xFFFF)
        log.debug("bridge TX: %s + %d data bytes", cmd.decode(), len(data))
        self.ser.write(cmd)
        for b in data:
            self.ser.write(b"%02x" % b)
        # firmware replies S after a W; drain it so it is not read as a value
        self._wait_status()

    def write_byte(self, swire_addr, value):
        self.write_swire(swire_addr, bytes([value & 0xFF]))

    def read_byte(self, swire_addr):
        return self.read_swire(swire_addr, 1)[0]

    # ---- SPI flash read path (mirror of client.py read_flash_block) --------
    def read_flash(self, flash_off, length):
        out = bytearray()
        self.write_byte(0x0D, 0x00)                 # flash CS enable
        self.write_byte(0x0C, 0x03)                 # READ command
        self.write_byte(0x0C, (flash_off >> 16) & 0xFF)
        self.write_byte(0x0C, (flash_off >> 8) & 0xFF)
        self.write_byte(0x0C, flash_off & 0xFF)
        self.write_byte(0xB3, 0x80)                 # SWS -> FIFO mode
        for _ in range(length):
            self.write_byte(0x0C, 0xFF)
            out.append(self.read_byte(0x0C))
        self.write_byte(0xB3, 0x00)                 # SWS -> RAM mode
        self.write_byte(0x0D, 0x01)                 # flash CS disable
        return bytes(out)

    def reset(self, high):
        self.ser.write(b"r1" if high else b"r0")
        self._wait_status()

    def run(self):
        self.ser.write(b"g")


class BridgeTarget(Target):
    """Real target: AddressMap + Bridge + run-state control."""

    def __init__(self, bridge, amap, cfg, runstate_reg, halt_value,
                 resume_value, step_value, boot_value):
        super().__init__(amap, cfg)
        self.bridge = bridge
        self.runstate_reg = runstate_reg
        self.halt_value = halt_value
        self.resume_value = resume_value
        self.step_value = step_value
        self.boot_value = boot_value

    # ---- raw swire debug-register access (register window, HW-bp) ----------
    def read_memory_swire(self, swire_addr, length):
        return self.bridge.read_swire(swire_addr & self.amap.swire_mask, length)

    def write_memory_swire(self, swire_addr, data):
        self.bridge.write_swire(swire_addr & self.amap.swire_mask, data)
        return True

    def boot(self):
        log.info("boot: runstate[0x%x] <- 0x%02x (run SRAM stub)",
                 self.runstate_reg, self.boot_value)
        self.bridge.write_byte(self.runstate_reg, self.boot_value)

    def is_halted(self):
        raw = self.bridge.read_byte(self.cfg.halt_status_reg)
        running = (raw & self.cfg.halt_running_mask) == self.cfg.halt_running_val
        return not running

    def read_memory(self, addr, length):
        region = self.amap.find(addr)
        if region is None:
            log.warning("read: unmapped addr 0x%08x", addr)
            return None
        length = self.amap.clamp_len(region, addr, length)
        if region.kind == Region.FLASH:
            off = self.amap.to_flash_off(region, addr)
            return self.bridge.read_flash(off, length)
        swire = self.amap.to_swire(region, addr)
        return self.bridge.read_swire(swire, length)

    def write_memory(self, addr, data):
        region = self.amap.find(addr)
        if region is None:
            log.warning("write: unmapped addr 0x%08x", addr)
            return False
        if region.readonly:
            log.warning("write: region '%s' is read-only (addr 0x%08x)",
                        region.name, addr)
            return False
        swire = self.amap.to_swire(region, addr)
        self.bridge.write_swire(swire, data)
        return True

    def halt(self):
        log.info("halt: runstate[0x%x] <- 0x%02x", self.runstate_reg,
                 self.halt_value)
        self.bridge.write_byte(self.runstate_reg, self.halt_value)

    def resume(self):
        log.info("resume: runstate[0x%x] <- 0x%02x", self.runstate_reg,
                 self.resume_value)
        self.bridge.write_byte(self.runstate_reg, self.resume_value)


class MockTarget(Target):
    """In-memory fake target so the RSP layer runs with no hardware.

    Memory is a flat dict keyed by GDB address; the address map is still used
    so the flash region's read-only behaviour is exercised too. Tier-2 is
    modelled end-to-end: a 17-entry register file, a swire debug-register space
    (register window + HW-bp comparators), a resume that WALKS the TC32 decoder
    until it lands on a planted trap opcode (software breakpoint / step target)
    and self-parks otherwise (so Tier-1 "continue until Ctrl-C" still holds),
    and a spill path that simulates the injected stub's effect.
    """

    def __init__(self, amap, cfg, runstate_reg, halt_value, resume_value,
                 step_value, boot_value):
        super().__init__(amap, cfg)
        self.mem = {}
        self.swire_mem = {}            # HW-bp comparators etc. (swire space)
        self.runstate_reg = runstate_reg
        self.halt_value = halt_value
        self.resume_value = resume_value
        self.step_value = step_value
        self.boot_value = boot_value
        self.runstate = halt_value     # starts halted
        self.mock_take_branch = False  # test knob: resolve cond/branch walk
        # Register file: recognisable seed so reg reads show known values.
        self.regs = [
            0x00000000, 0x11111111, 0x22222222, 0x33333333,
            0x44444444, 0x55555555, 0x66666666, 0x77777777,
            0x88888888, 0x99999999, 0xAAAAAAAA, 0xBBBBBBBB,
            0xCCCCCCCC, 0x00840100, 0x00000201, 0x00000400,
            0x00000013,
        ]
        self._seed()

    def _seed(self):
        # Seed each region with a recognisable pattern so a round-trip read
        # returns something non-trivial.
        for region in self.amap.regions:
            base = region.gdb_base
            pat = {
                Region.FLASH: 0xA0,
                Region.SWIRE: 0x50,
            }[region.kind]
            for i in range(min(region.size, 0x40)):
                self.mem[base + i] = (pat + i) & 0xFF

    def read_memory(self, addr, length):
        region = self.amap.find(addr)
        if region is None:
            return None
        length = self.amap.clamp_len(region, addr, length)
        return bytes(self.mem.get(addr + i, 0x00) for i in range(length))

    def write_memory(self, addr, data):
        region = self.amap.find(addr)
        if region is None:
            return False
        if region.readonly:
            return False
        for i, b in enumerate(data):
            self.mem[addr + i] = b
        return True

    # ---- swire debug-register space: register window maps onto self.regs ---
    def _in_window(self, a):
        return self.cfg.reg_window_base <= a < self.cfg.reg_window_base + REG_BYTES

    def read_memory_swire(self, swire_addr, length):
        out = bytearray()
        for i in range(length):
            a = swire_addr + i
            if self._in_window(a):
                off = a - self.cfg.reg_window_base
                out.append((self.regs[off // 4] >> (8 * (off % 4))) & 0xFF)
            else:
                out.append(self.swire_mem.get(a, 0x00))
        return bytes(out)

    def write_memory_swire(self, swire_addr, data):
        for i, b in enumerate(data):
            a = swire_addr + i
            if self._in_window(a):
                off = a - self.cfg.reg_window_base
                idx, sh = off // 4, 8 * (off % 4)
                self.regs[idx] = ((self.regs[idx] & ~(0xFF << sh))
                                  | (b << sh)) & 0xFFFFFFFF
            else:
                self.swire_mem[a] = b
        return True

    def halt(self):
        self.runstate = self.halt_value
        log.info("mock halt: runstate <- 0x%02x", self.halt_value)

    def resume(self):
        self.runstate = self.resume_value
        log.info("mock resume: runstate <- 0x%02x", self.resume_value)
        self._walk_until_trap()

    def boot(self):
        self.runstate = self.boot_value
        log.info("mock boot: runstate <- 0x%02x (run SRAM stub)",
                 self.boot_value)
        self._simulate_staged_stub()
        self.runstate = self.halt_value  # stub parks -> we treat it as halted

    def is_halted(self):
        return self.runstate not in (self.resume_value, self.boot_value)

    def _read_u16(self, addr):
        d = self.read_memory(addr, 2)
        if d is None or len(d) < 2:
            return 0
        return d[0] | (d[1] << 8)

    def _walk_until_trap(self):
        """Model execution: step the decoder from pc until a trap opcode (an
        active software/step breakpoint) is reached. If none is reached within
        MOCK_MAX_STEPS, leave the core RUNNING so continue waits for Ctrl-C."""
        pc = self.regs[15]
        for _ in range(MOCK_MAX_STEPS):
            if self._read_u16(pc) == self.cfg.trap_opcode:
                self.regs[15] = pc
                self.runstate = self.halt_value
                log.info("mock: hit trap at 0x%08x -> halt", pc)
                return
            dec = tc32_decode(pc, self._read_u16, lambda n: self.regs[n])
            if self.mock_take_branch and dec["taken"] is not None:
                pc = dec["taken"]
            elif dec["fallthrough"] is not None:
                pc = dec["fallthrough"]
            elif dec["taken"] is not None:
                pc = dec["taken"]
            else:
                pc = pc + dec["size"]
            self.regs[15] = pc & 0xFFFFFFFF
        log.info("mock: no trap within %d steps -> stays running", MOCK_MAX_STEPS)

    def _simulate_staged_stub(self):
        """Simulate the effect of the injected spill/load stub staged in SRAM."""
        entry = self.cfg.scratch_addr
        first2 = self.read_memory(entry, 2)
        if first2 == SPILL_STUB[:2]:
            ptr = int.from_bytes(
                self.read_memory(entry + SPILL_STUB_BUFPTR_OFF, 4), "little")
            payload = b"".join((self.regs[i] & 0xFFFFFFFF).to_bytes(4, "little")
                               for i in range(REG_COUNT))
            self.write_memory(ptr, payload)
            log.info("mock spill: dumped regs to buffer 0x%08x", ptr)
        elif first2 == LOAD_STUB[:2]:
            ptr = int.from_bytes(
                self.read_memory(entry + LOAD_STUB_BUFPTR_OFF, 4), "little")
            data = self.read_memory(ptr, REG_BYTES)
            for i in range(8):  # load stub restores r0-r7 only (best-effort)
                self.regs[i] = int.from_bytes(data[i * 4:i * 4 + 4], "little")
            log.info("mock spill-write: loaded r0-r7 from buffer 0x%08x", ptr)


# ============================================================================
# RSP server.
# ============================================================================
INTERRUPT = 0x03  # Ctrl-C from gdb during a continue


def checksum(payload):
    return sum(payload) & 0xFF


class RspConnection:
    """Framing + ack handling over one accepted socket."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()
        self.no_ack = False

    def _fill(self):
        chunk = self.sock.recv(4096)
        if not chunk:
            raise ConnectionError("gdb closed the connection")
        self.buf.extend(chunk)

    def _next_byte(self):
        while not self.buf:
            self._fill()
        return self.buf.pop(0)

    def recv_packet(self):
        """Return (kind, payload). kind is 'packet', 'interrupt', or 'ack'."""
        while True:
            b = self._next_byte()
            if b == INTERRUPT:
                return ("interrupt", b"")
            if b in (ord("+"), ord("-")):
                # bare ack/nak between packets; report so caller can ignore
                return ("ack", bytes([b]))
            if b == ord("$"):
                payload = bytearray()
                while True:
                    c = self._next_byte()
                    if c == ord("#"):
                        break
                    payload.append(c)
                hi = self._next_byte()
                lo = self._next_byte()
                got = int(bytes([hi, lo]), 16)
                if got != checksum(payload):
                    log.warning("rsp: bad checksum, NAK")
                    if not self.no_ack:
                        self.sock.sendall(b"-")
                    continue
                if not self.no_ack:
                    self.sock.sendall(b"+")
                log.debug("rsp RX: %s", bytes(payload).decode("latin1"))
                return ("packet", bytes(payload))
            # stray byte between packets: ignore

    def send_packet(self, payload):
        if isinstance(payload, str):
            payload = payload.encode("latin1")
        frame = b"$" + payload + b"#" + b"%02x" % checksum(payload)
        log.debug("rsp TX: %s", payload.decode("latin1"))
        self.sock.sendall(frame)
        if self.no_ack:
            return
        # wait for +/- ack; retransmit once on -
        while True:
            kind, data = self.recv_packet()
            if kind == "ack":
                if data == b"-":
                    log.warning("rsp: got NAK, retransmitting")
                    self.sock.sendall(frame)
                    continue
                return
            # gdb sent a new packet without acking (no-ack-ish); push back
            # is awkward, so just treat first non-ack as implicit ack.
            self._pushback(kind, data)
            return

    _pending = None

    def _pushback(self, kind, data):
        self._pending = (kind, data)

    def take_pending(self):
        p = self._pending
        self._pending = None
        return p


class GdbStub:
    def __init__(self, target, amap, cfg):
        self.target = target
        self.amap = amap
        self.cfg = cfg
        self.conn = None
        # Software-breakpoint shadow map: addr -> saved original bytes. Reads
        # via `m` are masked so gdb never sees the injected trap opcode.
        self.sw_breakpoints = {}
        # Hardware-breakpoint slot allocation: addr -> slot index (0..3).
        self.hw_breakpoints = {}

    def serve_forever(self, host, port):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        log.info("listening for gdb on %s:%d  (target remote %s:%d)",
                 host, port, host, port)
        while True:
            sock, peer = srv.accept()
            log.info("gdb connected from %s", peer)
            self.conn = RspConnection(sock)
            try:
                self._session()
            except (ConnectionError, BrokenPipeError) as e:
                log.info("session ended: %s", e)
            finally:
                sock.close()
                self.conn = None

    def _recv(self):
        pending = self.conn.take_pending()
        if pending is not None:
            return pending
        return self.conn.recv_packet()

    def _session(self):
        while True:
            kind, payload = self._recv()
            if kind == "ack":
                continue
            if kind == "interrupt":
                # interrupt outside of a continue: halt and report stop
                self.target.halt()
                self.conn.send_packet("S02")
                continue
            if not self._dispatch(payload):
                return  # kill/detach

    # ---- packet dispatch ---------------------------------------------------
    def _dispatch(self, pkt):
        if pkt == b"":
            self.conn.send_packet("")
            return True
        c = chr(pkt[0])
        rest = pkt[1:]
        handler = {
            "?": self._h_halt_reason,
            "q": self._h_query,
            "Q": self._h_query_set,
            "v": self._h_v,
            "H": self._h_set_thread,
            "m": self._h_read_mem,
            "M": self._h_write_mem,
            "X": self._h_write_mem_binary,
            "g": self._h_read_regs,
            "G": self._h_write_regs,
            "p": self._h_read_reg,
            "P": self._h_write_reg,
            "c": self._h_continue,
            "C": self._h_continue,
            "s": self._h_step,
            "S": self._h_step,
            "Z": self._h_insert_bp,
            "z": self._h_remove_bp,
            "D": self._h_detach,
            "k": self._h_kill,
        }.get(c)
        if handler is None:
            self.conn.send_packet("")  # unknown -> empty
            return True
        return handler(rest)

    def _h_halt_reason(self, rest):
        self.conn.send_packet("S05")  # SIGTRAP: stopped/halted
        return True

    def _h_set_thread(self, rest):
        self.conn.send_packet("OK")
        return True

    def _h_query(self, rest):
        text = rest.decode("latin1")
        if text.startswith("Supported"):
            feats = "PacketSize=4000;qXfer:features:read+"
            self.conn.send_packet(feats)
            return True
        if text.startswith("Xfer:features:read:"):
            return self._h_qxfer(text[len("Xfer:features:read:"):])
        if text == "Attached":
            self.conn.send_packet("1")
            return True
        if text == "C":
            self.conn.send_packet("QC1")
            return True
        if text == "fThreadInfo":
            self.conn.send_packet("m1")
            return True
        if text == "sThreadInfo":
            self.conn.send_packet("l")
            return True
        if text.startswith("Symbol"):
            self.conn.send_packet("OK")
            return True
        # qTStatus, qOffsets, qrcmd, ... : not supported -> empty
        self.conn.send_packet("")
        return True

    def _h_query_set(self, rest):
        # We do NOT advertise QStartNoAckMode (acks stay on). Anything else: ok.
        self.conn.send_packet("")
        return True

    def _h_qxfer(self, spec):
        # spec = "<annex>:<offset>,<length>"
        try:
            annex, rng = spec.split(":", 1)
            off_s, len_s = rng.split(",", 1)
            offset = int(off_s, 16)
            length = int(len_s, 16)
        except ValueError:
            self.conn.send_packet("E00")
            return True
        if annex != "target.xml":
            self.conn.send_packet("E00")
            return True
        blob = TARGET_XML.encode("latin1")
        chunk = blob[offset:offset + length]
        prefix = b"l" if offset + length >= len(blob) else b"m"
        self.conn.send_packet(prefix + chunk)
        return True

    def _h_v(self, rest):
        text = rest.decode("latin1")
        if text == "Cont?":
            # Tier 2: continue AND step are supported.
            self.conn.send_packet("vCont;c;C;s;S")
            return True
        if text.startswith("Cont"):
            return self._h_vcont(text[len("Cont"):])
        if text == "MustReplyEmpty":
            self.conn.send_packet("")
            return True
        self.conn.send_packet("")
        return True

    def _h_vcont(self, actions):
        # actions like ";c" or ";c:1". We only honour continue.
        if ";c" in actions or ";C" in actions:
            return self._do_continue()
        if ";s" in actions or ";S" in actions:
            return self._h_step(b"")
        self.conn.send_packet("")
        return True

    # ---- memory ------------------------------------------------------------
    def _h_read_mem(self, rest):
        try:
            addr_s, len_s = rest.decode("latin1").split(",", 1)
            addr = int(addr_s, 16)
            length = int(len_s, 16)
        except ValueError:
            self.conn.send_packet("E01")
            return True
        data = self.target.read_memory(addr, length)
        if data is None:
            self.conn.send_packet("E01")
            return True
        data = self._mask_breakpoints(addr, data)
        self.conn.send_packet(data.hex())
        return True

    def _mask_breakpoints(self, addr, data):
        """Overlay the saved original bytes for any software breakpoint that
        overlaps [addr, addr+len), so gdb never sees the injected trap."""
        if not self.sw_breakpoints:
            return data
        buf = bytearray(data)
        for bp_addr, saved in self.sw_breakpoints.items():
            for i, orig in enumerate(saved):
                pos = bp_addr + i - addr
                if 0 <= pos < len(buf):
                    buf[pos] = orig
        return bytes(buf)

    def _h_write_mem(self, rest):
        try:
            head, hexdata = rest.decode("latin1").split(":", 1)
            addr_s, len_s = head.split(",", 1)
            addr = int(addr_s, 16)
            data = bytes.fromhex(hexdata)
        except ValueError:
            self.conn.send_packet("E01")
            return True
        ok = self.target.write_memory(addr, data)
        self.conn.send_packet("OK" if ok else "E01")
        return True

    def _h_write_mem_binary(self, rest):
        # X (binary write): decline so gdb falls back to M (avoids un-escaping).
        self.conn.send_packet("")
        return True

    # ---- run control -------------------------------------------------------
    def _h_continue(self, rest):
        return self._do_continue()

    def _do_continue(self):
        self.target.resume()
        log.info("continue: core resumed; polling halt-detect + Ctrl-C")
        # Tier 2: poll the target's halt detection (a software breakpoint, or a
        # HW breakpoint, trips it) WHILE also watching the socket for a Ctrl-C.
        # If halt-detect never fires (e.g. no breakpoints, or it is unconfigured
        # on this bench), this degrades to the Tier-1 behaviour: wait for Ctrl-C.
        import select
        while True:
            try:
                if self.target.is_halted():
                    self._on_breakpoint_hit()
                    self.conn.send_packet("S05")  # SIGTRAP
                    return True
            except NotImplementedError:
                pass  # no halt-detect: fall through to Ctrl-C wait only
            r, _, _ = select.select([self.conn.sock], [], [],
                                    self.cfg.halt_interval)
            if not r:
                continue
            kind, data = self.conn.recv_packet()
            if kind == "interrupt":
                self.target.halt()
                self.conn.send_packet("S02")  # SIGINT
                return True
            if kind == "packet":
                # gdb sent another packet (e.g. detach) mid-continue
                self.target.halt()
                self.conn._pushback(kind, data)
                return True

    def _on_breakpoint_hit(self):
        """On a software-breakpoint halt, rewind PC onto the breakpoint and
        restore the original bytes so execution can resume correctly later.
        TC32, like Thumb, does NOT auto-rewind here (the trap is undefined, not
        a BKPT that re-points PC) - under the halt-at-trap assumption the core
        stops AT the trap address, so no PC fix-up is needed. Documented: if the
        bench shows PC lands one instruction PAST the trap, adjust here."""
        # Nothing to do for the trap-halts-at-address assumption; left as a
        # single, clearly-marked seam for the bench result.
        return

    # ---- detach / kill -----------------------------------------------------
    def _h_detach(self, rest):
        self.conn.send_packet("OK")
        log.info("detach")
        return False

    def _h_kill(self, rest):
        log.info("kill")
        return False

    # ========================================================================
    # TIER 2 - registers, single-step, breakpoints. See openocd-re-findings.md
    # and the Tier2Config assumptions. The mechanism lives in the Target; these
    # handlers are RSP plumbing + breakpoint bookkeeping.
    # ========================================================================
    def _h_read_regs(self, rest):
        data = self.target.read_registers()
        if data is None:
            self.conn.send_packet("")  # backend unavailable -> unsupported
            return True
        self.conn.send_packet(data.hex())
        return True

    def _h_write_regs(self, rest):
        try:
            data = bytes.fromhex(rest.decode("latin1"))
        except ValueError:
            self.conn.send_packet("E01")
            return True
        ok = self.target.write_registers(data)
        self.conn.send_packet("OK" if ok else "E01")
        return True

    def _h_read_reg(self, rest):
        try:
            regnum = int(rest.decode("latin1"), 16)
        except ValueError:
            self.conn.send_packet("E01")
            return True
        val = self.target.read_register(regnum)
        if val is None:
            self.conn.send_packet("")
            return True
        self.conn.send_packet(val.hex())
        return True

    def _h_write_reg(self, rest):
        try:
            regnum_s, val_s = rest.decode("latin1").split("=", 1)
            regnum = int(regnum_s, 16)
            value = bytes.fromhex(val_s)
        except ValueError:
            self.conn.send_packet("E01")
            return True
        ok = self.target.write_register(regnum, value)
        self.conn.send_packet("OK" if ok else "E01")
        return True

    # ---- single-step -------------------------------------------------------
    def _h_step(self, rest):
        # Optional "s<addr>": resume from addr first (rare); we honour the
        # common no-arg form and let read_register give the current PC.
        if self.cfg.step_mode == "hw":
            if self._hw_step():
                self.conn.send_packet("S05")
                return True
            log.warning("step-mode hw unavailable -> falling back to sw step")
        ok = self._sw_step()
        self.conn.send_packet("S05" if ok else "E01")
        return True

    def _read_pc(self):
        pc_bytes = self.target.read_register(15)
        if pc_bytes is None:
            return None
        return int.from_bytes(pc_bytes, "little")

    def _read_u16(self, addr):
        d = self.target.read_memory(addr, 2)
        if d is None or len(d) < 2:
            return 0
        # mask any planted trap so decode sees the real instruction
        d = self._mask_breakpoints(addr, d)
        return d[0] | (d[1] << 8)

    def _read_reg_int(self, n):
        b = self.target.read_register(n)
        return 0 if b is None else int.from_bytes(b, "little")

    def _hw_step(self):
        # RE hinted a HW single-step (box opcode 0xA4) exists, but the swire
        # sequence is unknown. Expose it as a target hook; default: unavailable.
        return getattr(self.target, "hw_step", lambda: False)()

    def _sw_step(self):
        """Software single-step: decode current instruction, plant temporary
        software breakpoints at every possible next PC, resume, catch the halt,
        remove them. Depends on register-read working (for PC and for bx/pop
        targets). Documented assumption: see module header."""
        pc = self._read_pc()
        if pc is None:
            log.warning("sw-step: register read unavailable (need --reg-backend "
                        "that works on the bench)")
            return False
        dec = tc32_decode(pc, self._read_u16, self._read_reg_int)
        targets = [t for t in dec["targets"]]
        if dec["kind"] == "unknown":
            log.warning("sw-step: undecoded instruction at 0x%08x "
                        "(0x%04x) - stepping fall-through only",
                        pc, self._read_u16(pc))
        log.info("sw-step: pc=0x%08x kind=%s next=%s",
                 pc, dec["kind"], [hex(t) for t in targets])
        temps = self._plant_temp_breakpoints(targets)
        try:
            self.target.resume()
            self.target.wait_halt()
        finally:
            self._remove_temp_breakpoints(temps)
        return True

    def _plant_temp_breakpoints(self, addrs):
        planted = []
        for a in addrs:
            if a in self.sw_breakpoints:
                continue  # already a user breakpoint there
            saved = self.target.read_memory(a, len(self.cfg.trap_bytes))
            if saved is None:
                continue
            if self.target.write_memory(a, self.cfg.trap_bytes):
                planted.append((a, saved))
        return planted

    def _remove_temp_breakpoints(self, planted):
        for a, saved in planted:
            self.target.write_memory(a, saved)

    # ---- breakpoints -------------------------------------------------------
    def _parse_bp(self, rest):
        # "<type>,<addr>,<kind>"
        parts = rest.decode("latin1").split(",")
        bptype = int(parts[0])
        addr = int(parts[1], 16)
        return bptype, addr

    def _h_insert_bp(self, rest):
        try:
            bptype, addr = self._parse_bp(rest)
        except (ValueError, IndexError):
            self.conn.send_packet("E01")
            return True
        if bptype == 0:
            return self._insert_sw_bp(addr)
        if bptype == 1:
            return self._insert_hw_bp(addr)
        self.conn.send_packet("")  # other types unsupported
        return True

    def _h_remove_bp(self, rest):
        try:
            bptype, addr = self._parse_bp(rest)
        except (ValueError, IndexError):
            self.conn.send_packet("E01")
            return True
        if bptype == 0:
            return self._remove_sw_bp(addr)
        if bptype == 1:
            return self._remove_hw_bp(addr)
        self.conn.send_packet("")
        return True

    def _insert_sw_bp(self, addr):
        if addr in self.sw_breakpoints:
            self.conn.send_packet("OK")
            return True
        saved = self.target.read_memory(addr, len(self.cfg.trap_bytes))
        if saved is None:
            self.conn.send_packet("E01")
            return True
        if not self.target.write_memory(addr, self.cfg.trap_bytes):
            self.conn.send_packet("E01")
            return True
        self.sw_breakpoints[addr] = bytes(saved)
        log.info("sw-bp set at 0x%08x (trap 0x%04x, saved %s)",
                 addr, self.cfg.trap_opcode, saved.hex())
        self.conn.send_packet("OK")
        return True

    def _remove_sw_bp(self, addr):
        saved = self.sw_breakpoints.pop(addr, None)
        if saved is None:
            self.conn.send_packet("OK")  # idempotent
            return True
        self.target.write_memory(addr, saved)
        log.info("sw-bp cleared at 0x%08x (restored %s)", addr, saved.hex())
        self.conn.send_packet("OK")
        return True

    def _insert_hw_bp(self, addr):
        if self.cfg.hwbp_base is None:
            self.conn.send_packet("")  # unconfigured -> gdb uses software bp
            return True
        if addr in self.hw_breakpoints:
            self.conn.send_packet("OK")
            return True
        used = set(self.hw_breakpoints.values())
        slot = next((s for s in range(4) if s not in used), None)
        if slot is None:
            self.conn.send_packet("E01")  # all 4 slots busy
            return True
        if not self.target.set_hw_breakpoint(slot, addr):
            self.conn.send_packet("E01")
            return True
        self.hw_breakpoints[addr] = slot
        log.info("hw-bp set at 0x%08x in slot %d", addr, slot)
        self.conn.send_packet("OK")
        return True

    def _remove_hw_bp(self, addr):
        slot = self.hw_breakpoints.pop(addr, None)
        if slot is None:
            self.conn.send_packet("OK")
            return True
        self.target.clear_hw_breakpoint(slot, addr)
        log.info("hw-bp cleared at 0x%08x (slot %d)", addr, slot)
        self.conn.send_packet("OK")
        return True


# ============================================================================
# CLI
# ============================================================================
def auto_int(x):
    return int(x, 0)


def build_arg_parser():
    p = argparse.ArgumentParser(
        description="GDB RSP server for the TLSR8251 (TC32) over the Pico "
                    "SWS bridge.")
    p.add_argument("--serial-port", help="bridge control serial port "
                   "(e.g. /dev/ttyACM0); required unless --mock")
    p.add_argument("--baud", type=auto_int, default=115200)
    p.add_argument("--host", default="127.0.0.1", help="TCP bind host")
    p.add_argument("--listen", type=int, default=3333,
                   help="TCP port for gdb (default 3333)")
    p.add_argument("--mock", action="store_true",
                   help="run against an in-memory fake target (no hardware)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="log every RSP packet and bridge transaction")

    # run-state control (the big RE open question - overridable, no code edit)
    p.add_argument("--runstate-reg", type=auto_int, default=RUNSTATE_REG)
    p.add_argument("--halt-value", type=auto_int, default=HALT_VALUE)
    p.add_argument("--resume-value", type=auto_int, default=RESUME_VALUE)
    p.add_argument("--step-value", type=auto_int, default=STEP_VALUE)

    # address map (overridable so RE/firmware changes need no code edit)
    p.add_argument("--swire-addr-mask", type=auto_int,
                   default=DEFAULT_SWIRE_ADDR_MASK,
                   help="swire address mask: 0xFFFF (16-bit, current fw) or "
                        "0xFFFFFF (24-bit, after the firmware fix)")
    p.add_argument("--flash-base", type=auto_int, default=DEFAULT_FLASH_BASE)
    p.add_argument("--flash-size", type=auto_int, default=DEFAULT_FLASH_SIZE)
    p.add_argument("--reg-base", type=auto_int, default=DEFAULT_REG_BASE)
    p.add_argument("--reg-size", type=auto_int, default=DEFAULT_REG_SIZE)
    p.add_argument("--reg-swire-base", type=auto_int, default=0x0000)
    p.add_argument("--sram-base", type=auto_int, default=DEFAULT_SRAM_BASE)
    p.add_argument("--sram-size", type=auto_int, default=DEFAULT_SRAM_SIZE)
    p.add_argument("--sram-swire-base", type=auto_int, default=0x0000)
    p.add_argument("--boot-value", type=auto_int, default=BOOT_VALUE,
                   help="run-state value to boot/run a staged SRAM stub "
                        "(CONFIRMED by RE: 0x84)")

    # ---- Tier 2 assumptions (each a documented best guess; see module top) --
    t2 = p.add_argument_group("Tier 2 (registers / step / breakpoints)")
    t2.add_argument("--reg-backend", choices=("window", "spill"),
                    default=DEFAULT_REG_BACKEND,
                    help="register access mechanism. 'window' (default): a "
                         "swire debug-register window at --reg-window-base. "
                         "'spill': inject a TC32 stub that dumps regs to SRAM. "
                         "PROBE: sweep swire 0x600-0x6ff halted for a GPR/PC "
                         "window; if none, use spill.")
    t2.add_argument("--reg-window-base", type=auto_int,
                    default=DEFAULT_REG_WINDOW_BASE,
                    help="swire addr of reg[0] in window mode; reg[i] at "
                         "base+i*4 (GUESS 0x%x)" % DEFAULT_REG_WINDOW_BASE)
    t2.add_argument("--scratch-addr", type=auto_int,
                    default=DEFAULT_SCRATCH_ADDR,
                    help="GDB-space SRAM addr for the spill stub + buffer, and "
                         "the assumed boot-from-SRAM entry (GUESS 0x%x)"
                         % DEFAULT_SCRATCH_ADDR)
    t2.add_argument("--setpc-mode", choices=("boot", "regwrite"),
                    default=DEFAULT_SETPC_MODE,
                    help="how 'run a staged stub' transfers control: 'boot' "
                         "(run-state<-0x84, enters SRAM) or 'regwrite' (write "
                         "pc reg then resume; needs the window backend)")
    t2.add_argument("--trap-opcode", type=auto_int, default=TRAP_OPCODE,
                    help="software-breakpoint trap halfword (default 0x%04x = "
                         "TC32 undefined instruction)" % TRAP_OPCODE)
    t2.add_argument("--step-mode", choices=("sw", "hw"), default="sw",
                    help="single-step: 'sw' (decode + temp breakpoints, "
                         "default) or 'hw' (configurable HW step, else no-op "
                         "-> sw)")
    t2.add_argument("--hwbp-base", type=auto_int, default=DEFAULT_HWBP_BASE,
                    help="swire base of the 4 HW-bp comparator slots. UNSET by "
                         "default -> Z1 returns empty so gdb uses software bp. "
                         "PROBE: find the comparator/enable debug registers.")
    t2.add_argument("--hwbp-slot-stride", type=auto_int,
                    default=DEFAULT_HWBP_SLOT_STRIDE)
    t2.add_argument("--hwbp-addr-off", type=auto_int,
                    default=DEFAULT_HWBP_ADDR_OFF)
    t2.add_argument("--hwbp-ctrl-off", type=auto_int,
                    default=DEFAULT_HWBP_CTRL_OFF)
    t2.add_argument("--hwbp-ctrl-enable", type=auto_int,
                    default=DEFAULT_HWBP_CTRL_ENABLE)
    t2.add_argument("--halt-status-reg", type=auto_int,
                    default=DEFAULT_HALT_STATUS_REG,
                    help="swire reg polled for halt detection (GUESS 0x%x)"
                         % DEFAULT_HALT_STATUS_REG)
    t2.add_argument("--halt-running-mask", type=auto_int,
                    default=DEFAULT_HALT_RUNNING_MASK)
    t2.add_argument("--halt-running-val", type=auto_int,
                    default=DEFAULT_HALT_RUNNING_VAL,
                    help="running iff (read(status)&mask)==val; else halted "
                         "(GUESS 0x%02x from the RE box convention)"
                         % DEFAULT_HALT_RUNNING_VAL)
    t2.add_argument("--halt-timeout", type=float,
                    default=DEFAULT_HALT_POLL_TIMEOUT)
    t2.add_argument("--halt-interval", type=float,
                    default=DEFAULT_HALT_POLL_INTERVAL)
    return p


def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-5s %(message)s",
        datefmt="%H:%M:%S")

    if not args.mock and not args.serial_port:
        print("error: --serial-port is required (or use --mock)",
              file=sys.stderr)
        return 2

    amap = default_address_map(args)
    cfg = Tier2Config(args)

    # Loudly surface the run-state values (halt/resume/boot now CONFIRMED by the
    # RE; step still a guess).
    log.warning("run-state: reg=0x%x halt=0x%02x resume=0x%02x boot=0x%02x "
                "step=0x%02x (halt/resume/boot CONFIRMED by RE; HW step value "
                "UNVERIFIED)", args.runstate_reg, args.halt_value,
                args.resume_value, args.boot_value, args.step_value)
    # Loudly list the Tier-2 assumptions that the BENCH must still confirm.
    log.warning("TIER-2 UNVERIFIED ASSUMPTIONS (override via flags; see "
                "--help and debugger-work/):")
    log.warning("  reg-backend=%s; window reg[0] @ swire 0x%x (reg[i]=+i*4) "
                "-- PROBE: sweep 0x600-0x6ff halted",
                cfg.reg_backend, cfg.reg_window_base)
    log.warning("  spill: stub staged @ 0x%x, setpc=%s (boot enters SRAM "
                "@scratch; real boot entry UNKNOWN)",
                cfg.scratch_addr, cfg.setpc_mode)
    log.warning("  sw-bp trap opcode=0x%04x -- ASSUMES it halts to debugger, "
                "not a fw exception handler", cfg.trap_opcode)
    log.warning("  halt-detect: halted iff (read[0x%x]&0x%02x)!=0x%02x -- "
                "UNVERIFIED on bare 8251",
                cfg.halt_status_reg, cfg.halt_running_mask, cfg.halt_running_val)
    log.warning("  hw-bp: %s", "base=0x%x (4 slots)" % cfg.hwbp_base
                if cfg.hwbp_base is not None
                else "UNCONFIGURED -> gdb falls back to software breakpoints")
    if args.swire_addr_mask == 0xFFFF:
        log.info("swire addressing: 16-bit window (current firmware). "
                 "register/SRAM windows alias; target one region per session.")

    if args.mock:
        target = MockTarget(amap, cfg, args.runstate_reg, args.halt_value,
                            args.resume_value, args.step_value,
                            args.boot_value)
        log.info("MOCK target active (no hardware).")
    else:
        bridge = Bridge(args.serial_port, args.baud)
        if not bridge.connect():
            log.error("bridge connect (i) failed - check wiring/power, then "
                      "try client.py probe_width / activate first.")
            return 1
        target = BridgeTarget(bridge, amap, cfg, args.runstate_reg,
                             args.halt_value, args.resume_value,
                             args.step_value, args.boot_value)

    stub = GdbStub(target, amap, cfg)
    try:
        stub.serve_forever(args.host, args.listen)
    except KeyboardInterrupt:
        log.info("shutting down")
    return 0


if __name__ == "__main__":
    sys.exit(main())
