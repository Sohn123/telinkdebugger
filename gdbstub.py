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

 Tier 2 (STUBBED here, to be wired in from the parallel RE pass - look for
         "TIER 2 SEAM" markers and openocd-re-findings.md):
   - g/G/p/P   register read/write
   - s         single-step
   - Z0/z0     software breakpoints
   - Z1/z1     hardware breakpoints
   Each returns an "unsupported yet" empty RSP packet today.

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
HALT_VALUE = 0x05     # PLACEHOLDER: current firmware's SWS_CPU_STOP
RESUME_VALUE = 0x88   # UNVERIFIED: BDT "start" candidate
STEP_VALUE = 0x06     # UNVERIFIED: BDT "stall" candidate (Tier 2)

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
# Target backends. The Target interface is the clean seam between the RSP
# layer and "how we actually talk to silicon". BridgeTarget drives the real
# Pico bridge; MockTarget is an in-memory fake so the RSP layer is fully
# testable with no hardware.
# ============================================================================
class Target:
    """Abstract target. GDB-address-space in, bytes out."""

    def read_memory(self, addr, length):
        raise NotImplementedError

    def write_memory(self, addr, data):
        """Return True on success, False if the region is unwritable/unmapped."""
        raise NotImplementedError

    def halt(self):
        raise NotImplementedError

    def resume(self):
        raise NotImplementedError

    # ---- TIER 2 SEAM: registers / step. See openocd-re-findings.md. --------
    def read_registers(self):
        return None  # None -> RSP layer replies "unsupported" (empty packet)

    def write_registers(self, data):
        return False

    def read_register(self, regnum):
        return None

    def write_register(self, regnum, value):
        return False

    def step(self):
        return False
    # ------------------------------------------------------------------------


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

    def __init__(self, bridge, amap, runstate_reg, halt_value, resume_value,
                 step_value):
        self.bridge = bridge
        self.amap = amap
        self.runstate_reg = runstate_reg
        self.halt_value = halt_value
        self.resume_value = resume_value
        self.step_value = step_value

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
    so the flash region's read-only behaviour is exercised too.
    """

    def __init__(self, amap, runstate_reg, halt_value, resume_value,
                 step_value):
        self.amap = amap
        self.mem = {}
        self.runstate_reg = runstate_reg
        self.halt_value = halt_value
        self.resume_value = resume_value
        self.step_value = step_value
        self.runstate = halt_value  # starts halted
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

    def halt(self):
        self.runstate = self.halt_value
        log.info("mock halt: runstate <- 0x%02x", self.halt_value)

    def resume(self):
        self.runstate = self.resume_value
        log.info("mock resume: runstate <- 0x%02x", self.resume_value)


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
    def __init__(self, target, amap):
        self.target = target
        self.amap = amap
        self.conn = None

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
            # Tier 1 advertises continue only. (s/S are Tier-2 stubs.)
            self.conn.send_packet("vCont;c;C")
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
        self.conn.send_packet(data.hex())
        return True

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
        # TIER 1 LIMITATION: we have no breakpoint/halt-event detection yet
        # (that is Tier 2). So a continue runs the core and blocks until the
        # user presses Ctrl-C in gdb, at which point we halt and report a stop.
        log.info("continue: core resumed; waiting for interrupt (Ctrl-C)")
        while True:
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

    # ---- detach / kill -----------------------------------------------------
    def _h_detach(self, rest):
        self.conn.send_packet("OK")
        log.info("detach")
        return False

    def _h_kill(self, rest):
        log.info("kill")
        return False

    # ========================================================================
    # TIER 2 SEAMS - stubs awaiting the RE pass. See openocd-re-findings.md
    # (debugger-work/). Each returns an empty "unsupported" RSP packet today.
    # Filling them in is localized to these methods + the Target backend.
    # ========================================================================
    def _h_read_regs(self, rest):
        # TODO(Tier 2): read r0-r15+cpsr. Either dedicated TC32 debug registers
        # (then just bridge R/W) or the code-injection "spill". See plan.
        data = self.target.read_registers()
        if data is None:
            self.conn.send_packet("")  # unsupported yet
            return True
        self.conn.send_packet(data.hex())
        return True

    def _h_write_regs(self, rest):
        # TODO(Tier 2): write all regs. openocd-re-findings.md.
        self.conn.send_packet("")
        return True

    def _h_read_reg(self, rest):
        # TODO(Tier 2): read one reg (p<n>). openocd-re-findings.md.
        self.conn.send_packet("")
        return True

    def _h_write_reg(self, rest):
        # TODO(Tier 2): write one reg (P<n>=<val>). openocd-re-findings.md.
        self.conn.send_packet("")
        return True

    def _h_step(self, rest):
        # TODO(Tier 2): single-step via STEP_VALUE / temp breakpoints.
        # openocd-re-findings.md open question #4.
        self.conn.send_packet("")
        return True

    def _h_insert_bp(self, rest):
        # TODO(Tier 2): Z0 software bp (patch trap opcode), Z1 hardware bp
        # (4 HW breakpoints via debug registers). openocd-re-findings.md.
        self.conn.send_packet("")
        return True

    def _h_remove_bp(self, rest):
        # TODO(Tier 2): z0/z1 breakpoint removal. openocd-re-findings.md.
        self.conn.send_packet("")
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

    # Loudly surface the UNVERIFIED run-state values so nobody mistakes the
    # placeholders for ground truth.
    log.warning("run-state: reg=0x%x halt=0x%02x resume=0x%02x step=0x%02x "
                "(halt=firmware placeholder; resume/step UNVERIFIED - set via "
                "--resume-value/--step-value once the RE resolves them)",
                args.runstate_reg, args.halt_value, args.resume_value,
                args.step_value)
    if args.swire_addr_mask == 0xFFFF:
        log.info("swire addressing: 16-bit window (current firmware). "
                 "register/SRAM windows alias; target one region per session.")

    if args.mock:
        target = MockTarget(amap, args.runstate_reg, args.halt_value,
                            args.resume_value, args.step_value)
        log.info("MOCK target active (no hardware).")
    else:
        bridge = Bridge(args.serial_port, args.baud)
        if not bridge.connect():
            log.error("bridge connect (i) failed - check wiring/power, then "
                      "try client.py probe_width / activate first.")
            return 1
        target = BridgeTarget(bridge, amap, args.runstate_reg,
                             args.halt_value, args.resume_value,
                             args.step_value)

    stub = GdbStub(target, amap)
    try:
        stub.serve_forever(args.host, args.listen)
    except KeyboardInterrupt:
        log.info("shutting down")
    return 0


if __name__ == "__main__":
    sys.exit(main())
