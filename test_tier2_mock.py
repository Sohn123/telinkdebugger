#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""
test_tier2_mock.py - scripted GDB RSP client that drives gdbstub.py's Tier-2
packets (g/G/p/P, Z0/z0, Z1/z1, s/S) against the in-memory MockTarget. No
hardware. Proves each new packet works at the RSP level; also re-checks the
Tier-1 behaviour (qSupported, m/M, continue-until-interrupt) still holds.

Run: python3 test_tier2_mock.py          (prints a transcript; exits non-zero
                                           on the first failed assertion)
"""
import socket
import threading
import time

import gdbstub


# ---------------------------------------------------------------------------
# Minimal RSP client (ack mode on, matching the server's default).
# ---------------------------------------------------------------------------
class RspClient:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=5)
        self.buf = bytearray()

    def _recv_byte(self):
        while not self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("server closed")
            self.buf.extend(chunk)
        return self.buf.pop(0)

    def _read_ack(self):
        b = self._recv_byte()
        assert b in (ord("+"), ord("-")), "expected ack, got %r" % chr(b)
        return b

    def recv_packet(self):
        # skip to '$'
        while True:
            b = self._recv_byte()
            if b == ord("$"):
                break
        payload = bytearray()
        while True:
            c = self._recv_byte()
            if c == ord("#"):
                break
            payload.append(c)
        self._recv_byte()  # checksum hi
        self._recv_byte()  # checksum lo
        self.sock.sendall(b"+")  # ack it
        return bytes(payload).decode("latin1")

    def cmd(self, payload):
        if isinstance(payload, str):
            payload = payload.encode("latin1")
        cs = sum(payload) & 0xFF
        self.sock.sendall(b"$" + payload + b"#" + b"%02x" % cs)
        self._read_ack()
        return self.recv_packet()

    def interrupt(self):
        self.sock.sendall(b"\x03")

    def close(self):
        self.sock.close()


# ---------------------------------------------------------------------------
# Test harness: build a mock server in-process so we can also poke the target.
# ---------------------------------------------------------------------------
def make_server(extra_argv=()):
    args = gdbstub.build_arg_parser().parse_args(["--mock", *extra_argv])
    amap = gdbstub.default_address_map(args)
    cfg = gdbstub.Tier2Config(args)
    target = gdbstub.MockTarget(amap, cfg, args.runstate_reg, args.halt_value,
                                args.resume_value, args.step_value,
                                args.boot_value)
    stub = gdbstub.GdbStub(target, amap, cfg)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        sock, _ = srv.accept()
        stub.conn = gdbstub.RspConnection(sock)
        try:
            stub._session()
        except (ConnectionError, BrokenPipeError):
            pass
        finally:
            sock.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return target, stub, port, srv


PASS = 0
FAIL = 0


def check(label, cond, detail=""):
    global PASS, FAIL
    mark = "ok  " if cond else "FAIL"
    if cond:
        PASS += 1
    else:
        FAIL += 1
    print("  [%s] %s%s" % (mark, label, (" -- " + detail) if detail else ""))


def le32(hexstr, i):
    """word i (little-endian) out of a g-packet hex string."""
    b = bytes.fromhex(hexstr[i * 8:i * 8 + 8])
    return int.from_bytes(b, "little")


def enc_le32(v):
    return (v & 0xFFFFFFFF).to_bytes(4, "little").hex()


# ---------------------------------------------------------------------------
def test_registers_window():
    print("\n== registers (window backend) ==")
    target, stub, port, srv = make_server()
    c = RspClient("127.0.0.1", port)
    try:
        g = c.cmd("g")
        check("g returns 17 regs", len(g) == 17 * 8, "%d hex chars" % len(g))
        check("g r1 == seed 0x11111111", le32(g, 1) == 0x11111111,
              hex(le32(g, 1)))
        check("g sp(r13) == seed 0x00840100", le32(g, 13) == 0x00840100,
              hex(le32(g, 13)))
        check("g cpsr(16) == seed 0x13", le32(g, 16) == 0x00000013)

        p = c.cmd("pd")  # read reg 0x0d = sp
        check("p 0xd (sp) matches g", int.from_bytes(bytes.fromhex(p),
              "little") == 0x00840100, hex(int.from_bytes(bytes.fromhex(p),
              "little")))

        r = c.cmd("P2=" + enc_le32(0xCAFEF00D))  # write r2
        check("P r2 -> OK", r == "OK", r)
        p = c.cmd("p2")
        check("p r2 reads back written value",
              int.from_bytes(bytes.fromhex(p), "little") == 0xCAFEF00D)

        newregs = "".join(enc_le32(0xA0000000 + i) for i in range(17))
        r = c.cmd("G" + newregs)
        check("G (write all) -> OK", r == "OK", r)
        g2 = c.cmd("g")
        check("G round-trips r7", le32(g2, 7) == 0xA0000007, hex(le32(g2, 7)))
    finally:
        c.close()
        srv.close()


def test_registers_spill():
    print("\n== registers (spill backend: inject TC32 stub) ==")
    target, stub, port, srv = make_server(["--reg-backend", "spill"])
    c = RspClient("127.0.0.1", port)
    try:
        # seed a distinctive register value in the mock CPU file
        target.regs[3] = 0xDEADBEEF
        g = c.cmd("g")
        check("spill g returns 17 regs", len(g) == 17 * 8)
        check("spill g dumped r3", le32(g, 3) == 0xDEADBEEF, hex(le32(g, 3)))
        # confirm the stub + patched buffer pointer were actually staged
        staged = target.read_memory(target.cfg.scratch_addr, 2)
        check("spill stub staged in SRAM", staged == gdbstub.SPILL_STUB[:2],
              staged.hex())
        bufptr = int.from_bytes(target.read_memory(
            target.cfg.scratch_addr + gdbstub.SPILL_STUB_BUFPTR_OFF, 4),
            "little")
        check("stub buffer pointer patched", bufptr == target._spill_buf_addr(),
              hex(bufptr))
        # spill-mode write (best-effort: load stub restores r0-r7)
        r = c.cmd("P1=" + enc_le32(0x12345678))
        check("spill P r1 -> OK", r == "OK", r)
        check("spill write updated r1", target.regs[1] == 0x12345678,
              hex(target.regs[1]))
    finally:
        c.close()
        srv.close()


def test_software_breakpoint():
    print("\n== software breakpoints (Z0/z0) + m masking ==")
    target, stub, port, srv = make_server()
    c = RspClient("127.0.0.1", port)
    try:
        addr = 0x840010
        c.cmd("M%x,2:abcd" % addr)            # put a known halfword there
        before = c.cmd("m%x,2" % addr)
        check("m reads original bytes", before == "abcd", before)
        r = c.cmd("Z0,%x,2" % addr)
        check("Z0 -> OK", r == "OK", r)
        # the trap really landed in target memory...
        raw = bytes(target.mem[addr + i] for i in range(2))
        check("trap opcode written to memory",
              raw == target.cfg.trap_bytes, raw.hex())
        # ...but m still shows the original (masked)
        masked = c.cmd("m%x,2" % addr)
        check("m masks the trap (shadow)", masked == "abcd", masked)
        r = c.cmd("z0,%x,2" % addr)
        check("z0 -> OK", r == "OK", r)
        restored = bytes(target.mem[addr + i] for i in range(2))
        check("original restored on remove", restored == b"\xab\xcd",
              restored.hex())
    finally:
        c.close()
        srv.close()


def test_continue_hits_bp():
    print("\n== continue halts at a software breakpoint ==")
    target, stub, port, srv = make_server()
    c = RspClient("127.0.0.1", port)
    try:
        code = 0x840000
        # three TC32 nops (0x06c0) then the breakpoint slot
        for i in range(3):
            c.cmd("M%x,2:c006" % (code + i * 2))
        bp = code + 6
        c.cmd("M%x,2:c006" % bp)              # nop (will be trapped by Z0)
        c.cmd("Pf=" + enc_le32(code))          # set pc to code start
        c.cmd("Z0,%x,2" % bp)
        rep = c.cmd("c")
        check("continue -> S05 (SIGTRAP)", rep == "S05", rep)
        g = c.cmd("g")
        check("halted AT the breakpoint pc", le32(g, 15) == bp, hex(le32(g, 15)))
    finally:
        c.close()
        srv.close()


def test_continue_interrupt():
    print("\n== Tier-1 continue-until-Ctrl-C still works (no bp) ==")
    target, stub, port, srv = make_server()
    c = RspClient("127.0.0.1", port)
    try:
        # pc over zeroed SRAM: decoder walks, finds no trap -> stays running
        c.cmd("Pf=" + enc_le32(0x840800))
        # send continue; server resumes and should NOT reply until we interrupt
        payload = b"c"
        cs = sum(payload) & 0xFF
        c.sock.sendall(b"$" + payload + b"#" + b"%02x" % cs)
        c._read_ack()
        time.sleep(0.1)
        check("no stop reply while running", len(c.buf) == 0,
              "buffered=%d" % len(c.buf))
        c.interrupt()
        rep = c.recv_packet()
        check("Ctrl-C -> S02 (SIGINT)", rep == "S02", rep)
    finally:
        c.close()
        srv.close()


def test_single_step():
    print("\n== software single-step (s) ==")
    target, stub, port, srv = make_server()
    c = RspClient("127.0.0.1", port)
    try:
        base = 0x840000
        # fall-through: a nop -> next pc = base+2
        c.cmd("M%x,2:c006" % base)
        c.cmd("Pf=" + enc_le32(base))
        rep = c.cmd("s")
        check("step nop -> S05", rep == "S05", rep)
        check("step nop landed at pc+2", le32(c.cmd("g"), 15) == base + 2,
              hex(le32(c.cmd("g"), 15)))

        # unconditional branch tj +4: 0x8000 | ((4-4)/2... ) build target base+8
        # encode tj to (base2+8): off = (target-(pc+4))/2
        base2 = 0x840020
        tgt = base2 + 8
        off = ((tgt - (base2 + 4)) // 2) & 0x7FF
        c.cmd("M%x,2:%s" % (base2, (0x8000 | off).to_bytes(2, "little").hex()))
        c.cmd("Pf=" + enc_le32(base2))
        rep = c.cmd("s")
        check("step tj (uncond branch) -> S05", rep == "S05", rep)
        check("step tj landed at branch target", le32(c.cmd("g"), 15) == tgt,
              hex(le32(c.cmd("g"), 15)))

        # conditional branch tjne: both fall-through and taken get temp bps.
        base3 = 0x840040
        tgt3 = base3 + 12
        off3 = ((tgt3 - (base3 + 4)) // 2) & 0xFF
        instr = 0xC000 | (0x1 << 8) | off3  # cond 1 = NE
        c.cmd("M%x,2:%s" % (base3, instr.to_bytes(2, "little").hex()))
        # not taken -> fall-through
        target.mock_take_branch = False
        c.cmd("Pf=" + enc_le32(base3))
        c.cmd("s")
        check("step cond (not taken) -> fall-through",
              le32(c.cmd("g"), 15) == base3 + 2, hex(le32(c.cmd("g"), 15)))
        # taken -> branch target
        target.mock_take_branch = True
        c.cmd("Pf=" + enc_le32(base3))
        c.cmd("s")
        check("step cond (taken) -> branch target",
              le32(c.cmd("g"), 15) == tgt3, hex(le32(c.cmd("g"), 15)))
        target.mock_take_branch = False

        # bx lr (return): 0x0700 | (14<<3) = 0x0770; next pc = lr & ~1
        base4 = 0x840060
        c.cmd("M%x,2:7007" % base4)            # 0x0770 little-endian
        c.cmd("Pe=" + enc_le32(0x840123))       # lr (r14) -> odd thumb addr
        c.cmd("Pf=" + enc_le32(base4))
        c.cmd("s")
        check("step bx lr -> lr & ~1", le32(c.cmd("g"), 15) == 0x840122,
              hex(le32(c.cmd("g"), 15)))
    finally:
        c.close()
        srv.close()


def test_hw_breakpoint():
    print("\n== hardware breakpoints (Z1/z1) ==")
    # unconfigured -> empty packet so gdb falls back to software bp
    target, stub, port, srv = make_server()
    c = RspClient("127.0.0.1", port)
    try:
        rep = c.cmd("Z1,840010,2")
        check("Z1 unconfigured -> empty packet (fallback)", rep == "", repr(rep))
    finally:
        c.close()
        srv.close()
    # configured via --hwbp-base
    target, stub, port, srv = make_server(["--hwbp-base", "0x640"])
    c = RspClient("127.0.0.1", port)
    try:
        rep = c.cmd("Z1,840010,2")
        check("Z1 configured -> OK", rep == "OK", rep)
        # comparator address written into slot 0 (swire 0x640)
        wrote = bytes(target.swire_mem.get(0x640 + i, 0) for i in range(4))
        check("slot 0 address comparator written",
              int.from_bytes(wrote, "little") == 0x840010, wrote.hex())
        ctrl = target.swire_mem.get(0x640 + 0x04, 0)
        check("slot 0 enable bit set", ctrl == 0x01, hex(ctrl))
        rep = c.cmd("Z1,840020,2")
        check("second Z1 -> OK (slot 1)", rep == "OK", rep)
        check("slot 1 used", 0x648 in target.swire_mem or
              (0x648 + 4) in target.swire_mem)
        rep = c.cmd("z1,840010,2")
        check("z1 remove -> OK", rep == "OK", rep)
        check("slot 0 disabled", target.swire_mem.get(0x644, 0xFF) == 0x00)
    finally:
        c.close()
        srv.close()


def test_tier1_sanity():
    print("\n== Tier-1 sanity (qSupported, vCont?, m/M) ==")
    target, stub, port, srv = make_server()
    c = RspClient("127.0.0.1", port)
    try:
        q = c.cmd("qSupported")
        check("qSupported advertises qXfer", "qXfer:features:read+" in q, q)
        v = c.cmd("vCont?")
        check("vCont? now advertises step", "s" in v, v)
        c.cmd("M840000,4:deadbeef")
        m = c.cmd("m840000,4")
        check("m/M round-trip", m == "deadbeef", m)
        r = c.cmd("m0,4")  # flash: read-only but readable
        check("flash readable", len(r) == 8, r)
        w = c.cmd("M0,2:1234")  # flash write must be refused
        check("flash write refused (E01)", w == "E01", w)
    finally:
        c.close()
        srv.close()


if __name__ == "__main__":
    import sys
    test_tier1_sanity()
    test_registers_window()
    test_registers_spill()
    test_software_breakpoint()
    test_continue_hits_bp()
    test_continue_interrupt()
    test_single_step()
    test_hw_breakpoint()
    print("\n%d passed, %d failed" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)
