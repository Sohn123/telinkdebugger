// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2024 David Given <dg@cowlark.com>
 */

#include <stdio.h>
#include <stdlib.h>
#include <tusb.h>
#include "pico/stdlib.h"
#include "hardware/pio.h"
#include "hardware/clocks.h"
#include "hardware/divider.h"

#include "sws.pio.h"
#include "globals.h"

#define SWS_PIN 6
/*
 * The lock exposes no RESET pin, so what used to drive the chip's RST line
 * now drives a low-side NMOS that switches the lock's GND. A power-cycle is
 * the reset: the shunt cap makes the collapse/recovery repeatable, and it
 * also wipes any SWS-disable a protected image may have done. Low-side NMOS
 * is active-high by default (gate HIGH = GND connected = chip powered); the
 * exact "on" level is a runtime setting (g_pwr_on_level, 'p' command) in
 * case the transistor turns out to be wired the other way.
 */
#define PWR_PIN 7
#define DBG_PIN 4
#define LED_PIN PICO_DEFAULT_LED_PIN

#define SM_RX 0
#define SM_TX 1

#define BUFFER_SIZE_BITS 4096

#define REG_ADDR8(n) (n)
#define REG_ADDR16(n) (n)
#define REG_ADDR32(n) (n)

#define reg_soc_id REG_ADDR16(0x7e)

#define reg_swire_data REG_ADDR8(0xb0)
#define reg_swire_ctrl1 REG_ADDR8(0xb1)
#define reg_swire_clk_div REG_ADDR8(0xb2)
#define reg_swire_id REG_ADDR8(0xb3)

#define reg_tmr_ctl REG_ADDR32(0x620)
#define FLD_TMR_WD_EN (1 << 23)

#define reg_debug_runstate REG_ADDR8(0x602)

/*
 * On-wire framing constants, per the Telink "SWM and SWS" spec
 * (SWM_S_swire_spec): a frame is START(cmd=1,0x5a) -> address(high..low)
 * -> RW_ID(bit7=1 read / 0 write; bits6-0 = slave id) -> data... ->
 * END(cmd=1,0xff). The address auto-increments in the slave per byte.
 */
#define SWS_START 0x5a /* START byte data (sent with cmd bit set) */
#define SWS_END 0xff   /* END byte data (sent with cmd bit set) */
#define SWS_RW_READ 0x80  /* RW_ID for a read of slave id 0 */
#define SWS_RW_WRITE 0x00 /* RW_ID for a write of slave id 0 */

/* CPU halt: write reg_debug_runstate (0x602) = 0x05 (reg_debug_runstate). */
#define SWS_CPU_STOP 0x05

/*
 * Reset-prep register. Telink's own tool (EVK_MCU_Reset, per the openocd RE)
 * writes 0x643 <- 0x00 IMMEDIATELY before the 0x602 <- 0x05 halt; its exact
 * meaning is unknown (reset/clock/analog control) but the two-write order is
 * the authoritative halt sequence. Our old halt skipped it, which is the most
 * likely reason the activate race never caught a running/protected core.
 */
#define reg_reset_prep REG_ADDR16(0x643)
#define SWS_RESET_PREP 0x00

static uint32_t input_buffer[BUFFER_SIZE_BITS / 8];
static uint32_t output_buffer[BUFFER_SIZE_BITS / 8];

static int input_buffer_bit_ptr;
static int output_buffer_bit_ptr;

static int sws_tx_program_offset;
static int sws_rx_program_offset;

static bool is_connected;

/*
 * Runtime-tunable parameters. None of these can be validated locally (no
 * bus feedback here), so every one is a host command, defaulting to the
 * stock TLSR8232 behaviour, and is swept against the live chip without a
 * reflash. See banner() for the commands.
 */

/* Swire address width in bytes. SWM_S documents 16-bit (2); the sigrok
 * decoder and pvvx's sw_cmd_len report 24-bit (3) for the TLSR825x family.
 * This is the key unknown for the 8251. Default 2 (= stock behaviour). */
static int g_addr_width = 2;

/* Master TX bit clock, Hz. Stock is 10 MHz. Lower it to trade speed for
 * reliability and to pair with a target clk_div (0xb2) search. */
static double g_tx_clock_hz = 10.0e6;

/* RX timeout: how long read_byte() waits for the slave before giving up,
 * so a silent / mis-clocked / absent slave can never wedge the firmware. */
static uint32_t g_rx_timeout_us = 50000; /* 50 ms */

/* Set by read_byte() when a read times out; checked by command handlers. */
static bool g_rx_timed_out;

/*
 * Power-cycle-as-reset settings (no RST pin on this lock).
 *
 * g_pwr_on_level: the GPIO level on PWR_PIN that POWERS the chip. 1 for the
 *   default low-side NMOS (gate high -> GND connected). Flip with 'p' if the
 *   switch is high-side / inverted.
 * g_pwr_off_ms: how long to hold power off so the shunt cap discharges below
 *   brown-out. The cap makes this repeatable but needs a real dwell; tune
 *   with 'D' if the chip doesn't actually reset (too short) or if you want
 *   faster cycles (too long).
 * g_pwr_on_settle_ms: quiet time after restoring power before a normal halt
 *   (init 'i'). The activate race ('a') deliberately does NOT settle -- it
 *   bombards the instant power returns.
 */
static int g_pwr_on_level = 1;
static uint32_t g_pwr_off_ms = 50;
static uint32_t g_pwr_on_settle_ms = 5;

/*
 * Drive the chip's power rail. On power-OFF we also tri-state SWS (and DBG):
 * leaving the Pico's SWS pull-up enabled would inject current through the
 * chip's ESD diodes into the now-floating rail and hold the shunt cap up,
 * defeating the brown-out. High-Z while off; restore the pull-up on power-on
 * (the PIO re-muxes SWS via pio_gpio_init on the next transaction).
 */
static void power_set(bool on)
{
    if (on)
    {
        gpio_set_pulls(SWS_PIN, true, false);
        gpio_put(PWR_PIN, g_pwr_on_level ? 1 : 0);
    }
    else
    {
        gpio_put(PWR_PIN, g_pwr_on_level ? 0 : 1);

        gpio_set_function(SWS_PIN, GPIO_FUNC_SIO);
        gpio_set_dir(SWS_PIN, false);
        gpio_set_pulls(SWS_PIN, false, false);

        gpio_set_function(DBG_PIN, GPIO_FUNC_SIO);
        gpio_set_dir(DBG_PIN, false);
        gpio_set_pulls(DBG_PIN, false, false);
    }
}

/* Power off for the configured dwell, then back on. The reset. */
static void power_cycle()
{
    power_set(false);
    sleep_ms(g_pwr_off_ms);
    power_set(true);
}

static void write_nine_bit_byte(uint16_t byte)
{
    pio_gpio_init(pio0, SWS_PIN);
    pio_interrupt_clear(pio0, 0);

    pio_sm_put(pio0, SM_TX, byte);

    while (!pio_interrupt_get(pio0, 0))
        ;
    pio_interrupt_clear(pio0, 0);
}

static void write_cmd_byte(uint8_t byte)
{
    write_nine_bit_byte(0x100 | byte);
}

static void write_data_byte(uint8_t byte)
{
    write_nine_bit_byte(0x000 | byte);
}

/*
 * Send the frame address, high byte first, in the currently configured
 * width (SWM_S: "16-bit address containing address high and address
 * low"). For a 3-byte width we prepend a top byte; the register/RAM space
 * we touch is <= 16-bit so that top byte is normally 0x00, which only
 * probes whether the 8251 expects a wider address.
 */
static void write_address(uint32_t address)
{
    if (g_addr_width >= 3)
        write_data_byte((address >> 16) & 0xff);
    write_data_byte((address >> 8) & 0xff);
    write_data_byte(address & 0xff);
}

/*
 * Read one byte from the slave with a timeout. Returns 0..255, or -1 if
 * the slave did not respond within g_rx_timeout_us (and sets
 * g_rx_timed_out). The stock code ended in pio_sm_get_blocking(), which
 * hangs forever on a silent slave; here we poll the RX FIFO against a
 * deadline and, on timeout, forcibly restart the stuck RX state machine
 * so the next read starts clean.
 */
static int read_byte()
{
    pio_gpio_init(pio1, SWS_PIN);
    pio_gpio_init(pio1, DBG_PIN);
    pio_sm_clear_fifos(pio1, SM_RX);
    pio_sm_exec_wait_blocking(pio1, SM_RX, sws_rx_program_offset); // JMP offset

    absolute_time_t deadline = make_timeout_time_us(g_rx_timeout_us);
    while (pio_sm_is_rx_fifo_empty(pio1, SM_RX))
    {
        if (time_reached(deadline))
        {
            g_rx_timed_out = true;

            /* The RX program is wedged on a `wait` for the slave; reset it. */
            pio_sm_set_enabled(pio1, SM_RX, false);
            pio_sm_clear_fifos(pio1, SM_RX);
            pio_sm_exec(pio1, SM_RX, pio_encode_jmp(sws_rx_program_offset));
            pio_sm_set_enabled(pio1, SM_RX, true);
            return -1;
        }
    }

    return (uint8_t)pio_sm_get(pio1, SM_RX);
}

static int read_first_debug_byte(uint16_t address)
{
    write_cmd_byte(SWS_START);
    write_address(address);
    write_data_byte(SWS_RW_READ);

    return read_byte();
}

static int read_next_debug_byte()
{
    return read_byte();
}

static void finish_reading_debug_bytes()
{
    write_cmd_byte(SWS_END);
}

static uint8_t read_single_debug_byte(uint16_t address)
{
    int value = read_first_debug_byte(address);
    finish_reading_debug_bytes();
    return (value < 0) ? 0xff : (uint8_t)value;
}

static uint16_t read_single_debug_word(uint16_t address)
{
    int v1 = read_first_debug_byte(address);
    if (v1 < 0)
    {
        /* First byte timed out; don't wait a second full timeout for the
         * next byte. g_rx_timed_out is already set by read_byte(). */
        finish_reading_debug_bytes();
        return 0xffff;
    }
    int v2 = read_next_debug_byte();
    finish_reading_debug_bytes();
    if (v2 < 0)
        return 0xffff;
    return v1 | (v2 << 8);
}

static void write_first_debug_byte(uint16_t address, uint8_t value)
{
    write_cmd_byte(SWS_START);
    write_address(address);
    write_data_byte(SWS_RW_WRITE);
    write_data_byte(value);
}

static void write_next_debug_byte(uint8_t value)
{
    write_data_byte(value);
}

static void finish_writing_debug_bytes()
{
    write_cmd_byte(SWS_END);
}

static void write_single_debug_byte(uint16_t address, uint8_t value)
{
    write_first_debug_byte(address, value);
    finish_writing_debug_bytes();
}

static void write_single_debug_word(uint16_t address, uint16_t value)
{
    write_first_debug_byte(address, value);
    write_next_debug_byte(value >> 8);
    finish_writing_debug_bytes();
}

static void write_single_debug_quad(uint16_t address, uint32_t value)
{
    write_first_debug_byte(address, value);
    write_next_debug_byte(value >> 8);
    write_next_debug_byte(value >> 16);
    write_next_debug_byte(value >> 24);
    finish_writing_debug_bytes();
}

static void halt_target()
{
    /* EVK_MCU_Reset order: reset-prep 0x643<-0x00, THEN stop 0x602<-0x05. */
    write_single_debug_byte(reg_reset_prep, SWS_RESET_PREP);
    write_single_debug_byte(reg_debug_runstate, SWS_CPU_STOP);
}

static void set_target_clock_speed(uint8_t speed)
{
    write_single_debug_byte(reg_swire_clk_div, speed);
}

static void banner()
{
    printf(
        "# Telink debugger bridge (TLSR8251 support branch)\n"
        "# Commands:\n"
        "# i            verify connection to device\n"
        "# rX           X=[0, 1] power the chip off/on (no RST pin; GND FET)\n"
        "# g            power-cycle the chip (full dwell)\n"
        "# s            read device socid\n"
        "# RXXXXYYYY    read YYYY bytes from XXXX (values in hex)\n"
        "# WXXXXYYYY... write YYYY bytes to XXXX, folowed by hex pairs\n"
        "# AX           set swire address width X=[2,3] bytes (dflt 2)\n"
        "# CXXXX        set master TX clock to XXXX kHz hex (dflt 2710=10MHz)\n"
        "# TXXXX        set RX timeout to XXXX ms hex (dflt 0032=50ms)\n"
        "# BXX          write target clk_div reg 0xb2 = XX (after halt)\n"
        "# aXXXX        activate race: power-cycle, bombard CPU-stop XXXX times\n"
        "# qXXXX        read-probe race: power-cycle, bombard socid READS XXXX\n"
        "# DXXXX        set power-off dwell to XXXX ms hex (cap discharge; dflt 0032)\n"
        "# pX           X=[0,1] GPIO level that POWERS the chip (dflt 1 = NMOS on)\n"
        "# k            break (no-op when idle; aborts a running 'a')\n"
        "# v            report firmware version and current settings\n"
        "# Responses are S for success, E for error, and # is a comment.\n"
        "# Good luck (you'll need it).\n");
}

static void report_settings()
{
    printf("# telinkdebugger tlsr8251-support\n");
    printf("# pins: SWS=GP%d PWR=GP%d (low-side GND FET) DBG=GP%d\n",
        SWS_PIN, PWR_PIN, DBG_PIN);
    printf("# addr_width=%d tx_clock_hz=%.0f rx_timeout_us=%u\n",
        g_addr_width, g_tx_clock_hz, (unsigned)g_rx_timeout_us);
    printf("# pwr_on_level=%d pwr_off_ms=%u pwr_on_settle_ms=%u\n",
        g_pwr_on_level, (unsigned)g_pwr_off_ms, (unsigned)g_pwr_on_settle_ms);
}

static void init_cmd()
{
    printf("# init\n");

    /* Power-cycle (this lock has no RST pin), then a short settle before
     * halting. Off for g_pwr_off_ms so the shunt cap collapses, on, then a
     * few ms for an ordinary unlocked chip to come out of reset cleanly (so
     * normal connects aren't flaky). The tight zero-latency power-on race
     * against a PROTECTED image lives in the 'a' (activate) command. */
    power_cycle();
    sleep_ms(g_pwr_on_settle_ms);

    g_rx_timed_out = false;
    halt_target();

    uint16_t socid = read_single_debug_word(reg_soc_id);

    /* P0#1: accept any plausible SoC id, not just the hardcoded TLSR8232
     * value 0x5316. A locked/silent bus reads back as 0x0000 or 0xffff. */
    if (!g_rx_timed_out && socid != 0x0000 && socid != 0xffff)
    {
        printf("# socid = %04x\n", socid);
        printf("S\n");
        is_connected = true;

        /* Disable the watchdog timer. */

        write_single_debug_quad(reg_tmr_ctl, 0);
        return;
    }

    if (g_rx_timed_out)
        printf("E\n# init failed: rx timeout (socid read got no response)\n");
    else
        printf("E\n# init failed: socid = %04x\n", socid);
}

static uint8_t read_hex_byte()
{
    char buffer[3];
    buffer[0] = getchar();
    buffer[1] = getchar();
    buffer[2] = 0;
    return strtoul(buffer, nullptr, 16);
}

static uint16_t read_hex_word()
{
    uint8_t hi = read_hex_byte();
    uint8_t lo = read_hex_byte();
    return lo | (hi << 8);
}

void set_tx_clock(double clock_hz)
{
    /* Safe to call again at runtime: stop the SM before re-initialising it
     * (pio_sm_init resets the clock divider) then re-enable. */
    g_tx_clock_hz = clock_hz;
    pio_sm_set_enabled(pio0, SM_TX, false);
    sws_tx_program_init(pio0, SM_TX, sws_tx_program_offset, SWS_PIN, clock_hz);
    pio_sm_set_enabled(pio0, SM_TX, true);
}

int main(void)
{
    usb_bridge_init();
    stdio_queue_init();

    gpio_init(PWR_PIN);
    gpio_set_dir(PWR_PIN, true);
    gpio_set_pulls(PWR_PIN, false, false);

    /* Boot with the chip powered off (held "in reset"), matching the stock
     * boot-with-RST-asserted behaviour. power_set(false) also tri-states SWS
     * so we don't back-power the dead rail. init/activate powers it on. */
    power_set(false);

    sws_tx_program_offset = pio_add_program(pio0, &sws_tx_program);
    set_tx_clock(10.0e6);

    sws_rx_program_offset = pio_add_program(pio1, &sws_rx_program);
    sws_rx_program_init(pio1, SM_RX, sws_rx_program_offset, SWS_PIN);
    pio_sm_set_enabled(pio1, SM_RX, true);

    banner();
    for (;;)
    {
        int c = getchar();
        switch (c)
        {
            case 'i':
                init_cmd();
                break;

            case 'r':
            {
                /* Power rail instead of a RST pin: r0 = power off (chip in
                 * reset), r1 = power on. SWS is tri-stated while off. */
                int i = getchar() == '1';
                printf("# power <- %d\n", i);
                power_set(i != 0);
                if (i == 0)
                    is_connected = false;
                printf("S\n");
                break;
            }

            case 'g':
            {
                /* Quick power-cycle (full dwell, so the cap really drops). */
                power_cycle();
                break;
            }

            case 's':
            {
                g_rx_timed_out = false;
                uint16_t socid = read_single_debug_word(reg_soc_id);
                if (g_rx_timed_out)
                    printf("# socid read timed out\nE\n");
                else
                    printf("# socid = %04x\nS\n", socid);
                break;
            }

            case 'R':
            {
                uint16_t address = read_hex_word();
                uint16_t count = read_hex_word();

                g_rx_timed_out = false;
                bool ok = true;

                if (count)
                {
                    int b = read_first_debug_byte(address);
                    if (b < 0)
                        ok = false;
                    else
                    {
                        printf("%02x", b);
                        count--;

                        while (count--)
                        {
                            b = read_next_debug_byte();
                            if (b < 0)
                            {
                                ok = false;
                                break;
                            }
                            printf("%02x", b);
                        }
                    }

                    finish_reading_debug_bytes();
                    printf("\n");
                }

                if (ok)
                    printf("S\n");
                else
                    printf("E\n# rx timeout during read\n");
                break;
            }

            case 'A':
            {
                /* P0#2: swire address width (2 or 3 bytes), runtime-switchable.
                 * Reject anything else rather than silently coercing. */
                int w = getchar();
                if (w == '2')
                    g_addr_width = 2;
                else if (w == '3')
                    g_addr_width = 3;
                else
                {
                    printf("E\n# bad addr width (want 2 or 3)\n");
                    break;
                }
                printf("# addr_width = %d\nS\n", g_addr_width);
                break;
            }

            case 'C':
            {
                /* P1#6: master TX bit clock, in kHz (hex word). */
                uint16_t khz = read_hex_word();
                if (khz == 0)
                {
                    printf("E\n# bad tx clock (0)\n");
                    break;
                }
                set_tx_clock((double)khz * 1000.0);
                printf("# tx_clock = %u kHz\nS\n", (unsigned)khz);
                break;
            }

            case 'T':
            {
                /* P0#3: RX timeout, in ms (hex word). */
                uint16_t ms = read_hex_word();
                g_rx_timeout_us = (uint32_t)ms * 1000;
                printf("# rx_timeout = %u ms\nS\n", (unsigned)ms);
                break;
            }

            case 'B':
            {
                /* P1#5: write the target clk_div register 0xb2 (bit period in
                 * system clocks). Target must be halted and responsive. */
                uint8_t v = read_hex_byte();
                set_target_clock_speed(v);
                printf("# wrote clk_div(0xb2) = %02x\nS\n", v);
                break;
            }

            case 'a':
            {
                /* P0#4: the unlock race, powered edition. Power-cycle the
                 * chip and, the INSTANT the rail is restored, stream the
                 * CPU-stop frame (0x602 = 0x05) in a tight loop with no
                 * sleeps, to halt the core before a protected image can
                 * disable SWS (pvvx TlsrTools activate/bombard). Self-
                 * contained: it does its own power off + dwell + on, so it
                 * doesn't depend on a prior 'r0'. With a shunt cap the rail
                 * ramps slower than a RST release, so early bombard frames
                 * land before the core is alive (harmless, they just time
                 * out) -- keep the count high. Send 'k' to abort early. */
                uint16_t count = read_hex_word();
                printf("# activate: power-cycle, bombard CPU-stop x%u\n",
                    (unsigned)count);

                power_set(false);
                sleep_ms(g_pwr_off_ms);
                power_set(true);
                uint32_t done = 0;
                for (uint32_t i = 0; i < count; i++)
                {
                    char bc;
                    if (queue_try_remove(&rd_queue, &bc) && bc == 'k')
                        break;
                    halt_target();
                    done++;
                }

                /* Only claim success if the core actually halted: read the
                 * SoC id and require a sane value. A floating/silent bus
                 * reads back 0x0000 or 0xffff, which is NOT a connection. */
                g_rx_timed_out = false;
                uint16_t socid = read_single_debug_word(reg_soc_id);
                if (!g_rx_timed_out && socid != 0x0000 && socid != 0xffff)
                {
                    is_connected = true;
                    printf("# activate done: %u frames, socid = %04x\nS\n",
                        (unsigned)done, socid);
                }
                else
                {
                    is_connected = false;
                    printf("# activate done: %u frames, no sane socid (%04x)\nE\n",
                        (unsigned)done, socid);
                }
                break;
            }

            case 'q':
            {
                /* READ-PROBE race (diagnostic): power-cycle, then from the
                 * instant power returns, bombard SoC-id READS with zero
                 * latency. A read forces the slave to drive the line, so if
                 * SWS is alive at ANY point in the boot window, at least one
                 * read comes back sane. Reports the first sane read and its
                 * iteration, plus how many reads returned ffff / 0000 / other.
                 * This answers "is SWS ever alive" independent of the halt. */
                uint16_t count = read_hex_word();
                printf("# read-probe: power-cycle, bombard socid reads x%u\n",
                    (unsigned)count);

                power_set(false);
                sleep_ms(g_pwr_off_ms);
                power_set(true);

                uint32_t n_ffff = 0, n_0000 = 0, n_other = 0, first_i = 0;
                uint16_t first_sane = 0;
                bool hit = false;
                for (uint32_t i = 0; i < count; i++)
                {
                    char bc;
                    if (queue_try_remove(&rd_queue, &bc) && bc == 'k')
                        break;
                    g_rx_timed_out = false;
                    uint16_t v = read_single_debug_word(reg_soc_id);
                    if (g_rx_timed_out || v == 0xffff) n_ffff++;
                    else if (v == 0x0000) n_0000++;
                    else { n_other++; if (!hit) { hit = true; first_sane = v; first_i = i; } }
                }
                printf("# read-probe done: ffff=%u 0000=%u other=%u\n",
                    (unsigned)n_ffff, (unsigned)n_0000, (unsigned)n_other);
                if (hit)
                    printf("# FIRST SANE read @iter %u = %04x\nS\n",
                        (unsigned)first_i, first_sane);
                else
                    printf("# no sane read: SWS silent the whole window\nE\n");
                break;
            }

            case 'k':
            {
                /* Break: a no-op when idle; consumed inside 'a' to abort it. */
                printf("# break\nS\n");
                break;
            }

            case 'D':
            {
                /* Set the power-off dwell (cap discharge time), ms, hex. */
                g_pwr_off_ms = read_hex_word();
                printf("# pwr_off_ms = %u\nS\n", (unsigned)g_pwr_off_ms);
                break;
            }

            case 'p':
            {
                /* Set the GPIO level that POWERS the chip (p0 / p1). Flip if
                 * the transistor is wired inverted from the low-side NMOS
                 * default. Re-applies the current state at the new polarity. */
                g_pwr_on_level = (getchar() == '1');
                power_set(true);
                printf("# pwr_on_level = %d\nS\n", g_pwr_on_level);
                break;
            }

            case 'v':
            {
                report_settings();
                printf("S\n");
                break;
            }

            case 'W':
            {
                uint16_t address = read_hex_word();
                uint16_t count = read_hex_word();

                if (count)
                {
                    uint8_t b = read_hex_byte();
                    write_first_debug_byte(address, b);
                    count--;

                    while (count--)
                    {
                        b = read_hex_byte();
                        write_next_debug_byte(b);
                    }

                    finish_writing_debug_bytes();
                }

                printf("S\n");
                break;
            }

            case '?':
                banner();
                break;

            default:
                printf("?\n");
                printf("# unknown command\n");
        }
    }
}
