/* SPDX-License-Identifier: MIT */
/* Z62S MAS-side AI offload over the stock IMBS class 7 transport.
 *
 * Verified MAS C 1.70 (eg1850_mas_01700, BASE = 0x10020000) IPC ABI:
 *   - 0x1038A9E1: ipc_task_create(task_desc, ch_obj)
 *   - 0x1038AA41: ipc_register(ch_obj)
 *   - 0x1038AA6B: ipc_start(ch_obj)
 *   - 0x1038AA6F: ipc_send(class, op, len, buf)
 *
 * Hard safety invariant (I1/I2):
 *   Unless a valid, CRC-32 verified B:\Z62SLA.BIN exists on the SD card,
 *   MAS leaves the RAM callback alone and sends no Z62S packets.
 */
#ifndef Z62S_MAS_CLIENT_H
#define Z62S_MAS_CLIENT_H

#include "../slave_z62s/z62s_protocol.h"

#define Z62S_MAS_IPC_CREATE   0x1038A9E1u
#define Z62S_MAS_IPC_REG      0x1038AA41u
#define Z62S_MAS_IPC_START    0x1038AA6Bu
#define Z62S_MAS_IPC_SEND     0x1038AA6Fu
#define Z62S_SLA_MOD_PATH     "B:\\Z62SLA.BIN"
#define Z62S_SLA_MOD_BUF_MAX  196608u /* V36 worker including header */

/* Telemetry block ('Z6SM') readable via read-only 0xF032 or Z6B5[51] */
struct z62s_mas_telem {
    z62_u32 magic;        /* 'Z6SM' = 0x4D53365A */
    z62_u32 installed;    /* 1 = MAS IMBS RAM callback owned */
    z62_u32 sla_ready;    /* 1 = received Z62S_OP_HELLO or PING_REPLY from SLA */
    z62_u32 sla_armed;    /* 1 = B:\Z62SLA.BIN loaded & CRC verified on SLA */
    z62_u32 load_err;     /* 0 = OK, 1=absent, 2=hdr/size, 3=crc, 4=sla_reject */
    z62_u32 sla_cpu;      /* SLA MPIDR & 3 reported by SLA */
    z62_u32 jobs_sent;
    z62_u32 jobs_done;
    z62_u32 last_seq;
    z62_u32 last_status;  /* 4=AF_EMPTY, 5=AF_HIT */
    z62_u32 last_xy0;
    z62_u32 last_xy1;
    int     last_gate_q16;
    z62_u32 last_sla_us;
    z62_u32 in_flight;    /* 1 while awaiting OP_AI_RESULT */
    z62_u32 result_seq;   /* incremented on every completed SLA result */
};

static struct z62s_mas_telem z62s_mas = { .magic = 0x4D53365Au };
static _Alignas(64) unsigned char z62s_sla_mod_buf[Z62S_SLA_MOD_BUF_MAX];
static volatile z62_u32 z62s_mod_checked;
static volatile z62_u32 z62s_stream_sent; /* 0=idle, 1=streaming, 2=commit sent */
static volatile z62_u32 z62s_stream_off;
static volatile z62_u32 z62s_selftest_off;
static z62_u32 z62s_boot_ms, z62s_selftest_ms;
static volatile z62_u32 z62s_expected_seq;

static void z62s_mas_on_msg(z62_u32 ctx, const unsigned char *msg);

static z62_u32 z62s_send(z62_u32 op, z62_u32 len, const void *payload)
{
    return CALL(Z62S_MAS_IPC_SEND, z62_u32, z62_u32, z62_u32, z62_u32, const void *)(
        Z62S_IPC_CLASS, op, len, payload);
}

static void z62s_mas_cancel(void)
{
    z62_u32 pending = 1u;
    __atomic_compare_exchange_n(&z62s_mas.in_flight, &pending, 0u, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static void z62s_mas_disable(z62_u32 error)
{
    STORE(z62s_mas.load_err, error);
    z62s_mas_cancel();
    z62_u32 hook = (z62_u32)z62s_mas_on_msg;
    __atomic_compare_exchange_n(&WORD(Z62S_MAS_IMBS_CB_SLOT), &hook, Z62S_MAS_IMBS_CB_STOCK, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    STORE(z62s_mas.installed, 0u);
}

static z62_u32 z62s_mas_crc32(const unsigned char *p, z62_u32 n)
{
    static const z62_u32 tab[16] = {
        0x00000000u, 0x1db71064u, 0x3b6e20c8u, 0x26d930acu,
        0x76dc4190u, 0x6b6b51f4u, 0x4db26158u, 0x5005713cu,
        0xedb88320u, 0xf00f9344u, 0xd6d6a3e8u, 0xcb61b38cu,
        0x9b64c2b0u, 0x86d3d2d4u, 0xa00ae278u, 0xbdbdf21cu,
    };
    z62_u32 crc = 0xFFFFFFFFu;
    for (z62_u32 i = 0u; i < n; ++i) {
        crc ^= p[i];
        crc = (crc >> 4) ^ tab[crc & 15u];
        crc = (crc >> 4) ^ tab[crc & 15u];
    }
    return ~crc;
}

static void z62s_mas_on_msg(z62_u32 ctx, const unsigned char *msg)
{
    z62_u32 op = *(const z62_u32 *)(msg + 0u);
    if ((op & Z62S_OP_MASK) != Z62S_OP_BASE) {
        CALL(Z62S_MAS_IMBS_CB_STOCK, void, z62_u32, const unsigned char *)(ctx, msg);
        return;
    }
    const unsigned char *pay = msg + 8u;
    z62_u32 len = *(const uint16_t *)(msg + 6u);
    if (LOAD(z62s_mas.load_err)) return;

    if (op == Z62S_OP_PING_REPLY && len == sizeof(struct z62s_ping_reply)) {
        const struct z62s_ping_reply *rep = (const struct z62s_ping_reply *)pay;
        if (rep->magic == Z62S_MAGIC && rep->version == Z62S_PROTO_VER) {
            STORE(z62s_mas.sla_cpu, rep->sla_cpu);
            STORE(z62s_mas.sla_ready, 1u);
        }
        return;
    }

    if (op == Z62S_OP_LOAD_REPLY && len == sizeof(struct z62s_load_reply)) {
        const struct z62s_load_reply *rep = (const struct z62s_load_reply *)pay;
        const struct z62s_mod_hdr *hdr = (const struct z62s_mod_hdr *)z62s_sla_mod_buf;
        if (rep->status == 0u && rep->crc32 != 0u && rep->crc32 == hdr->crc32 &&
            rep->mod_bytes == hdr->image_bytes && rep->entry_addr == hdr->load_addr + hdr->entry_off) {
            STORE(z62s_mas.sla_armed, 1u);
        } else if (rep->status != 0u) {
            STORE(z62s_mas.load_err, 4u);
        }
        return;
    }

    if (op == Z62S_OP_AI_RESULT && len == sizeof(struct z62s_ai_result)) {
        const struct z62s_ai_result *res = (const struct z62s_ai_result *)pay;
        z62_u32 pending = 1u;
        if (res->seq != LOAD(z62s_expected_seq) ||
            !__atomic_compare_exchange_n(&z62s_mas.in_flight, &pending, 2u, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
        z62s_mas.last_seq = res->seq;
        z62s_mas.last_status = res->status;
        z62s_mas.last_xy0 = res->xy0;
        z62s_mas.last_xy1 = res->xy1;
        z62s_mas.last_gate_q16 = res->gate_q16;
        z62s_mas.last_sla_us = res->sla_us;
        z62s_mas.sla_cpu = res->sla_cpu;
        __atomic_add_fetch(&z62s_mas.jobs_done, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&z62s_mas.result_seq, 1u, __ATOMIC_RELEASE);
        STORE(z62s_mas.in_flight, 0u);
    }
}

static z62_u32 z62s_mas_frame_chunk(z62_u32 seq, const signed char *pixels,
                                   z62_u32 total, z62_u32 off)
{
    struct z62s_ai_chunk ch;
    ch.seq = seq;
    z62_u32 len = total - off;
    if (len > Z62S_CHUNK_DATA_MAX) len = Z62S_CHUNK_DATA_MAX;
    ch.offset = (uint16_t)off;
    ch.len = (uint16_t)len;
    for (z62_u32 i = 0u; i < len; ++i) ch.data[i] = (unsigned char)pixels[off + i];
    return z62s_send(Z62S_OP_AI_CHUNK, 8u + len, &ch) ? len : 0u;
}

static z62_u32 z62s_mas_submit(const struct z62s_ai_submit *sub)
{
    STORE(z62s_expected_seq, sub->seq);
    STORE(z62s_mas.in_flight, 1u);
    if (!z62s_send(Z62S_OP_AI_SUBMIT, sizeof(*sub), sub)) {
        STORE(z62s_mas.in_flight, 0u);
        return 0u;
    }
    __atomic_add_fetch(&z62s_mas.jobs_sent, 1u, __ATOMIC_RELAXED);
    return 1u;
}

/* Periodic idle poll:
 * 1) Once per boot, check for a valid B:\Z62SLA.BIN on SD card. If absent/invalid -> do nothing.
 * 2) If valid B:\Z62SLA.BIN is present, own MAS IMBS callback and send versioned OP_PING.
 * 3) Once SLA replies (sla_ready == 1), stream B:\Z62SLA.BIN to SLA RAM.
 * 4) Once SLA arms (sla_armed == 1), run one-shot 40-layer Stage 1 self-test frame to verify full loop. */
static void z62s_mas_poll(void)
{
    if (!LOAD(z62s_mod_checked)) {
        STORE(z62s_mod_checked, 1u);
        z62_u32 file[10], actual = 0u, ok = 0u;
        for (z62_u32 i = 0u; i < 10u; ++i) ((volatile z62_u32 *)file)[i] = 0u;
        Z62_CFG_FN(Z62_FN_FS_INIT, void, z62_u32 *, const char *)(file, Z62S_SLA_MOD_PATH);
        if (Z62_CFG_FN(Z62_FN_FS_OPEN_RD, z62_u32, z62_u32 *, z62_u32, z62_u32)(file, 0u, 0u) != Z62_CFG_FS_OK) {
            STORE(z62s_mas.load_err, 1u);
            return;
        }
        z62_u32 size = file[6];
        if (size > sizeof(struct z62s_mod_hdr) && size <= Z62S_SLA_MOD_BUF_MAX && file[7] == 0u) {
            struct { z62_u32 kind; void *buffer; z62_u32 capacity; } req = {1u, z62s_sla_mod_buf, size};
            Z62_CFG_FN(Z62_FN_DCACHE_INV, void, void *, z62_u32)(z62s_sla_mod_buf, (size + 63u) & ~63u);
            z62_u32 r = Z62_CFG_FN(Z62_FN_FS_READ, z62_u32, z62_u32 *, void *, z62_u32, z62_u32 *)(
                file, &req, size, &actual);
            Z62_CFG_FN(Z62_FN_DCACHE_INV, void, void *, z62_u32)(z62s_sla_mod_buf, (size + 63u) & ~63u);
            ok = (r == Z62_CFG_FS_OK && actual == size);
        }
        Z62_CFG_FN(Z62_FN_FS_CLOSE_RD, z62_u32, z62_u32 *)(file);
        if (!ok) { STORE(z62s_mas.load_err, 2u); return; }
        const struct z62s_mod_hdr *hdr = (const struct z62s_mod_hdr *)z62s_sla_mod_buf;
        if (hdr->magic != Z62S_MAGIC || hdr->version != Z62S_PROTO_VER ||
            hdr->load_addr != Z62S_SLA_MOD_BASE || hdr->image_bytes == 0u ||
            hdr->image_bytes != size - sizeof(*hdr) || hdr->entry_off >= hdr->image_bytes ||
            (hdr->entry_off & 1u) || !hdr->crc32 || hdr->reserved[0] || hdr->reserved[1]) {
            STORE(z62s_mas.load_err, 2u);
            return;
        }
        if (z62s_mas_crc32(z62s_sla_mod_buf + sizeof(*hdr), hdr->image_bytes) != hdr->crc32) {
            STORE(z62s_mas.load_err, 3u);
            return;
        }
        /* Valid B:\Z62SLA.BIN verified: hook stock IMBS (class 7) RAM callback slot & ping SLA. */
        volatile z62_u32 *slot = (volatile z62_u32 *)Z62S_MAS_IMBS_CB_SLOT;
        z62_u32 stock = Z62S_MAS_IMBS_CB_STOCK;
        if (__atomic_compare_exchange_n(slot, &stock, (z62_u32)z62s_mas_on_msg, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            z62s_boot_ms = tick();
            STORE(z62s_mas.installed, 1u);
            if (!z62s_send(Z62S_OP_PING, sizeof(*hdr), hdr)) z62s_mas_disable(6u);
        }
        return;
    }

    if (!LOAD(z62s_mas.installed)) return;
    if (LOAD(z62s_mas.load_err)) {
        z62s_mas_disable(LOAD(z62s_mas.load_err));
        return;
    }
    if ((!LOAD(z62s_mas.sla_armed) && tick() - z62s_boot_ms >= 8000u) ||
        (LOAD(z62s_mas.jobs_sent) == 1u && !LOAD(z62s_mas.jobs_done) &&
         tick() - z62s_selftest_ms >= 500u)) {
        z62s_mas_disable(5u);
        return;
    }
    if (!LOAD(z62s_mas.sla_ready)) return;

    if (!LOAD(z62s_mas.sla_armed)) {
        const struct z62s_mod_hdr *hdr = (const struct z62s_mod_hdr *)z62s_sla_mod_buf;
        z62_u32 state = LOAD(z62s_stream_sent);
        if (state == 0u) {
            struct z62s_load_begin beg = { hdr->image_bytes, hdr->crc32, hdr->entry_off, Z62S_PROTO_VER };
            if (!z62s_send(Z62S_OP_LOAD_BEGIN, sizeof(beg), &beg)) {
                z62s_mas_disable(6u);
                return;
            }
            STORE(z62s_stream_off, 0u);
            STORE(z62s_stream_sent, 1u);
            return;
        }
        if (state != 1u) return;
        const unsigned char *img = z62s_sla_mod_buf + sizeof(*hdr);
        struct z62s_load_chunk ch;
        z62_u32 off = LOAD(z62s_stream_off);
        for (z62_u32 n = 0u; n < 16u && off < hdr->image_bytes; ++n) {
            z62_u32 len = hdr->image_bytes - off;
            if (len > Z62S_CHUNK_DATA_MAX) len = Z62S_CHUNK_DATA_MAX;
            ch.offset = off;
            ch.len = len;
            for (z62_u32 i = 0u; i < len; ++i) ch.data[i] = img[off + i];
            if (!z62s_send(Z62S_OP_LOAD_CHUNK, 8u + len, &ch)) {
                z62s_mas_disable(6u);
                return;
            }
            off += len;
        }
        STORE(z62s_stream_off, off);
        if (off >= hdr->image_bytes) {
            if (!z62s_send(Z62S_OP_LOAD_COMMIT, 0u, 0)) {
                z62s_mas_disable(6u);
                return;
            }
            STORE(z62s_stream_sent, 2u);
        }
        return;
    }

    /* V36 h2 boot self-test: 16 + 6 chunks once SLA confirms armed==1. */
    if (LOAD(z62s_mas.sla_armed) && LOAD(z62s_mas.jobs_sent) == 0u) {
        const z62_u32 n_pix = AF_V35_H3_BYTES;
        z62_u32 off = LOAD(z62s_selftest_off);
        for (z62_u32 n = 0u; n < 16u && off < n_pix; ++n) {
            struct z62s_ai_chunk ch = {.seq = 7u, .offset = (uint16_t)off};
            z62_u32 len = n_pix - off;
            if (len > Z62S_CHUNK_DATA_MAX) len = Z62S_CHUNK_DATA_MAX;
            ch.len = (uint16_t)len;
            for (z62_u32 i = 0u; i < len; ++i)
                ch.data[i] = (unsigned char)(((off + i) * 37u + 13u) & 0xffu);
            if (!z62s_send(Z62S_OP_AI_CHUNK, 8u + len, &ch)) {
                z62s_mas_disable(6u);
                return;
            }
            off += len;
        }
        STORE(z62s_selftest_off, off);
        if (off < n_pix) return;
        const struct z62s_ai_submit sub = {7u, 1u, -1000000, -1000000, -1000000, 0, 0, 1u, 45u, Z62S_AI_SPLIT_L19};
        z62s_selftest_ms = tick();
        if (!z62s_mas_submit(&sub)) z62s_mas_disable(6u);
    }
}

#endif /* Z62S_MAS_CLIENT_H */
