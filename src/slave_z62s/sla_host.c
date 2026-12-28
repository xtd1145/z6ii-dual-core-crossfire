/* SPDX-License-Identifier: MIT */
/* Z62S Minimal SLA Host Stub (target: eg1850_sla_01700 tail cave 0x10888278).
 *
 * QEMU-only IMBS entry gateway. No startup callback installation.
 * Stock messages resume the original ROM after its displaced prologue.
 * A versioned PING after MAS card validation initializes module-owned state.
 */
#include "z62s_protocol.h"

#define SLA_IPC_SEND         0x100677E3u
#define SLA_DCACHE_CLEAN     0x10039794u /* ARM32: void(void *addr, uint32_t len) */
#define SLA_ICACHE_INV_ALL   0x100396D8u /* ARM32: void(void) */

typedef void (*fn_dcache_clean_t)(void *addr, uint32_t len);
typedef void (*fn_icache_inv_t)(void);

struct z62s_host_state {
    uint32_t magic;       /* Z62S_MAGIC */
    uint32_t version;
    uint32_t booted;
    uint32_t armed;
    uint32_t mod_total;
    uint32_t mod_crc;
    uint32_t mod_entry;
    uint32_t rx_count;
    uint32_t jobs_done;
    uint32_t last_us;
    uint32_t last_err;
    uint32_t sla_cpu;
    uint32_t mod_received;
};

static inline uint32_t sla_cur_cpu(void)
{
    uint32_t mpidr;
    __asm__ volatile("mrc p15, 0, %0, c0, c0, 5" : "=r"(mpidr));
    return mpidr & 3u;
}

static uint32_t z62s_crc32(const uint8_t *p, uint32_t n)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0u; i < n; ++i) {
        crc ^= p[i];
        for (uint32_t b = 0u; b < 8u; ++b)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static void z62s_send_ping_reply(uint32_t op)
{
    volatile struct z62s_host_state *st = (volatile struct z62s_host_state *)Z62S_SLA_STATE_ADDR;
    struct z62s_ping_reply rep;
    rep.magic = Z62S_MAGIC;
    rep.version = Z62S_PROTO_VER;
    rep.sla_cpu = sla_cur_cpu();
    rep.armed = st->armed;
    rep.jobs_done = st->jobs_done;
    rep.last_us = st->last_us;
    st->sla_cpu = rep.sla_cpu;
    ((z62s_send_fn)SLA_IPC_SEND)(Z62S_IPC_CLASS, op, sizeof(rep), &rep);
}

__attribute__((used))
void z62s_on_msg(uint32_t ctx, const uint8_t *msg)
{
    (void)ctx;
    uint32_t op = *(const uint32_t *)(msg + 0u);
    volatile struct z62s_host_state *st = (volatile struct z62s_host_state *)Z62S_SLA_STATE_ADDR;
    const uint8_t *pay = msg + 8u;
    uint32_t len = *(const uint16_t *)(msg + 6u);
    if (op == Z62S_OP_PING && len == sizeof(struct z62s_mod_hdr)) {
        const struct z62s_mod_hdr *hdr = (const struct z62s_mod_hdr *)pay;
        if (hdr->magic != Z62S_MAGIC || hdr->version != Z62S_PROTO_VER ||
            hdr->load_addr != Z62S_SLA_MOD_BASE || !hdr->image_bytes ||
            hdr->image_bytes > Z62S_SLA_MOD_MAX || hdr->entry_off >= hdr->image_bytes ||
            (hdr->entry_off & 1u) || !hdr->crc32 || hdr->reserved[0] || hdr->reserved[1]) return;
        if (st->magic != Z62S_MAGIC || st->version != Z62S_PROTO_VER) {
            volatile uint32_t *words = (volatile uint32_t *)st;
            for (uint32_t i = 0u; i < sizeof(*st) / 4u; ++i) words[i] = 0u;
            st->version = Z62S_PROTO_VER;
            st->booted = 5u;
            st->magic = Z62S_MAGIC;
        }
        st->rx_count += 1u;
        z62s_send_ping_reply(Z62S_OP_PING_REPLY);
        return;
    }
    if (st->magic != Z62S_MAGIC || st->version != Z62S_PROTO_VER) return;
    st->rx_count += 1u;

    if (op == Z62S_OP_LOAD_BEGIN && len == sizeof(struct z62s_load_begin)) {
        const struct z62s_load_begin *req = (const struct z62s_load_begin *)pay;
        struct z62s_load_reply rep = {0u, 0u, 0u, req->total_bytes};
        st->armed = 0u;
        st->mod_total = st->mod_received = st->mod_entry = 0u;
        if (req->version != Z62S_PROTO_VER ||
            req->total_bytes == 0u || req->total_bytes > Z62S_SLA_MOD_MAX ||
            req->entry_off >= req->total_bytes || (req->entry_off & 1u)) {
            rep.status = 1u;
            st->last_err = 1u;
        } else {
            st->mod_total = req->total_bytes;
            st->mod_crc = req->crc32;
            st->mod_entry = Z62S_SLA_MOD_BASE + req->entry_off;
            st->last_err = 0u;
            rep.entry_addr = st->mod_entry;
        }
        ((z62s_send_fn)SLA_IPC_SEND)(Z62S_IPC_CLASS, Z62S_OP_LOAD_REPLY, sizeof(rep), &rep);
        return;
    }

    if (op == Z62S_OP_LOAD_CHUNK && len > 8u) {
        const struct z62s_load_chunk *ch = (const struct z62s_load_chunk *)pay;
        if (!st->armed && !st->last_err && ch->len == len - 8u &&
            ch->len <= Z62S_CHUNK_DATA_MAX && ch->offset == st->mod_received &&
            ch->len <= st->mod_total - ch->offset) {
            uint8_t *dst = (uint8_t *)(Z62S_SLA_MOD_BASE + ch->offset);
            for (uint32_t i = 0u; i < ch->len; ++i) dst[i] = ch->data[i];
            st->mod_received += ch->len;
        } else {
            st->last_err = 3u;
        }
        return;
    }

    if (op == Z62S_OP_LOAD_COMMIT && len == 0u && !st->armed) {
        struct z62s_load_reply rep = {0u, 0u, st->mod_entry, st->mod_total};
        uint32_t calc = 0u;
        if (!st->last_err && st->mod_total && st->mod_received == st->mod_total)
            calc = z62s_crc32((const uint8_t *)Z62S_SLA_MOD_BASE, st->mod_total);
        rep.crc32 = calc;
        if (st->last_err || !st->mod_total || st->mod_received != st->mod_total || calc != st->mod_crc) {
            rep.status = 2u;
            st->armed = 0u;
            st->last_err = 2u;
        } else {
            ((fn_dcache_clean_t)SLA_DCACHE_CLEAN)((void *)Z62S_SLA_MOD_BASE, st->mod_total);
            __asm__ volatile("dsb sy" ::: "memory");
            ((fn_icache_inv_t)SLA_ICACHE_INV_ALL)();
            __asm__ volatile("isb sy" ::: "memory");
            st->armed = 1u;
            st->last_err = 0u;
        }
        ((z62s_send_fn)SLA_IPC_SEND)(Z62S_IPC_CLASS, Z62S_OP_LOAD_REPLY, sizeof(rep), &rep);
        return;
    }

    if (st->armed && ((op == Z62S_OP_AI_CHUNK && len > 8u &&
        len <= sizeof(struct z62s_ai_chunk) &&
        ((const struct z62s_ai_chunk *)pay)->len == len - 8u) ||
        (op == Z62S_OP_AI_SUBMIT && len == sizeof(struct z62s_ai_submit)))) {
        z62s_worker_fn worker = (z62s_worker_fn)(st->mod_entry | 1u);
        worker(op, pay, (z62s_send_fn)SLA_IPC_SEND);
        if (op == Z62S_OP_AI_SUBMIT) st->jobs_done += 1u;
    }
}

/* Stock 0x100ca52a displaces ldr r2,[pc,#0x248]; push {r4,lr}.
 * Literal at 0x100ca774 is 0x42070001; resume at 0x100ca52e.
 * Only caller-saved registers are used before the original prologue. */
__attribute__((naked, section(".text.entry")))
void z62s_sla_gateway(void)
{
    __asm__ volatile(
        "ldr r2, =0x42070001\n"
        "cmp r0, r2\n"
        "bne 1f\n"
        "ldr r2, [r1]\n"
        "bic r2, r2, #255\n"
        "ldr r3, =0x5a363200\n"
        "cmp r2, r3\n"
        "beq z62s_on_msg\n"
        "1:\n"
        "ldr r2, =0x42070001\n"
        "push {r4, lr}\n"
        "ldr pc, =0x100ca52f\n"
    );
}
