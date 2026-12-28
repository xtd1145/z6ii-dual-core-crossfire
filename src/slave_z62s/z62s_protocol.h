/* SPDX-License-Identifier: MIT */
/* Z62S: MAS <-> SLA protocol multiplexed over stock IMBS class 7.
 *
 * Verified in eg1850_sla_01700 (BASE = 0x10020000):
 *   - 0x10067768: DualEngine ring dispatcher accepts class < 0x0B (0..10)
 *   - 0x10067755: ipc_task_create(task_desc, ch_obj)
 *   - 0x100677B5: ipc_register(ch_obj)
 *   - 0x100677DF: ipc_start(ch_obj)
 *   - 0x100677E3: ipc_send(class, op, len, buf)  (max len = 256 B)
 *   - 0x10039794: ARM32 dcache_clean_range(addr, len)
 *   - 0x100396D8: ARM32 icache_inv_all(void)
 *   - Tail cave:  0x10888278..0x1088C4C0 (16,968 B zero-filled)
 *   - QEMU gateway: 0x100CA52A, displaced 924a10b5, resumes 0x100CA52E
 *   - Original STLFMT call at 0x10135ADC is preserved.
 *
 * Verified in eg1850_mas_01700 (BASE = 0x10020000):
 *   - 0x1038A9E1: ipc_task_create(task_desc, ch_obj)
 *   - 0x1038AA41: ipc_register(ch_obj)
 *   - 0x1038AA6B: ipc_start(ch_obj)
 *   - 0x1038AA6F: ipc_send(class, op, len, buf)  (max len = 256 B)
 *
 * Safety invariant:
 *   Missing/invalid Z62SLA.BIN causes zero MAS callback writes and zero
 *   extension packets. SLA never installs a RAM callback. The QEMU gateway
 *   only initializes extension state after a versioned PING from MAS.
 */
#ifndef Z62S_PROTOCOL_H
#define Z62S_PROTOCOL_H

#include <stdint.h>

#define Z62S_IPC_CLASS          7u  /* Multiplexed on stock bidirectional IMBS (class 7) via unique 0x5A3632xx opcodes */
#define Z62S_MAGIC              0x5332365Au /* 'Z62S' */
#define Z62S_PROTO_VER          3u
#define Z62S_OP_BASE            0x5A363200u /* 'Z62\0' prefix: zero collision with stock IMBS op=1 */
#define Z62S_OP_MASK            0xFFFFFF00u

/* Verified IMBS (class 7) writable RAM callback slots (obj + 0xC638) */
#define Z62S_SLA_IMBS_CB_SLOT   0xC16C9E58u /* stock value: 0x100CA52B */
#define Z62S_SLA_IMBS_CB_STOCK  0x100CA52Bu
#define Z62S_MAS_IMBS_CB_SLOT   0xC26AD470u /* stock value: 0x103033CB */
#define Z62S_MAS_IMBS_CB_STOCK  0x103033CBu

/* SLA dedicated tail RAM arena (inside 54 MiB SLA heap 0xC1A00000..0xC5000000). */
#define Z62S_SLA_ARENA_BASE     0xC4C00000u
#define Z62S_SLA_CH_OBJ         0xC4C00000u /* 0xC640 B (50,752 B) IPC channel obj */
#define Z62S_SLA_STATE_ADDR     0xC4C0D000u /* 0x1000 B Z62S host telemetry/state */
#define Z62S_SLA_MOD_BASE       0xC4C10000u /* 0x40000 B (256 KiB) Z62SLA.BIN code+weights */
#define Z62S_SLA_MOD_MAX        0x00040000u

/* Max payload per DualEngine IPC packet is 256 B; chunk header is 8 B -> 240 B data. */
#define Z62S_CHUNK_DATA_MAX     240u
#define Z62S_AI_MIN_AREA_QUARTER 1u
#define Z62S_AI_SPLIT_L19        2u /* upload is 5,184 B s3_0 int8 HWC tensor */
#define Z62S_AI_HAS_PRIOR        4u /* gate_min_q16 packs prior box: (cx&255)|((cy&255)<<8)|((rad&255)<<16) */
#define Z62S_AI_CENTER_BIAS      8u /* center tie-breaker + bird-eye P3 preference & border guard */
#define AF_V35_SPLIT_LAYER       10u
#define AF_V35_H3_BYTES          5184u /* 24 * 12 * 18 */
#define Z62S_AI_STAGE2_ROI       16u
#define AF_V36_ROI_W             48u
#define AF_V36_ROI_H             48u
#define AF_V36_ROI_BYTES         6912u

/* MAS <-> SLA opcodes over class 7 (all tagged with 0x5A3632xx prefix) */
enum {
    Z62S_OP_HELLO        = Z62S_OP_BASE + 0u, /* SLA -> MAS on boot: announces Z62S host ready */
    Z62S_OP_PING         = Z62S_OP_BASE + 1u, /* MAS -> SLA: health check */
    Z62S_OP_PING_REPLY   = Z62S_OP_BASE + 2u, /* SLA -> MAS: health + CPU + stats */
    Z62S_OP_LOAD_BEGIN   = Z62S_OP_BASE + 3u, /* MAS -> SLA: {total_bytes, crc32, entry_off} */
    Z62S_OP_LOAD_CHUNK   = Z62S_OP_BASE + 4u, /* MAS -> SLA: {offset, len, data[<=240]} */
    Z62S_OP_LOAD_COMMIT  = Z62S_OP_BASE + 5u, /* MAS -> SLA: verify CRC-32, flush I/D-cache, arm */
    Z62S_OP_LOAD_REPLY   = Z62S_OP_BASE + 6u, /* SLA -> MAS: {status, crc32, entry_addr} */
    Z62S_OP_AI_CHUNK     = Z62S_OP_BASE + 7u, /* MAS -> SLA: {seq, offset, len, data[<=240]} */
    Z62S_OP_AI_SUBMIT    = Z62S_OP_BASE + 8u, /* MAS -> SLA: run 21-layer EdgeNet-V32 on uploaded frame */
    Z62S_OP_AI_RESULT    = Z62S_OP_BASE + 9u, /* SLA -> MAS: 28 B box + gate_q16 + sla_us + sla_cpu */
};

struct z62s_ping_reply {
    uint32_t magic;       /* Z62S_MAGIC */
    uint32_t version;     /* Z62S_PROTO_VER */
    uint32_t sla_cpu;     /* MPIDR & 3 on SLA (0/1 local = system cpu2/3) */
    uint32_t armed;       /* 0 = host only, 1 = Z62SLA.BIN compute module armed */
    uint32_t jobs_done;   /* Total offloaded compute jobs completed */
    uint32_t last_us;     /* Last compute job duration (us) */
};

struct z62s_load_begin {
    uint32_t total_bytes;
    uint32_t crc32;
    uint32_t entry_off;
    uint32_t version;      /* Must match Z62S_PROTO_VER. */
};

struct z62s_load_chunk {
    uint32_t offset;
    uint32_t len;
    uint8_t  data[Z62S_CHUNK_DATA_MAX];
};

struct z62s_load_reply {
    uint32_t status;      /* 0 = OK, 1 = size err, 2 = crc err, 3 = oob */
    uint32_t crc32;
    uint32_t entry_addr;
    uint32_t mod_bytes;
};

struct z62s_ai_chunk {
    uint32_t seq;
    uint16_t offset;
    uint16_t len;
    uint8_t  data[Z62S_CHUNK_DATA_MAX];
};

struct z62s_ai_submit {
    uint32_t seq;         /* Monotonic frame sequence */
    uint32_t mode;        /* 1=Aircraft, 2=Vehicle, 3=Vessel/Bird */
    int32_t  gate_min_q16;
    int32_t  obj_min_q16;
    int32_t  cls_min_q16;
    int32_t  max_w_q16;
    int32_t  max_h_q16;
    uint32_t min_area_pct; /* e.g. 1 or 2 */
    uint32_t max_area_pct; /* e.g. 45 */
    uint32_t flags;
};

struct z62s_ai_result {
    uint32_t seq;         /* Matches submit.seq */
    uint32_t status;      /* 4=AF_EMPTY, 5=AF_HIT, >=6=error */
    uint32_t xy0;         /* x0 | (y0 << 16) */
    uint32_t xy1;         /* x1 | (y1 << 16) */
    int32_t  gate_q16;
    uint32_t sla_us;      /* SLA compute time in microseconds */
    uint32_t sla_cpu;     /* SLA MPIDR & 3 */
};

_Static_assert(sizeof(struct z62s_ai_submit) == 40, "v3 submit ABI");
_Static_assert(sizeof(struct z62s_ai_result) == 28, "v3 result ABI");

/* Binary header at start of SD-card B:\Z62SLA.BIN (32 bytes) */
struct z62s_mod_hdr {
    uint32_t magic;       /* Z62S_MAGIC */
    uint32_t version;     /* Z62S_PROTO_VER */
    uint32_t load_addr;   /* Z62S_SLA_MOD_BASE (0xC4C10000) */
    uint32_t image_bytes; /* Bytes of flat code+rodata+weights following header */
    uint32_t entry_off;   /* Thumb entry offset from Z62S_SLA_MOD_BASE (even) */
    uint32_t crc32;       /* IEEE CRC-32 of image payload (after 32 B header) */
    uint32_t reserved[2];
};

/* Worker entry signature loaded at Z62S_SLA_MOD_BASE + entry_off:
 *   void z62s_worker_msg(uint32_t op, const uint8_t *payload,
 *                        void (*send_fn)(uint32_t cls, uint32_t op, uint32_t len, const void *buf));
 */
typedef void (*z62s_send_fn)(uint32_t cls, uint32_t op, uint32_t len, const void *buf);
typedef void (*z62s_worker_fn)(uint32_t op, const uint8_t *payload, z62s_send_fn send_fn);

#endif /* Z62S_PROTOCOL_H */
