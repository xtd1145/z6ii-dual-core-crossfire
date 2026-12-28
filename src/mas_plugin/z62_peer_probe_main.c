/* SPDX-License-Identifier: MIT */
/* Strictly read-only Master -> Slave Peer RAM probe (Z62M ABI v1).
 *
 * Installs ZERO hooks, spawns ZERO tasks, performs ZERO writes to Slave Peer RAM
 * (0x40000000..0x4FFFFFFF), ROM, or NOR. Reads verified Slave DRAM addresses via
 * Master's Non-Cacheable peer bus window (MAS_VA = 0x40000000 + SLA_VA - 0xC0000000)
 * and publishes a 64-byte read-only telemetry block at 0xC5EFFE80 ('Z6PP') for
 * host inspection via read-only vendor PTP 0xF032.
 */
#include "z62.h"

#define Z62_PEER_TELEM      0xC5EFFE80u
#define Z62_PEER_MAGIC      0x5050365Au /* 'Z6PP' */

/* Verified Slave DRAM addresses mapped into Master's 0x40000000..0x4FFFFFFF window:
 *   SLA 0xC16C9E58 -> MAS 0x416C9E58 : IMBS (class 7) callback slot (stock 0x100CA52B)
 *   SLA 0xC144F604 -> MAS 0x4144F604 : DualEngine IPC channel table (class 0..10)
 *   SLA 0xC4C10000 -> MAS 0x44C10000 : SLA tail heap (Z62S_SLA_MOD_BASE)
 *   SLA 0xC6000000 -> MAS 0x46000000 : SLA Non-Cacheable executable RAM window
 */
#define PEER_IMBS_CB_SLOT   0x416C9E58u
#define PEER_IMBS_NEIGH_LO  0x416C9E54u
#define PEER_IMBS_NEIGH_HI  0x416C9E5Cu
#define PEER_IPC_TBL_BASE   0x4144F604u
#define PEER_SLA_MOD_BASE   0x44C10000u
#define PEER_SLA_NC_BASE    0x46000000u

#define SLA_IMBS_CB_STOCK   0x100CA52Bu
#define SLA_IMBS_CH_EXPECT  0xC16BD820u /* 0xC16C9E58 - 0xC638 */

static inline z62_u32 rd32(z62_u32 addr)
{
    return *(volatile z62_u32 *)addr;
}

static inline void dsb(void)
{
    __asm__ volatile("dsb sy" ::: "memory");
}

__attribute__((visibility("default")))
z62_u32 z62_main(const struct z62_api *api)
{
    if (!api || api->abi != Z62_ABI || api->target != Z62_TARGET)
        return 1u;

    volatile z62_u32 *t = (volatile z62_u32 *)Z62_PEER_TELEM;
    for (z62_u32 i = 0u; i < 16u; ++i)
        t[i] = 0u;

    t[0]  = Z62_PEER_MAGIC;
    t[1]  = 1u; /* Stage 1: reading IMBS callback slot (0x416C9E58) */
    t[13] = api->system_mode ? api->system_mode() : 0u;
    t[14] = 0x00010000u; /* Probe v1.0 */
    t[15] = ~Z62_PEER_MAGIC;
    dsb();

    z62_u32 imbs_cb = rd32(PEER_IMBS_CB_SLOT);
    t[2] = imbs_cb;
    t[3] = rd32(PEER_IMBS_NEIGH_LO);
    t[4] = rd32(PEER_IMBS_NEIGH_HI);

    t[1] = 2u; /* Stage 2: reading IPC channel table class 0 & class 7..10 */
    dsb();

    z62_u32 ch0  = rd32(PEER_IPC_TBL_BASE + 0u * 4u);
    z62_u32 ch7  = rd32(PEER_IPC_TBL_BASE + 7u * 4u);
    z62_u32 ch8  = rd32(PEER_IPC_TBL_BASE + 8u * 4u);
    z62_u32 ch9  = rd32(PEER_IPC_TBL_BASE + 9u * 4u);
    z62_u32 ch10 = rd32(PEER_IPC_TBL_BASE + 10u * 4u);
    t[5] = ch0;
    t[6] = ch7;
    t[7] = ch8;
    t[8] = ch9;
    t[9] = ch10;

    t[1] = 3u; /* Stage 3: reading SLA tail heap 0xC4C10000 */
    dsb();
    t[10] = rd32(PEER_SLA_MOD_BASE);

    t[1] = 4u; /* Stage 4: reading SLA Non-Cacheable exec window 0xC6000000 */
    dsb();
    t[11] = rd32(PEER_SLA_NC_BASE);

    z62_u32 flags = 0u;
    if (imbs_cb == SLA_IMBS_CB_STOCK)
        flags |= 1u << 0;
    if (ch7 == SLA_IMBS_CH_EXPECT)
        flags |= 1u << 1;
    if (ch0 >= 0xC1000000u && ch0 < 0xC6000000u)
        flags |= 1u << 2;
    t[12] = flags;

    t[1] = 0x100u; /* Stage 0x100: all read-only peer probes completed */
    dsb();
    return 0u;
}
