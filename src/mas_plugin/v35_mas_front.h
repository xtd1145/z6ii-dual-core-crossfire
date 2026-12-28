/* SPDX-License-Identifier: MIT */
#ifndef V35_MAS_FRONT_H
#define V35_MAS_FRONT_H
#include "v35_mas_front_data.h"

#if defined(__ARM_NEON)
#error Integer-only target required
#endif
#if !defined(__ARM_FEATURE_SIMD32)
#error ARMv7-A integer DSP required
#endif

static _Alignas(4) const uint8_t v35_front_weights[] = {
#embed "v35_mas_front_weights.bin"
};
_Static_assert(sizeof(v35_front_weights) == AF_V35_FRONT_W_BYTES, "V36 weight size");

static _Alignas(64) int8_t v35_front_arena[AF_V35_FRONT_ARENA_BYTES];
static _Alignas(64) int16_t v35_front_w16[AF_V35_FRONT_W16_BYTES / 2u];
static _Alignas(64) int8_t v35_front_h3[AF_V35_H3_BYTES];
static uint32_t v35_front_w16_ready;

static void v35_mas_front_unpack_once(void)
{
    if (v35_front_w16_ready) return;
    for (unsigned i = 0; i < AF_V35_FRONT_NLAYERS; ++i) {
        const v35_front_layer_t *d = V35_FRONT_LAYERS + i;
        if (!d->kernel) continue;
        const int8_t *src = (const int8_t *)(v35_front_weights + d->w_off);
        int16_t *dst = v35_front_w16 + d->w16_off / 2;
        unsigned n = d->cin;
        if (d->kernel == 1) {
            unsigned pad = (n + 3u) & ~3u;
            for (unsigned c = 0; c < d->cout; ++c) {
                for (unsigned j = 0; j < n; ++j) *dst++ = *src++;
                for (unsigned j = n; j < pad; ++j) *dst++ = 0;
            }
        } else {
            unsigned taps = d->kernel * d->kernel;
            for (unsigned t = 0; t < taps; ++t)
                for (unsigned c = 0; c < n; ++c) *dst++ = src[c*taps + t];
        }
    }
    v35_front_w16_ready = 1u;
}

static inline uint32_t load4(const void *p) {
    uint32_t v;
    __builtin_memcpy(&v, __builtin_assume_aligned(p,4), 4);
    return v;
}

static inline int32_t rounded(int64_t n) {
    return (int32_t)((n + (INT64_C(1)<<30)) >> 31);
}
static inline int8_t clip(int32_t n, int relu) {
    if (relu) {
        __asm__("usat %0, #7, %1" : "=r"(n) : "r"(n) : "cc");
        return (int8_t)n;
    }
    int lo = relu ? 0 : -127;
    return (int8_t)(n < lo ? lo : n > 127 ? 127 : n);
}

static inline void unpack(const int8_t *a, int16_t *x, int n) {
    int i = 0;
    if (!(n & 3)) {
        for (; i < n; i+=4) {
            uint32_t v = load4(a+i), even, odd, first, last;
            __asm__("sxtb16 %0, %2\n\tsxtb16 %1, %2, ror #8"
                    : "=&r"(even), "=r"(odd) : "r"(v));
            __asm__("pkhbt %0, %2, %3, lsl #16\n\tpkhtb %1, %3, %2, asr #16"
                    : "=&r"(first), "=r"(last) : "r"(even), "r"(odd));
            __builtin_memcpy(x+i,&first,4);
            __builtin_memcpy(x+i+2,&last,4);
        }
        return;
    }
    for (; i<n; ++i) x[i] = a[i];
    for (; i&3; ++i) x[i] = 0;
}

/* Each expansion has four live sums, four base registers and four temporaries.
   Fixed offsets avoid both loop control and stack traffic inside the dot. */
/* Spell out the instruction stream for LLVM's Thumb branch relaxation.
   A .rept body hides its size and can overflow a TBB jump table. */
#define DOT_PAIR \
        "ldr %[u], [%[x], #off%=]\n\tldr %[v], [%[y], #off%=]\n\t" \
        "ldr %[s], [%[w], #off%=]\n\tldr %[t], [%[z], #off%=]\n\t" \
        "smlad %[a], %[u], %[s], %[a]\n\tsmlad %[b], %[v], %[s], %[b]\n\t" \
        "smlad %[e], %[u], %[t], %[e]\n\tsmlad %[f], %[v], %[t], %[f]\n\t" \
        ".set off%=, off%= + 4\n\t"
#define DOT_4 DOT_PAIR DOT_PAIR
#define DOT_8 DOT_4 DOT_4
#define DOT_12 DOT_8 DOT_4
#define DOT_16 DOT_8 DOT_8
#define DOT_32 DOT_16 DOT_16
#define DOT_24 DOT_16 DOT_8
#define DOT(N) do { \
    uint32_t u,v,s,t; \
    __asm__ volatile(".set off%=, 0\n\t" DOT_##N \
        : [a]"+&r"(aa), [b]"+&r"(bb), [e]"+&r"(ee), [f]"+&r"(ff), \
          [u]"=&r"(u), [v]"=&r"(v), [s]"=&r"(s), [t]"=&r"(t) \
        : [x]"r"(x0), [y]"r"(x1), [w]"r"(w0), [z]"r"(w1) : "cc","memory"); \
} while(0)

static void conv1x1_fast(const v35_front_layer_t *d, const int8_t *a,
                         const int8_t *skip, int8_t *out) {
    int16_t x0[48] __attribute__((aligned(4))), x1[48] __attribute__((aligned(4)));
    int n=d->cin, pad=(n+3)&~3, co=d->cout, plane=d->out_h*d->out_w;
    const int16_t *weights=v35_front_w16 + d->w16_off / 2;
    const int32_t *bias=(const int32_t *)(v35_front_weights+d->b_off), *m=(const int32_t *)(v35_front_weights+d->m_off);
    int relu=d->op==V35_RELU || skip;
    if (d->op==V35_WIDTH) a+=V35_FRONT_LAYERS[d->inputs[1]].out_h*n;
    for (int p=0; p<plane; p+=2) {
        unpack(a+p*n,x0,n);
        unpack(a+(p+1)*n,x1,n);
        int c=0;
        for (; c<co; c+=2) {
            const int16_t *w0=weights+c*pad, *w1=w0+pad;
            int32_t aa=bias[c], bb=aa, ee=bias[c+1], ff=ee;
            switch (pad) {
            case 8: DOT(8); break;
            case 12: DOT(12); break;
            case 24: DOT(24); break;
            default: __builtin_unreachable(); /* checked by asset generator */
            }
            int64_t r=(int64_t)aa*m[c], s=(int64_t)bb*m[c];
            int64_t t=(int64_t)ee*m[c+1], u=(int64_t)ff*m[c+1];
            if (skip) {
                const int8_t *b=skip+p*co+c;
                /* 1.0 in Q31 is 0x80000000. Negate both factors for signed SMLAL. */
                int32_t neg=(int32_t)-d->skip_m_fix;
                r+=(int64_t)-b[0]*neg; s+=(int64_t)-b[co]*neg;
                t+=(int64_t)-b[1]*neg; u+=(int64_t)-b[co+1]*neg;
            }
            int8_t *o=out+p*co+c;
            o[0]=clip(rounded(r),relu); o[co]=clip(rounded(s),relu);
            o[1]=clip(rounded(t),relu); o[co+1]=clip(rounded(u),relu);
        }
    }
}

/* A one-pixel zero halo makes all nine taps fixed-offset loads, including edges.
   Each shape has its own pitch, so explicitly clear the border on reuse. */
static _Alignas(4) int8_t dw_pad[50*74*12];
static inline __attribute__((always_inline))
void dw3(const v35_front_layer_t *d, const int8_t *a, int8_t *out,
         int n, int h, int w, int stride) {
    const int32_t *bias=(const int32_t *)(v35_front_weights+d->b_off);
    const int32_t *m=(const int32_t *)(v35_front_weights+d->m_off);
    const int16_t *weights=v35_front_w16 + d->w16_off / 2;
    int pitch=(w+2)*n;
    for (int i=0; i<pitch; i+=4) {
        __builtin_memset(dw_pad+i,0,4);
        __builtin_memset(dw_pad+(h+1)*pitch+i,0,4);
    }
    for (int r=0; r<h; ++r) {
        int8_t *row=dw_pad+(r+1)*pitch;
        for (int i=0; i<n; i+=4) {
            __builtin_memset(row+i,0,4);
            __builtin_memset(row+(w+1)*n+i,0,4);
        }
        for (int i=0; i<w*n; i+=4)
            __builtin_memcpy(row+n+i,a+r*w*n+i,4);
    }
    for (int y=0; y<h; y+=stride)
    for (int x=0; x<w; x+=stride)
    for (int c=0; c<n; c+=4) {
        int32_t b0=bias[c], b1=bias[c+1], b2=bias[c+2], b3=bias[c+3];
        const int8_t *base=dw_pad+y*pitch+x*n+c;
        #pragma clang loop unroll(full)
        for (int t=0; t<9; ++t) {
            const int16_t *wt=weights+t*n+c;
            uint32_t v=load4(base+(t/3)*pitch+(t%3)*n), even,odd;
            __asm__("sxtb16 %0,%6\n\tsxtb16 %1,%6,ror #8\n\t"
                    "smlabb %2,%0,%7,%2\n\tsmlabt %3,%1,%7,%3\n\t"
                    "smlatb %4,%0,%8,%4\n\tsmlatt %5,%1,%8,%5"
                    : "=&r"(even),"=&r"(odd),"+&r"(b0),"+&r"(b1),"+&r"(b2),"+r"(b3)
                    : "r"(v),"r"(load4(wt)),"r"(load4(wt+2)) : "cc");
        }
        *out++=clip(rounded((int64_t)b0*m[c]),1);
        *out++=clip(rounded((int64_t)b1*m[c+1]),1);
        *out++=clip(rounded((int64_t)b2*m[c+2]),1);
        *out++=clip(rounded((int64_t)b3*m[c+3]),1);
    }
}

static void conv_dw_fast(const v35_front_layer_t *d, const int8_t *a, int8_t *out) {
    if (d->cin==12) dw3(d,a,out,12,48,72,2);
    else if (d->stride==1) dw3(d,a,out,24,24,36,1);
    else dw3(d,a,out,24,24,36,2);
}

static void pool_hwc(const v35_front_layer_t *d, const int8_t *a, int8_t *out) {
    /* Input is ReLU. Even and odd channel pairs sum independently in 16 bits. */
    for (int i=0; i<60; ++i)
    for (int c=0; c<24; c+=4) {
        int col=i>=24, count=col?24:36, step=col?36*24:24;
        const int8_t *p=a+(col?i-24:i*36)*24+c;
        uint32_t even=0, odd=0;
        for (int j=0; j<count; ++j) {
            uint32_t v=load4(p+j*step);
            even+=v&0xff00ffu;
            odd+=(v>>8)&0xff00ffu;
        }
        int m=d->pool_m[col];
        *out++=clip(rounded((int64_t)(even&65535)*m),1);
        *out++=clip(rounded((int64_t)(odd&65535)*m),1);
        *out++=clip(rounded((int64_t)(even>>16)*m),1);
        *out++=clip(rounded((int64_t)(odd>>16)*m),1);
    }
}

static void gate_hwc(const v35_front_layer_t *d, int8_t *arena, int8_t *a) {
    int ih=d->inputs[1], iw=d->inputs[2], n=d->cin;
    const uint16_t *lh=(const uint16_t *)(v35_front_weights+V35_FRONT_LAYERS[ih].lut_off)+128;
    const uint16_t *lw=(const uint16_t *)(v35_front_weights+V35_FRONT_LAYERS[iw].lut_off)+128;
    const int8_t *ah=arena+V35_FRONT_SLOTS[ih], *aw=arena+V35_FRONT_SLOTS[iw];
    for (int y=0; y<d->in_h; ++y)
    for (int x=0; x<d->in_w; ++x)
    for (int c=0; c<24; ++c,++a) {
        int32_t v=*a*(int32_t)lh[ah[y*n+c]];
        int32_t g=(int32_t)(((int64_t)v*lw[aw[x*n+c]])>>30);
        *a=clip(rounded((uint64_t)(unsigned)g*(uint32_t)d->gate_m),1);
    }
}

#undef DOT
#undef DOT_PAIR
#undef DOT_4
#undef DOT_8
#undef DOT_12
#undef DOT_16
#undef DOT_32
#undef DOT_24

__attribute__((noinline, used))
static void v35_mas_front_run_slice(const signed char *focus_hwc, unsigned start_l, unsigned end_l)
{
    v35_mas_front_unpack_once();
    if (end_l > AF_V35_FRONT_NLAYERS) end_l = AF_V35_FRONT_NLAYERS;
    int8_t *arena = v35_front_arena;
    for (unsigned i = start_l; i < end_l; ++i) {
        const v35_front_layer_t *d = V35_FRONT_LAYERS + i;
        const int8_t *a = i ? arena + V35_FRONT_SLOTS[d->inputs[0]] : focus_hwc;
        int8_t *out = arena + V35_FRONT_SLOTS[i];
        switch (d->op) {
        case V35_POOL: pool_hwc(d, a, out); break;
        case V35_GATE: gate_hwc(d, arena, out); break;
        default:
            if (d->kernel > 1) conv_dw_fast(d, a, out);
            else conv1x1_fast(d, a, d->op == V35_ADD ? arena + V35_FRONT_SLOTS[d->inputs[1]] : 0, out);
        }
    }
    if (end_l == AF_V35_FRONT_NLAYERS)
        for (unsigned j = 0; j < AF_V35_H3_BYTES; j += 4u)
            __builtin_memcpy(v35_front_h3 + j, arena + AF_V35_H3_SLOT + j, 4);
}
#endif
