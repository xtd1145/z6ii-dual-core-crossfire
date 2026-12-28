/* SPDX-License-Identifier: MIT */
/* V36-ABC-LL, streamed over Z62S v3 class 7. */
#include "z62s_protocol.h"
#include "v35_sla_model_data.h"

#if defined(__ARM_NEON)
#error Integer-only target required
#endif
#if !defined(__ARM_FEATURE_SIMD32)
#error ARMv7-A integer DSP required
#endif

static _Alignas(4) const uint8_t af_weights[] = {
#embed "v35_sla_weights.bin"
};
_Static_assert(sizeof(af_weights) == AF_V35_W_BYTES, "V36 weight size");

#define Z62S_AI_SCRATCH_BASE 0xC4C50000u
_Static_assert(V36_S2_START + AF_V35_SPLIT_LAYER == 50u, "V36 split");
#define AF_MIN_AREA_1PCT (((144LL * 96LL) << 32) / 100LL)
#define AF_MIN_AREA_0P4PCT ((((144LL * 96LL) << 32) * 4LL) / 1000LL)

struct z62s_ai_scratch {
    uint32_t cur_seq, bytes_rx, w16_magic;
    _Alignas(64) int8_t h3_in[AF_V36_ROI_BYTES];
    _Alignas(64) int8_t arena[AF_V35_ARENA_BYTES];
    _Alignas(64) int8_t p3_out[9 * 12 * 18];
    _Alignas(64) int8_t p4_out[9 * 6 * 9];
    _Alignas(64) int8_t focus[AF_V36_ROI_BYTES];
    _Alignas(64) int16_t w16[AF_V35_W16_BYTES / 2];
};
_Static_assert(sizeof(struct z62s_ai_scratch) <= 0xC4DF0000u - Z62S_AI_SCRATCH_BASE,
               "SLA scratch exceeds reserved RAM");

static void z62s_unpack_weights_once(struct z62s_ai_scratch *sc)
{
    if (sc->w16_magic == Z62S_MAGIC) return;
    for (unsigned i = 0; i < AF_V35_NLAYERS; ++i) {
        const v35_layer_t *d = V35_LAYERS + i;
        if (!d->kernel) continue;
        const int8_t *src = (const int8_t *)(af_weights + d->w_off);
        int16_t *dst = sc->w16 + d->w16_off / 2;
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
    sc->w16_magic = Z62S_MAGIC;
}

static inline uint32_t sla_cur_cpu(void)
{
    uint32_t mpidr;
    __asm__ volatile("mrc p15, 0, %0, c0, c0, 5" : "=r"(mpidr));
    return mpidr & 3u;
}

static inline uint32_t sla_cnt_lo(void)
{
    uint32_t lo, hi;
    __asm__ volatile("mrrc p15, 0, %0, %1, c14" : "=r"(lo), "=r"(hi) : : "memory");
    (void)hi;
    return lo;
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
#define DOT_48 DOT_32 DOT_16
#define DOT_64 DOT_32 DOT_32
#define DOT_24 DOT_16 DOT_8
#define DOT_40 DOT_32 DOT_8
#define DOT(N) do { \
    uint32_t u,v,s,t; \
    __asm__ volatile(".set off%=, 0\n\t" DOT_##N \
        : [a]"+&r"(aa), [b]"+&r"(bb), [e]"+&r"(ee), [f]"+&r"(ff), \
          [u]"=&r"(u), [v]"=&r"(v), [s]"=&r"(s), [t]"=&r"(t) \
        : [x]"r"(x0), [y]"r"(x1), [w]"r"(w0), [z]"r"(w1) : "cc","memory"); \
} while(0)

static void conv1x1_fast(const v35_layer_t *d, const struct z62s_ai_scratch *sc, const int8_t *a,
                         const int8_t *skip, int8_t *out) {
    int16_t x0[128] __attribute__((aligned(4))), x1[128] __attribute__((aligned(4)));
    int n=d->cin, pad=(n+3)&~3, co=d->cout, plane=d->out_h*d->out_w;
    const int16_t *weights=sc->w16 + d->w16_off / 2;
    const int32_t *bias=(const int32_t *)(af_weights+d->b_off), *m=(const int32_t *)(af_weights+d->m_off);
    int head=d->op==V35_HEAD, relu=d->op==V35_RELU || skip;
    int cs=head ? plane : 1, ps=head ? 1 : co;
    if (d->op==V35_WIDTH) a+=V35_LAYERS[d->inputs[1]].out_h*n;
    for (int p=0; p<plane; p+=2) {
        int two=p+1<plane;
        unpack(a+p*n,x0,n);
        if (two) unpack(a+(p+1)*n,x1,n);
        int c=0;
        for (; two && c+1<co; c+=2) {
            const int16_t *w0=weights+c*pad, *w1=w0+pad;
            int32_t aa=bias[c], bb=aa, ee=bias[c+1], ff=ee;
            switch (pad) {
            case 12: DOT(12); break;
            case 8: DOT(8); break;
            case 24: DOT(24); break;
            case 32: DOT(32); break;
            case 40: DOT(40); break;
            case 48: DOT(48); break;
            case 64: DOT(64); break;
            default:
            for (int j=0; j<pad; ++j) {
                aa+=x0[j]*w0[j]; bb+=x1[j]*w0[j];
                ee+=x0[j]*w1[j]; ff+=x1[j]*w1[j];
            }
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
            int8_t *o=out+p*ps+c*cs;
            o[0]=clip(rounded(r),relu); o[ps]=clip(rounded(s),relu);
            o[cs]=clip(rounded(t),relu); o[cs+ps]=clip(rounded(u),relu);
        }
        for (; c<co; ++c)
        for (int i=0; i<=two; ++i) {
            const int16_t *x=i ? x1 : x0, *w=weights+c*pad;
            int32_t acc=bias[c];
            for (int j=0; j<pad; j+=2)
                __asm__("smlad %0,%1,%2,%0" : "+r"(acc) : "r"(load4(x+j)), "r"(load4(w+j)) : "cc");
            int64_t v=(int64_t)acc*m[c];
            if (skip) v+=skip[(p+i)*co+c]*d->skip_m_fix;
            out[(p+i)*ps+c*cs]=clip(rounded(v),relu);
        }
    }
}

static void conv_dw_fast(const v35_layer_t *d, const struct z62s_ai_scratch *sc, const int8_t *a, int8_t *out) {
    int n=d->cin, h=d->in_h, w=d->in_w, k=d->kernel, dil=d->dilation;
    const int32_t *bias=(const int32_t *)(af_weights+d->b_off), *m=(const int32_t *)(af_weights+d->m_off);
    const int16_t *weights=sc->w16 + d->w16_off / 2;
    const int8_t *tap[25];
    static const int8_t zeros[128] __attribute__((aligned(4)))={0};
    for (int y=0; y<d->out_h; ++y)
    for (int x=0; x<d->out_w; ++x) {
        int top=y*d->stride-d->padding, left=x*d->stride-d->padding;
        if (top>=0 && left>=0 && top+(k-1)*dil<h && left+(k-1)*dil<w) {
            const int8_t *base=a+(top*w+left)*n;
            for (int r=0; r<k; ++r)
            for (int s=0; s<k; ++s) tap[r*k+s]=base+(r*w+s)*dil*n;
        } else {
            for (int r=0; r<k; ++r)
            for (int s=0; s<k; ++s) {
                int iy=top+r*dil, ix=left+s*dil;
                tap[r*k+s]=(unsigned)iy<(unsigned)h && (unsigned)ix<(unsigned)w
                            ? a+(iy*w+ix)*n : zeros;
            }
        }
        for (int c=0; c<n; c+=4) {
            int32_t b0=bias[c], b1=bias[c+1], b2=bias[c+2], b3=bias[c+3];
            for (int t=0; t<k*k; ++t) {
                const int16_t *wt=weights+t*n+c;
                const int8_t *p=tap[t]+c;
                uint32_t v=load4(p), even,odd, w01=load4(wt), w23=load4(wt+2);
                __asm__("sxtb16 %0,%2\n\tsxtb16 %1,%2,ror #8" : "=&r"(even),"=r"(odd) : "r"(v));
                __asm__("smlabb %0,%1,%2,%0" : "+r"(b0) : "r"(even),"r"(w01) : "cc");
                __asm__("smlabt %0,%1,%2,%0" : "+r"(b1) : "r"(odd),"r"(w01) : "cc");
                __asm__("smlatb %0,%1,%2,%0" : "+r"(b2) : "r"(even),"r"(w23) : "cc");
                __asm__("smlatt %0,%1,%2,%0" : "+r"(b3) : "r"(odd),"r"(w23) : "cc");
            }
            *out++=clip(rounded((int64_t)b0*m[c]),d->op==V35_RELU);
            *out++=clip(rounded((int64_t)b1*m[c+1]),d->op==V35_RELU);
            *out++=clip(rounded((int64_t)b2*m[c+2]),d->op==V35_RELU);
            *out++=clip(rounded((int64_t)b3*m[c+3]),d->op==V35_RELU);
        }
    }
}

static void pool_hwc(const v35_layer_t *d, const int8_t *a, int8_t *out) {
    int h=d->in_h,w=d->in_w,n=d->cin;
    for (int i=0; i<h+w; ++i)
    for (int c=0; c<n; ++c) {
        int col=i>=h, count=col?h:w, step=col?w*n:n;
        const int8_t *p=a+(col?i-h:i*w)*n+c;
        int sum=0;
        for (int j=0; j<count; ++j) sum+=p[j*step];
        *out++=clip(rounded((int64_t)sum*d->pool_m[col]),0);
    }
}

static void gate_hwc(const v35_layer_t *d, int8_t *arena, int8_t *a) {
    int ih=d->inputs[1], iw=d->inputs[2], n=d->cin;
    const uint16_t *lh=(const uint16_t *)(af_weights+V35_LAYERS[ih].lut_off)+128;
    const uint16_t *lw=(const uint16_t *)(af_weights+V35_LAYERS[iw].lut_off)+128;
    const int8_t *ah=arena+V35_SLOTS[ih], *aw=arena+V35_SLOTS[iw];
    for (int y=0; y<d->in_h; ++y)
    for (int x=0; x<d->in_w; ++x)
    for (int c=0; c<n; ++c,++a) {
        int32_t v=*a*(int32_t)lh[ah[y*n+c]];
        int32_t g=(int32_t)(((int64_t)v*lw[aw[x*n+c]])>>30);
        *a=clip(rounded(g*d->gate_m),0);
    }
}

static int neighbor(int i,int n) {
    int j=i/2+((i&1)?1:-1);
    return (unsigned)j<(unsigned)n ? j : i/2;
}
static void up_hwc(const v35_layer_t *d, const int8_t *a, int8_t *out) {
    int h=d->in_h,w=d->in_w,n=d->cin;
    for (int y=0; y<2*h; ++y)
    for (int x=0; x<2*w; ++x) {
        int r=y/2*w,s=neighbor(y,h)*w,i=x/2,j=neighbor(x,w);
        for (int c=0; c<n; ++c) {
            int sum=9*a[(r+i)*n+c]+3*(a[(r+j)*n+c]+a[(s+i)*n+c])+a[(s+j)*n+c];
            *out++=(int8_t)((sum+7+((sum>>4)&1))>>4);
        }
    }
}

/* Both contractions use signed accumulators. Requantize KV before Q reads it. */
static void linvit(const v35_layer_t *d, const int8_t *a, int8_t *out) {
    int8_t kv[4][16][16];
    for (int h=0; h<4; ++h) {
        const int8_t *base=a+h*16;
        for (int i=0; i<16; ++i) {
            int32_t acc[16]={0};
            for (int t=0; t<54; ++t) {
                const int8_t *p=base+t*192;
                int k=p[64+i];
                if (k>0)
                    for (int j=0; j<16; ++j) acc[j]+=k*p[128+j];
            }
            for (int j=0; j<16; ++j)
                kv[h][i][j]=clip(rounded((int64_t)acc[j]*d->pool_m[0]),0);
        }
        for (int t=0; t<54; ++t) {
            int32_t acc[16]={0};
            for (int i=0; i<16; ++i) {
                int q=base[t*192+i];
                if (q>0)
                    for (int j=0; j<16; ++j) acc[j]+=q*kv[h][i][j];
            }
            for (int j=0; j<16; ++j)
                out[t*64+h*16+j]=clip(rounded((int64_t)acc[j]*d->pool_m[1]),0);
        }
    }
}

static void sla_run_layers(struct z62s_ai_scratch *sc, int roi) {
    int8_t *arena = sc->arena;
    if (roi) {
        volatile int8_t *dst=sc->focus;
        for (int y=0; y<48; y+=2)
        for (int x=0; x<48; x+=2)
        for (int r=0; r<2; ++r) {
            for (int k=0; k<6; ++k) dst[k]=sc->h3_in[((y+r)*48+x)*3+k];
            dst+=6;
        }
    }
    for (unsigned i=roi ? V36_S2_START : 0; i<(roi ? AF_V35_NLAYERS : V36_S2_START); ++i) {
        const v35_layer_t *d=V35_LAYERS+i;
        const int8_t *a=d->inputs[0] >= 0 ? arena+V35_SLOTS[d->inputs[0]] : roi ? sc->focus : sc->h3_in;
        int8_t *out=arena+V35_SLOTS[i];
        switch (d->op) {
        case V35_LINVIT: linvit(d,a,out); break;
        case V35_GLOBAL_POOL:
            for (int c=0; c<64; ++c) {
                int sum=0;
                for (int j=0; j<9; ++j) sum+=a[j*64+c];
                out[c]=clip(rounded((int64_t)sum*d->pool_m[0]),0);
            }
            break;
        case V35_HEAD_BIAS_ADD: {
            const int8_t *prior=arena+V35_SLOTS[d->inputs[1]];
            for (int c=0; c<5; ++c)
            for (int j=0; j<9; ++j) {
                int8_t *v=sc->p3_out+(4+c)*9+j;
                *v=clip(rounded((int64_t)*v*V36_PRIOR[0][c]+(int64_t)prior[c]*V36_PRIOR[1][c]),0);
            }
            break;
        }
        case V35_ADD:
            if (!d->kernel) {
                const int8_t *b=arena+V35_SLOTS[d->inputs[1]];
                for (int j=0; j<64*54; ++j)
                    out[j]=clip(rounded((int64_t)a[j]*d->pool_m[0]+b[j]*d->skip_m_fix),0);
                break;
            }
            conv1x1_fast(d,sc,a,arena+V35_SLOTS[d->inputs[1]],out);
            break;
        case V35_POOL: pool_hwc(d,a,out); break;
        case V35_GATE: gate_hwc(d,arena,out); break;
        case V35_UP: up_hwc(d,a,out); break;
        default:
            if (d->op==V35_HEAD) {
                out=roi || d->out_h==12 ? sc->p3_out : sc->p4_out;
                if (d->cout==5) out+=4*d->out_h*d->out_w;
            }
            if (d->kernel>1) conv_dw_fast(d,sc,a,out);
            else conv1x1_fast(d,sc,a,0,out);
        }
    }
}

static int af_lookup(int x, int offset, int last, const unsigned short *table)
{
    int p = x + offset;
    if (p <= 0) return table[0];
    if (p >= last * 4096) return table[last];
    int i = p >> 12;
    return table[i] + (((int)table[i + 1] - table[i]) * (p & 4095) >> 12);
}

static int clamp(int x, int lo, int hi)
{
    return x < lo ? lo : x > hi ? hi : x;
}

static int head_gate(const int8_t *head, int cells, const int32_t *scale)
{
    int sum = 0;
    for (int p = 0; p < cells; ++p) sum += head[8*cells+p];
    return sum * scale[8] / cells;
}

static void scan_head(const struct z62s_ai_submit *req, struct z62s_ai_result *res,
                      const int8_t *head, const int32_t *scale, int gw, int gh,
                      int stride, int *best)
{
    const int bias_mode = (req->flags & (Z62S_AI_HAS_PRIOR | Z62S_AI_CENTER_BIAS)) != 0u;
    const int cells = gw * gh;
    const int roi = (req->flags & Z62S_AI_STAGE2_ROI) != 0;
    const int iw = roi ? AF_V36_ROI_W : AF_IN_W, ih = roi ? AF_V36_ROI_H : AF_IN_H;
    const int xmax = iw * 65536, ymax = ih * 65536;
    const int max_w = req->max_w_q16 ? req->max_w_q16 : xmax;
    const int max_h = req->max_h_q16 ? req->max_h_q16 : ymax;
    const long long pct = roi ? ((48LL*48)<<32)/100 : AF_MIN_AREA_1PCT;
    const long long min_area = req->min_area_pct <= 1u ?
        (roi ? ((48LL*48)<<32)*4/1000 : AF_MIN_AREA_0P4PCT) : pct * req->min_area_pct;
    const long long max_area = pct * (req->max_area_pct ? req->max_area_pct : 72u);
    for (int gy = 0; gy < gh; ++gy)
    for (int gx = 0; gx < gw; ++gx) {
        int p = gy*gw + gx;
        const int8_t *h = head + p;
        int obj = h[4*cells] * scale[4];
        if (obj <= (bias_mode ? req->obj_min_q16 : *best)) continue;
        unsigned cls = 5;
        int score = h[5*cells] * scale[5];
        for (unsigned c = 6; c < 8; ++c) {
            int v = h[c*cells] * scale[c];
            if (v > score) { cls = c; score = v; }
        }
        if (cls - 4u != req->mode || score < req->cls_min_q16) continue;
        int w = af_lookup(h[2*cells]*scale[2], 163840, 80, EXP_TAB) * stride * 16;
        int height = af_lookup(h[3*cells]*scale[3], 163840, 80, EXP_TAB) * stride * 16;
        if (w > max_w || height > max_h) continue;
        int cx = (gx*65536 + af_lookup(h[0]*scale[0], 524288, 256, SIG_TAB)) * stride;
        int cy = (gy*65536 + af_lookup(h[cells]*scale[1], 524288, 256, SIG_TAB)) * stride;
        int left = clamp(cx-w/2, 0, xmax), right = clamp(cx+w/2, 0, xmax);
        int top = clamp(cy-height/2, 0, ymax), bottom = clamp(cy+height/2, 0, ymax);
        long long area = (long long)(right-left) * (bottom-top);
        if (area < min_area || area > max_area) continue;
        unsigned x0 = clamp(left >> 16, 0, iw-2), x1 = clamp(right >> 16, 1, iw-1);
        unsigned y0 = clamp(top >> 16, 0, ih-2), y1 = clamp(bottom >> 16, 1, ih-1);
        if (x0 >= x1 || y0 >= y1) continue;
        int sel = obj;
        if (bias_mode) {
            int bcx = (int)(x0 + x1) >> 1, bcy = (int)(y0 + y1) >> 1;
            if (req->mode == 3u) {
                if ((bcx < 4 || bcx > (int)iw - 4 || bcy < 4 || bcy > (int)ih - 4) &&
                    obj < req->obj_min_q16 + 24576) continue;
                if (stride == 8) sel += 8192;
            }
            if (req->flags & Z62S_AI_HAS_PRIOR) {
                uint32_t prior = (uint32_t)req->gate_min_q16;
                int pcx = prior & 255u, pcy = (prior >> 8) & 255u;
                int prad = clamp((prior >> 16) & 255u, 16, 48);
                int dx = bcx - pcx, dy = bcy - pcy;
                int d = (dx < 0 ? -dx : dx) + (dy < 0 ? -dy : dy);
                if (d <= prad) {
                    /* Exact floor(d * 32768 / prad), without an EABI divide helper. */
                    int q = 0;
                    for (int bit = 15; bit >= 0; --bit) {
                        if (d >= prad) { d -= prad; q |= 1 << bit; }
                        d *= 2;
                    }
                    sel += 49152 - q;
                }
            } else {
                int dx = bcx - iw/2, dy = bcy - ih/2;
                sel -= ((dx < 0 ? -dx : dx) + (dy < 0 ? -dy : dy)) * 256;
            }
        }
        if (sel <= *best) continue;
        res->xy0 = x0 | (y0 << 16);
        res->xy1 = x1 | (y1 << 16);
        res->status = 5u; /* AF_HIT */
        *best = sel;
    }
}

/* Entry placed at offset 0 of Z62SLA.BIN (Z62S_SLA_MOD_BASE). */
__attribute__((section(".text.entry")))
void z62s_worker_msg(uint32_t op, const uint8_t *payload, z62s_send_fn send_fn)
{
    struct z62s_ai_scratch *sc = (struct z62s_ai_scratch *)Z62S_AI_SCRATCH_BASE;

    if (op == Z62S_OP_AI_CHUNK) {
        const struct z62s_ai_chunk *ch = (const struct z62s_ai_chunk *)payload;
        if (ch->offset == 0u) {
            sc->cur_seq = ch->seq;
            sc->bytes_rx = 0u;
        }
        if (ch->seq == sc->cur_seq && ch->offset == sc->bytes_rx &&
            ch->len && ch->len <= Z62S_CHUNK_DATA_MAX &&
            (uint32_t)ch->offset + (uint32_t)ch->len <= AF_V36_ROI_BYTES) {
            signed char *dst = sc->h3_in + ch->offset;
            for (uint32_t i = 0u; i < ch->len; ++i) dst[i] = (signed char)ch->data[i];
            sc->bytes_rx += ch->len;
        }
        return;
    }

    if (op == Z62S_OP_AI_SUBMIT) {
        const struct z62s_ai_submit *req = (const struct z62s_ai_submit *)payload;
        struct z62s_ai_result res = {0u, 4u /* AF_EMPTY */, 0u, 0u, 0, 0u, sla_cur_cpu()};
        res.seq = req->seq;
        int split = (req->flags & Z62S_AI_SPLIT_L19) != 0u;
        int roi = (req->flags & Z62S_AI_STAGE2_ROI) != 0u;
        if (split == roi || (roi && req->mode != 3u) || req->seq != sc->cur_seq ||
            sc->bytes_rx != (roi ? AF_V36_ROI_BYTES : AF_V35_H3_BYTES) ||
            req->mode < 1u || req->mode > 3u || req->min_area_pct > 100u ||
            req->max_area_pct > 100u) {
            res.status = 6u;
            send_fn(Z62S_IPC_CLASS, Z62S_OP_AI_RESULT, sizeof(res), &res);
            return;
        }
        sc->bytes_rx = 0u;

        /* The previous worker used the same v3 magic with a different w16 layout.
           Rebuild on the boot ticket even when scratch survived a warm restart. */
        if (req->seq == 7u) sc->w16_magic = 0u;
        z62s_unpack_weights_once(sc);
        uint32_t t0 = sla_cnt_lo();
        sla_run_layers(sc,roi);
        int best_sel = (req->flags & (Z62S_AI_HAS_PRIOR | Z62S_AI_CENTER_BIAS))
                     ? -0x7fffffff : req->obj_min_q16;
        if (roi) {
            res.gate_q16 = head_gate(sc->p3_out, 9, V35_ROI_HEAD_Q16);
            scan_head(req,&res,sc->p3_out,V35_ROI_HEAD_Q16,3,3,16,&best_sel);
        } else {
            int p3 = head_gate(sc->p3_out, 216, V35_P3_HEAD_Q16);
            int p4 = head_gate(sc->p4_out, 54, V35_P4_HEAD_Q16);
            res.gate_q16 = p3 > p4 ? p3 : p4;
            scan_head(req,&res,sc->p3_out,V35_P3_HEAD_Q16,18,12,8,&best_sel);
            scan_head(req,&res,sc->p4_out,V35_P4_HEAD_Q16,9,6,16,&best_sel);
        }
        uint32_t dt_ticks = sla_cnt_lo() - t0;
        res.sla_us = dt_ticks / 48u;
        send_fn(Z62S_IPC_CLASS, Z62S_OP_AI_RESULT, sizeof(res), &res);
    }
}
