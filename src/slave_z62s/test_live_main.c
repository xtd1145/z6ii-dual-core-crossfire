/* QEMU test fixture for the LiveView sampling boundary.
 * The camera module build excludes Z62S_LIVE_FIXTURE and this source.
 * QEMU currently produces no FDSV callbacks. This producer supplies NV12
 * planes to the compiled sampler, leaving inference and IPC unmodified.
 */
#define Z62S_LIVE_FIXTURE 1
#include "../z62_precapture_main.c"

static _Alignas(64) unsigned char fixture_y[384u * 256u];
static _Alignas(64) unsigned char fixture_uv[384u * 128u];

static void z62s_live_fixture_poll(void)
{
    static z62_u32 frames;
    if (!z62_burst_capture_idle() || !LOAD(z62s_mas.jobs_done)) return;
    if (!(LOAD(af_replay.request) & AF_MODE_MASK)) af_replay_request(1u);
    __atomic_add_fetch(&af_live.fdsv_calls, 1u, __ATOMIC_RELAXED);
    z62_u32 waiting = AF_LV_WANT;
    if (!__atomic_compare_exchange_n(&af_live.frame_state, &waiting, AF_LV_FILLING,
                                     0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    for (z62_u32 i = 0; i < sizeof(fixture_y); ++i)
        fixture_y[i] = (unsigned char)(80u + (i + frames * 17u) % 128u);
    for (z62_u32 i = 0; i < sizeof(fixture_uv); ++i)
        fixture_uv[i] = (unsigned char)(112u + (i + frames * 7u) % 32u);
    af_sample = (struct af_candidate){
        .request = LOAD(af_replay.request), .slot = 2u,
        .ctx = (z62_u32)fixture_y, .captured_ms = tick()
    };
    af_sample_nv12((z62_u32)fixture_y, (z62_u32)fixture_uv, 384u, 1);
    af_starlight_enhance();
    ++frames;
    ++af_live.lv_frames_grabbed;
    STORE(af_live.frame_state, AF_LV_READY);
}
