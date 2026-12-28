#ifndef V35_MAS_FRONT_DATA_H
#define V35_MAS_FRONT_DATA_H
#include <stdint.h>
#define AF_V35_FRONT_NLAYERS 10u
#define AF_V35_FRONT_W_BYTES 4316u
#define AF_V35_FRONT_W16_BYTES 3960u
#define AF_V35_FRONT_ARENA_BYTES 72576u
#define AF_V35_H3_BYTES 5184u
#define AF_V35_H3_SLOT 0u
#define AF_V35_WEIGHTS_CRC32 0x83AC94B9u
enum { V35_CONV, V35_RELU, V35_ADD, V35_HEIGHT, V35_WIDTH, V35_HEAD, V35_UP, V35_POOL, V35_GATE, V35_LINVIT, V35_GLOBAL_POOL, V35_HEAD_BIAS_ADD };
typedef struct {
    uint8_t op, kernel, stride, padding, dilation;
    int8_t inputs[3];
    uint16_t cin, in_h, in_w, cout, out_h, out_w;
    uint32_t w_off, w16_off, b_off, m_off, lut_off;
    int64_t skip_m_fix;
    int32_t pool_m[2];
    int64_t gate_m;
} v35_front_layer_t;
static const uint32_t V35_FRONT_SLOTS[AF_V35_FRONT_NLAYERS] = {0, 10368, 31104, 51840, 0, 1440, 0, 576, 51840, 0};
static const v35_front_layer_t V35_FRONT_LAYERS[AF_V35_FRONT_NLAYERS] = {
    {V35_RELU, 3, 2, 1, 1, {-1, -2, -2}, 12, 48, 72, 12, 24, 36, 0, 0, 108, 156, 0, 0, {0, 0}, 0},
    {V35_RELU, 1, 1, 0, 1, {0, -2, -2}, 12, 24, 36, 24, 24, 36, 204, 216, 492, 588, 0, 0, {0, 0}, 0},
    {V35_RELU, 3, 1, 1, 1, {1, -2, -2}, 24, 24, 36, 24, 24, 36, 684, 792, 900, 996, 0, 0, {0, 0}, 0},
    {V35_ADD, 1, 1, 0, 1, {2, 1, -2}, 24, 24, 36, 24, 24, 36, 1092, 1224, 1668, 1764, 0, 2147483648, {0, 0}, 0},
    {V35_POOL, 0, 1, 0, 1, {3, -2, -2}, 24, 24, 36, 24, 60, 1, 0, 0, 0, 0, 0, 0, {59652324, 89478485}, 0},
    {V35_RELU, 1, 1, 0, 1, {4, -2, -2}, 24, 60, 1, 8, 60, 1, 1860, 2376, 2052, 2084, 0, 0, {0, 0}, 0},
    {V35_HEIGHT, 1, 1, 0, 1, {5, 3, -2}, 8, 24, 1, 24, 24, 1, 2628, 2760, 2820, 2916, 2116, 0, {0, 0}, 0},
    {V35_WIDTH, 1, 1, 0, 1, {5, 3, -2}, 8, 1, 36, 24, 1, 36, 3524, 3144, 3716, 3812, 3012, 0, {0, 0}, 0},
    {V35_GATE, 0, 1, 0, 1, {3, 6, 7}, 24, 24, 36, 24, 24, 36, 0, 0, 0, 0, 0, 0, {0, 0}, 3964980488},
    {V35_RELU, 3, 2, 1, 1, {8, -2, -2}, 24, 24, 36, 24, 12, 18, 3908, 3528, 4124, 4220, 0, 0, {0, 0}, 0},
};
#endif
