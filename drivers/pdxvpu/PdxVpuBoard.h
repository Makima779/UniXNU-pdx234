// NM-VPU-V1 board internals (kernel only).
#pragma once
#include <IOKit/IOService.h>
#include "backend.h"
extern "C" {
#include "physical.h"
}
struct pdx_bw {uint32_t pa, bytes; volatile uint32_t *words;};
enum {VW_APPS, VW_GCC, VW_VCC, VW_ALIAS, VW_GICD, VW_VIDEO, VW_COUNT};
extern struct pdx_bw gVpuWin[VW_COUNT];
constexpr uint32_t kVpuFwBytes = 2302568U, kVpuPil = 0x9bb00000U, kVpuPilBytes = 0x700000U;
volatile uint32_t *vpuWindow(unsigned n);
uint32_t vpuRd(unsigned n, uint32_t off);
void vpuSay(const char *format, ...) __attribute__((format(printf, 1, 2)));
int vpuFirmware(const uint8_t **bytes, uint32_t *length);
void vpuLog(const char *format, ...) __attribute__((format(printf, 1, 2)));
const char *vpuEvidence(bool clear);
bool vpuBusUp();
int vpuArm(unsigned level);      // 0 disarms; memory and mappings are set up at the first call
void vpuAuto(bool on);
int64_t vpuSmc(uint64_t fn, uint64_t args, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t *status);
