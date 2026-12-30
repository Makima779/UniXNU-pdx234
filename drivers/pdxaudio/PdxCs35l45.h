/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* PDX234 (NM-R50): the two Cirrus CS35L45 speaker amplifiers (stock dtbo fragment@79: QUP2 SE3 I2C, addresses 0x30 = left and
 * 0x31 = right, shared reset GPIO 183, shared interrupt GPIO 182). Each takes 16-bit stereo I2S from the primary MI2S as a clock slave
 * and plays its slot straight from the serial port (DACPCM1 = ASP_RX1): the amplifier's DSP is not loaded, so no firmware is needed
 * (ROM mode, as Linux runs it without a wmfw). Register values follow Linux sound/soc/codecs/cs35l45*.c (v6.12).
 * Same program interface as sheng's ShengCs35l43.h (Cs35Step, the runner), so the playback code stays the same. */
#ifndef PDX_CS35L45_H
#define PDX_CS35L45_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define CS35_DEVID 0x0000000u
#define CS35_REVID 0x0000004u
#define CS35_TEST_KEY1 0x0000040u
#define CS35_TEST_KEY2 0x0000044u
#define CS35_GLOBAL_ENABLES 0x0002014u
#define CS35_BLOCK_ENABLES 0x0002018u
#define CS35_BLOCK_ENABLES2 0x000201Cu
#define CS35_ERROR_RELEASE 0x0002034u
#define CS35_INTB_GPIO2_MCLK_REF 0x0002434u
#define CS35_REFCLK_INPUT 0x0002C04u
#define CS35_GLOBAL_SAMPLE_RATE 0x0002C0Cu
#define CS35_BOOST_CCM_CFG 0x0003808u
#define CS35_BOOST_DCM_CFG 0x000380Cu
#define CS35_BOOST_OV_CFG 0x000382Cu
#define CS35_ASP_ENABLES1 0x0004800u
#define CS35_ASP_CONTROL2 0x0004808u
#define CS35_ASP_CONTROL3 0x000480Cu
#define CS35_ASP_FRAME_CONTROL5 0x0004820u
#define CS35_ASP_DATA_CONTROL5 0x0004840u
#define CS35_DACPCM1_INPUT 0x0004C00u
#define CS35_LDPM_CONFIG 0x0006404u
#define CS35_AMP_PCM_CONTROL 0x0007000u
#define CS35_AMP_GAIN 0x0007800u
#define CS35_IRQ1_EINT_1 0x000E010u
#define CS35_IRQ1_EINT_3 0x000E018u
#define CS35_IRQ1_EINT_4 0x000E01Cu
#define CS35_EINT3_PLL_LOCK 0x00000002u
#define CS35_EINT3_PLL_UNLOCK 0x00000010u
#define CS35_EINT2_PLL_LOCK CS35_EINT3_PLL_LOCK   /* the playback code reads "EINT2": here the second status read is EINT_3 */
#define CS35_EINT1_ERRORS 0xA0020180u          /* amplifier short, VDDBATT undervoltage, overtemperature, boost short, boost UVP */
#define CS35_EINT4_OTP_BOOT_DONE 0x00000002u
#define CS35_AMPS 2
#define CS35_ADDRESS 0x30u
#define CS35_PCM_GAIN 1u                       /* AMP_GAIN PCM field: 0 = 10, 1 = 13, 2 = 16, 3 = 19 dBV (default); NM-R71 c8: 13 dBV (listening test), no speaker protection loaded */
/* NM-R72 c131 (AU-2/AU-4): Hardware invariants for register 0x7000 (CS35_AMP_PCM_CONTROL):
 *   - Reset/active value is 0x00100000 (bit 20 MUST remain 1; NEVER write 0 to 0x7000!).
 *   - Digital mute MUST write 0x00100400 (bit 20 = 1, AMP_VOL_PCM bits[10:0] = 0x400 = -128 dB mute).
 *   - Receiver mode: amp0 (0x30 top speaker/earpiece) attenuated -14.0 dB (-56 quarter_db -> 0x00100790),
 *     amp1 (0x31 bottom speaker) muted via 0x00100400. Speaker mode: both amp0+amp1 at 0 dB (0x00100000), 13 dBV. */
#define CS35_PCM_CTRL_KEEP_BIT   0x00100000u
#define CS35_PCM_CTRL_MUTE_VAL   0x00100400u
#define CS35_PCM_VOL_MASK        0x000007ffu
#define CS35_PCM_VOL_MUTE_CODE   0x00000400u
#define CS35_PCM_VOL_MUTE_QDB    (-512)
#define CS35_RCV_AMP0_VOL_QDB    (-56)         /* -14.0 dB (strictly within -12..-15 dB earpiece target) */
#define CS35_SPK_VOL_QDB         0
enum {Cs35Write = 1, Cs35Update = 2, Cs35Read = 3, Cs35DelayMs = 4};
typedef struct {uint8_t op; uint32_t reg, mask, value;} Cs35Step;
#define CS35_MAX_STEPS 48
/* Programs: identify and configure one amplifier for the given ASP RX1 slot (reads: DEVID, REVID, EINT_4); power the amplifier up or
 * down; read its interrupt status (EINT_1 then EINT_3) and acknowledge it. Each returns the step count. */
unsigned cs35_init_program(Cs35Step *out, unsigned slot);
unsigned cs35_power_up_program(Cs35Step *out);
unsigned cs35_power_down_program(Cs35Step *out);
unsigned cs35_status_program(Cs35Step *out);
/* PCM volume in 0.25 dB steps (0 = 0 dB, negative attenuates; -409 is the floor; <= -512 mutes via 0x100400). */
unsigned cs35_volume_program(Cs35Step *out, int quarter_db);
/* Pure guard: computes a safe 0x7000 value with bit 20 forced 1 (NEVER 0); mute!=0 produces 0x00100400 (preserving high bits). */
uint32_t cs35_safe_pcm_ctrl_value(uint32_t cur_reg, int quarter_db, int mute);
/* Target quarter-dB volume for amp (0=top/earpiece, 1=bottom) under Speaker (0) vs Receiver (1) route. */
int cs35_route_amp_vol_qdb(unsigned amp, int receiver_mode);
/* Hot-switch program for one amplifier: updates 0x7000 safely (no GLOBAL_EN / PLL touch) and reads 0x7000 back into run.reads[0]. */
unsigned cs35_route_program(Cs35Step *out, unsigned amp, int receiver_mode);
/* Read-only 0x7000 probe program (value lands in run.reads[0]). */
unsigned cs35_pcm_ctrl_read_program(Cs35Step *out);
static inline unsigned cs35_slot(unsigned amp) {return amp ? 1u : 0u;}   /* left plays slot 0, right slot 1 */
static inline uint8_t cs35_address(unsigned amp) {return (uint8_t)(CS35_ADDRESS + amp);}
typedef struct {
    const Cs35Step *steps;
    unsigned count, index;
    uint8_t phase;
    uint32_t pending;
    uint32_t reads[4];
    unsigned read_count;
} Cs35Run;
enum {Cs35Transfer = 1, Cs35Wait = 2, Cs35Finished = 3};
typedef struct {
    uint8_t bytes[8];
    uint32_t length;
    uint32_t read_length;
    uint32_t delay_ms;
} Cs35Action;
void cs35_run_start(Cs35Run *r, const Cs35Step *steps, unsigned count);
int cs35_run_next(Cs35Run *r, Cs35Action *a);
void cs35_run_result(Cs35Run *r, uint32_t value);
static inline uint32_t cs35_wire_value(uint32_t rx) {return (rx >> 24) | ((rx >> 8) & 0xff00u) | ((rx << 8) & 0xff0000u) | (rx << 24);}
#ifdef __cplusplus
}
#endif
#endif
