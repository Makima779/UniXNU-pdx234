/* PDX234, 24A446. Wire contract from UniXNU-fuxi eb4055c7.
 * Boot-relative fallback only. Never persist offsets or alter the raw clock. */
#ifndef PDX_HOST
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/sysctl.h>
#include <kern/clock.h>
#include <mach/mach_time.h>
#endif

SYSCTL_DECL(_kern);

/* ARM PE supplies integral Hz. Split at one second before multiplying. */
static uint64_t
pdx_cont_us(void)
{
	mach_timebase_info_data_t tb;
	clock_timebase_info(&tb);
	uint64_t hz = (1000000000ULL * tb.denom) / tb.numer;
	uint64_t t = mach_continuous_time();
	return (t / hz) * 1000000ULL + ((t % hz) * 1000000ULL) / hz;
}

static int
pdx_clock_read SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1)
	uint64_t sample[2] = {0, 0};
	if (req->oldptr) {
		sample[0] = pdx_cont_us();
		if (arg2 && req->oldlen > 8) {
			sample[1] = mach_absolute_time();
		}
	}
	if (!arg2) {
		uint32_t seconds = (uint32_t)(sample[0] / 1000000ULL);
		return SYSCTL_OUT(req, &seconds, sizeof(seconds));
	}
	return SYSCTL_OUT(req, sample, req->oldlen > 8 ? sizeof(sample) : sizeof(sample[0]));
}

static int
pdx_clock_rate SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
	const uint64_t rate = 1;
	return SYSCTL_OUT(req, &rate, sizeof(rate));
}

static int64_t pdx_offset;
static uint32_t pdx_offset_set;
static int
pdx_clock_offset SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
	int64_t value = 0;
	if (req->oldptr) {
		if (__atomic_load_n(&pdx_offset_set, __ATOMIC_ACQUIRE)) {
			value = __atomic_load_n(&pdx_offset, __ATOMIC_RELAXED);
		} else {
			clock_sec_t sec;
			clock_usec_t usec;
			uint64_t now = pdx_cont_us();
			clock_get_calendar_microtime(&sec, &usec);
			value = (int64_t)((uint64_t)sec * 1000000ULL + usec - now);
		}
	}
	int error = SYSCTL_OUT(req, &value, sizeof(value));
	if (error || !req->newptr) {
		return error;
	}
	if (req->newlen != sizeof(value)) {
		return EINVAL;
	}
	error = SYSCTL_IN(req, &value, sizeof(value));
	if (!error) {
		__atomic_store_n(&pdx_offset, value, __ATOMIC_RELAXED);
		__atomic_store_n(&pdx_offset_set, 1u, __ATOMIC_RELEASE);
	}
	return error;
}

#define PDX_CLOCK_FLAGS (CTLFLAG_KERN | CTLFLAG_LOCKED)
SYSCTL_PROC(_kern, OID_AUTO, monotonicclock,
    CTLTYPE_INT | CTLFLAG_RD | PDX_CLOCK_FLAGS, NULL, 0,
    pdx_clock_read, "IU", "Monotonic seconds");
SYSCTL_PROC(_kern, OID_AUTO, monotonicclock_usecs,
    CTLTYPE_QUAD | CTLFLAG_RD | PDX_CLOCK_FLAGS, NULL, 1,
    pdx_clock_read, "Q", "Monotonic microseconds and optional absolute ticks");
SYSCTL_PROC(_kern, OID_AUTO, monotonicclock_rate_usecs,
    CTLTYPE_QUAD | CTLFLAG_RD | PDX_CLOCK_FLAGS, NULL, 0,
    pdx_clock_rate, "Q", "Monotonic resolution in microseconds");
/* The single c in monotoniclock is part of the ABI. */
SYSCTL_PROC(_kern, OID_AUTO, monotoniclock_offset_usecs,
    CTLTYPE_QUAD | CTLFLAG_RW | CTLFLAG_ANYBODY | PDX_CLOCK_FLAGS, NULL, 0,
    pdx_clock_offset, "Q", "Calendar minus monotonic microseconds");
