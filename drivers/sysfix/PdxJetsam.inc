/* Injected before memorystatus_init. No parsing under proc_list_mlock. */
static int pdx_jetsam_floor = 256;

static bool
pdx_floor_valid(int n)
{
	return n == 0 || (n >= 32 && n <= 512);
}

static void
pdx_floor_boot(void)
{
	char arg[16] = {0};
	if (!PE_parse_boot_arg_str("jetsam-min-mb", arg, sizeof(arg)) || !arg[0]) {
		return;
	}
	int n = 0;
	for (unsigned i = 0; arg[i]; i++) {
		if (i == sizeof(arg) - 1 || arg[i] < '0' || arg[i] > '9') {
			return;
		}
		n = n * 10 + (arg[i] - '0');
		if (n > 512) {
			return;
		}
	}
	if (pdx_floor_valid(n)) {
		__atomic_store_n(&pdx_jetsam_floor, n, __ATOMIC_RELAXED);
	}
}

/* SYSCTL_INT's stock handler stores before we can validate. Keep its int ABI. */
static int
pdx_floor_ctl SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
	int n = __atomic_load_n(&pdx_jetsam_floor, __ATOMIC_RELAXED);
	int error = SYSCTL_OUT(req, &n, sizeof(n));
	if (error || !req->newptr) {
		return error;
	}
	if (req->newlen != sizeof(n)) {
		return EINVAL;
	}
	error = SYSCTL_IN(req, &n, sizeof(n));
	if (error || !pdx_floor_valid(n)) {
		return error ? error : EINVAL;
	}
	__atomic_store_n(&pdx_jetsam_floor, n, __ATOMIC_RELAXED);
	return 0;
}
SYSCTL_PROC(_kern, OID_AUTO, pdx_jetsam_min_mb,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0,
    pdx_floor_ctl, "I", "PDX Jetsam floor in MiB (0 or 32..512)");

static void
pdx_floor_apply(bool explicit_active, bool explicit_inactive,
    int32_t *active, int32_t *inactive)
{
	if (!explicit_active || *active <= 0) {
		return;
	}
	int floor_mb = __atomic_load_n(&pdx_jetsam_floor, __ATOMIC_RELAXED);
	if (*active < floor_mb) {
		*active = floor_mb;
	}
	if (explicit_inactive && *inactive > 0 && *inactive < floor_mb) {
		*inactive = floor_mb;
	}
}
