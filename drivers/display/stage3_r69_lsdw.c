
/* NM-R69 c1/c2 (diagnostic only, no behaviour change): write-class syscalls of one process (default lsd) ->
 * dedup table of path / flags / errno, success and failure both. Open-type calls only when they write
 * (O_CREAT|O_TRUNC|O_WRONLY|O_RDWR) or touch a LaunchServices/Caches path; stat-type only for those paths. */
#define R69_N 384
struct r69_ent { uint32_t code, flags, ok, fail, err; int fd; uint32_t first_ms, last_ms; char path[256]; char aux[288]; };
static struct r69_ent r69_tab[R69_N];
static uint32_t r69_lock_word, r69_drop, r69_nent;
static uint32_t r69_cnt[600][2];
volatile uint32_t native_r69_enable = 1;
char native_r69_target[17] = "lsd";
extern char *proc_name_address(void *);

static int
r69_cls(int code)
{
	switch (code) {
	case 10: case 128: case 136: case 137: case 216: case 218: case 441: case 462:
	case 465: case 472: case 475: case 484: case 488: case 517:
		return 1;
	case 5: case 398: case 463: case 464:
		return 2;
	case 33: case 188: case 190: case 220: case 338: case 340: case 466: case 469: case 476:
		return 3;
	default:
		return 0;
	}
}

/* arg indices: path, second path, flags, dirfd (-1 = none) */
static void
r69_args(int code, int *pa, int *qa, int *fa, int *da)
{
	*pa = -1; *qa = -1; *fa = -1; *da = -1;
	switch (code) {
	case 5: case 398: case 216: case 136: case 33: *pa = 0; *fa = 1; break;
	case 463: case 464: case 218: case 472: case 475: case 466: *da = 0; *pa = 1; *fa = 2; break;
	case 441: case 484: *pa = 0; *fa = 3; break;
	case 10: case 137: case 188: case 190: case 220: case 338: case 340: *pa = 0; break;
	case 128: *pa = 0; *qa = 1; break;
	case 465: *da = 0; *pa = 1; *qa = 3; break;
	case 488: case 462: *da = 0; *pa = 1; *qa = 3; *fa = 4; break;
	case 517: *da = 1; *pa = 2; *fa = 3; break;
	case 469: *da = 0; *pa = 1; *fa = 3; break;
	case 476: *da = 0; *pa = 1; break;
	default: break;
	}
}

static bool
r69_has(const char *s, const char *k)
{
	for (; *s; s++) {
		unsigned i = 0;
		while (k[i] && s[i] == k[i]) {
			i++;
		}
		if (!k[i]) {
			return true;
		}
	}
	return false;
}

static uint32_t
r69_ms(void)
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return (uint32_t)(ns / 1000000ULL);
}

static void
r69_fdpath(int fd, char *out, int cap)
{
	vnode_t vp = NULLVP;
	int len = cap;
	out[0] = 0;
	if (fd < 0 || vnode_getfromfd(vfs_context_current(), fd, &vp) != 0 || vp == NULLVP) {
		return;
	}
	if (vn_getpath(vp, out, &len) != 0) {
		out[0] = 0;
	}
	out[cap - 1] = 0;
	vnode_put(vp);
}

int native_r69_want(void *p, int code);
int
native_r69_want(void *p, int code)
{
	if (!native_r69_enable || code < 0 || !r69_cls(code) || !p) {
		return 0;
	}
	const char *n = proc_name_address(p);
	return n && n[0] == native_r69_target[0] && !strncmp(n, native_r69_target, sizeof(native_r69_target));
}

void native_r69_note(void *p, int code, const uint64_t *x, uint32_t fail, uint64_t ret);
void
native_r69_note(void *p, int code, const uint64_t *x, uint32_t fail, uint64_t ret)
{
	(void)p;
	int pa, qa, fa, da, cls = r69_cls(code);
	char path[256], aux[288], tmp[256];
	size_t got = 0;
	r69_args(code, &pa, &qa, &fa, &da);
	bzero(path, sizeof(path));
	bzero(aux, sizeof(aux));
	if (pa >= 0) {
		int e = copyinstr((user_addr_t)x[pa], path, sizeof(path), &got);
		if (e && e != ENAMETOOLONG) {
			strlcpy(path, "?", sizeof(path));
		}
		path[sizeof(path) - 1] = 0;
	}
	uint32_t flags = fa >= 0 ? (uint32_t)x[fa] : 0;
	bool kw = r69_has(path, "LaunchServices") || r69_has(path, "launchservices") || r69_has(path, "csstore") ||
	    r69_has(path, "/db/lsd") || r69_has(path, "InstallJournal");
	if (cls == 2 && !kw && !(flags & (O_CREAT | O_TRUNC | O_ACCMODE))) {
		return;
	}
	if (cls == 3 && !kw) {
		return;
	}
	if ((unsigned)code < 600) {
		__atomic_fetch_add(&r69_cnt[code][fail ? 1 : 0], 1u, __ATOMIC_RELAXED);
	}
	int dfd = da >= 0 ? (int)(uint32_t)x[da] : -100;
	if (dfd >= 0 && path[0] != '/') {
		r69_fdpath(dfd, tmp, sizeof(tmp));
		if (tmp[0]) {
			strlcat(aux, "@", sizeof(aux));
			strlcat(aux, tmp, sizeof(aux));
		}
	}
	if (qa >= 0) {
		bzero(tmp, sizeof(tmp));
		int e = copyinstr((user_addr_t)x[qa], tmp, sizeof(tmp), &got);
		if (e && e != ENAMETOOLONG) {
			strlcpy(tmp, "?", sizeof(tmp));
		}
		tmp[sizeof(tmp) - 1] = 0;
		strlcat(aux, " ->", sizeof(aux));
		strlcat(aux, tmp, sizeof(aux));
	}
	if (!fail && (cls == 2 || code == 216 || code == 218 || code == 441 || code == 484)) {
		r69_fdpath((int)(uint32_t)ret, tmp, sizeof(tmp));
		if (tmp[0]) {
			strlcat(aux, " =", sizeof(aux));
			strlcat(aux, tmp, sizeof(aux));
		}
	}
	uint32_t now = r69_ms();
	unsigned i;
	for (i = 0; i < 4000; i++) {
		if (!__atomic_exchange_n(&r69_lock_word, 1u, __ATOMIC_ACQUIRE)) {
			break;
		}
	}
	if (i == 4000) {
		__atomic_fetch_add(&r69_drop, 1u, __ATOMIC_RELAXED);
		return;
	}
	struct r69_ent *e = NULL;
	for (i = 0; i < r69_nent; i++) {
		struct r69_ent *c = &r69_tab[i];
		if (c->code == (uint32_t)code && !strncmp(c->path, path, sizeof(path)) && !strncmp(c->aux, aux, sizeof(aux))) {
			e = c;
			break;
		}
	}
	if (!e && r69_nent < R69_N) {
		e = &r69_tab[r69_nent++];
		e->code = (uint32_t)code;
		memcpy(e->path, path, sizeof(path));
		memcpy(e->aux, aux, sizeof(aux));
		e->first_ms = now;
	}
	if (e) {
		if (fail) {
			e->fail++;
			e->err = (uint32_t)ret;
		} else {
			e->ok++;
		}
		e->flags = flags;
		e->fd = dfd;
		e->last_ms = now;
	} else {
		r69_drop++;
	}
	__atomic_store_n(&r69_lock_word, 0u, __ATOMIC_RELEASE);
}

/* what: "" dump from start, "RESET", "OFF", "ON", or a target name after "TARGET " */
unsigned native_r69_dump(const char *what, unsigned start, char *buf, unsigned cap);
unsigned
native_r69_dump(const char *what, unsigned start, char *buf, unsigned cap)
{
	unsigned len = 0;
	if (!strcmp(what, "RESET") || !strncmp(what, "TARGET ", 7)) {
		native_r69_enable = 0;
		if (!strncmp(what, "TARGET ", 7)) {
			strlcpy(native_r69_target, what + 7, sizeof(native_r69_target));
		}
		while (__atomic_exchange_n(&r69_lock_word, 1u, __ATOMIC_ACQUIRE)) {
		}
		bzero(r69_tab, sizeof(r69_tab));
		bzero(r69_cnt, sizeof(r69_cnt));
		r69_nent = 0;
		r69_drop = 0;
		__atomic_store_n(&r69_lock_word, 0u, __ATOMIC_RELEASE);
		native_r69_enable = 1;
	} else if (!strcmp(what, "OFF")) {
		native_r69_enable = 0;
	} else if (!strcmp(what, "ON")) {
		native_r69_enable = 1;
	}
	len += (unsigned)scnprintf(buf + len, cap - len, "LSDW target=%s en=%u n=%u drop=%u now_ms=%u\n",
	    native_r69_target, native_r69_enable, r69_nent, r69_drop, r69_ms());
	if (start == 0) {
		len += (unsigned)scnprintf(buf + len, cap - len, "C");
		for (unsigned c = 0; c < 600; c++) {
			if (r69_cnt[c][0] || r69_cnt[c][1]) {
				len += (unsigned)scnprintf(buf + len, cap - len, " %u:%u/%u", c, r69_cnt[c][0], r69_cnt[c][1]);
			}
		}
		len += (unsigned)scnprintf(buf + len, cap - len, "\n");
	}
	unsigned n = r69_nent;
	for (unsigned i = start; i < n; i++) {
		struct r69_ent *e = &r69_tab[i];
		if (cap - len < 640) {
			len += (unsigned)scnprintf(buf + len, cap - len, "more=%u\n", i);
			return len;
		}
		len += (unsigned)scnprintf(buf + len, cap - len, "E %u %u %x %u %u %u %d %u %u %.255s |%.287s\n", i, e->code,
		    e->flags, e->ok, e->fail, e->err, e->fd, e->first_ms, e->last_ms, e->path, e->aux);
	}
	len += (unsigned)scnprintf(buf + len, cap - len, "end=%u\n", n);
	return len;
}

