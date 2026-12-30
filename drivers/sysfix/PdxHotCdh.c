/* PDX_DEV_HOTLOAD=1 only: 16 temporary code hashes for hot-pushed files. Kernel memory only, empty after every start.
 * Nothing is written to disk or RPMB. Without the switch this file is neither compiled nor linked.
 *
 * query_trust_cache() asks here after a miss. For a listed hash it repeats the same query with the hash of the embedded
 * pdx-hotd, which the signed trust cache of this very kernel contains. The caller so gets a real token from the real cache,
 * with the query type it asked for; if that second query fails, the answer stays "not found". */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/sysctl.h>
#include <sys/kauth.h>
#include <sys/mount.h>
#include <sys/vnode.h>
#include <kern/locks.h>
#include <string.h>
#include "PdxHotCdhCore.h"

int pdx_hot_lookup(const uint8_t *cdhash, uint8_t *anchor);
int pdx_hot_ctl(const char *args, char *out, unsigned cap);

static LCK_GRP_DECLARE(pdx_hot_grp, "pdx_hotload");
static LCK_SPIN_DECLARE(pdx_hot_lock, &pdx_hot_grp);
static PdxHotTable pdx_hot_table;
static const uint8_t pdx_hot_anchor[20] = { PDX_HOT_ANCHOR };

int
pdx_hot_lookup(const uint8_t *cdhash, uint8_t *anchor)
{
	lck_spin_lock(&pdx_hot_lock);
	int hit = pdx_hot_find(&pdx_hot_table, cdhash) >= 0;
	lck_spin_unlock(&pdx_hot_lock);
	for (unsigned i = 0; hit && i < sizeof(pdx_hot_anchor); i++) {
		anchor[i] = pdx_hot_anchor[i];
	}
	return hit;
}

static int
pdx_hot_change(const char *text, unsigned length)
{
	lck_spin_lock(&pdx_hot_lock);
	int error = pdx_hot_command(&pdx_hot_table, text, length);
	lck_spin_unlock(&pdx_hot_lock);
	return error;
}

static unsigned
pdx_hot_list(char *out)
{
	PdxHotTable copy;
	lck_spin_lock(&pdx_hot_lock);
	copy = pdx_hot_table;
	lck_spin_unlock(&pdx_hot_lock);
	return pdx_hot_format(&copy, out);
}

/* Makes a replaced file visible through the boot overlays on /usr/lib and /usr/libexec.
 *
 * bindfs creates its vnode with the name, so vnode_create_ext() enters it in the name cache of the overlay directory. A rename or
 * unlink in the Data directory below purges only the names of the volume it happened on; the overlay keeps answering with the vnode
 * of the replaced file, and holds a use count on it. Purging the one overlay vnode sends the next lookup down again. The recycle
 * mark drops the reference on the old file as soon as nobody runs or maps it; a process that still does keeps its own file.
 * No lock is held here. A name that leads anywhere but to a regular file of a bindfs mount is left alone. */
static __attribute__((noinline)) int
pdx_hot_flush(const char *path)
{
	vnode_t vp = NULLVP;
	char fs[MFSNAMELEN];
	if (strncmp(path, "/usr/lib/", 9) && strncmp(path, "/usr/libexec/", 13)) {
		return EINVAL;
	}
	int error = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &vp, vfs_context_current());
	if (error) {
		return error == ENOENT ? 0 : error;
	}
	vnode_vfsname(vp, fs);
	if (vnode_isreg(vp) && !strncmp(fs, "bindfs", sizeof(fs))) {
		cache_purge(vp);
		vnode_recycle(vp);
	}
	vnode_put(vp);
	return 0;
}

static __attribute__((noinline)) int
pdx_hot_out(struct sysctl_req *req)
{
	char text[PDX_HOTCDH_TEXT];
	unsigned n = pdx_hot_list(text);
	return SYSCTL_OUT(req, text, n + 1);
}

static int
pdx_hot_sysctl SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
	char cmd[256];
	unsigned n;
	if (!kauth_cred_issuser(kauth_cred_get())) {
		return EPERM;
	}
	int error = pdx_hot_out(req);
	if (error || !req->newptr) {
		return error;
	}
	if (!req->newlen || req->newlen >= sizeof(cmd)) {
		return EINVAL;
	}
	n = (unsigned)req->newlen;
	error = SYSCTL_IN(req, cmd, n);
	if (error) {
		return error;
	}
	while (n && (cmd[n - 1] == 0 || cmd[n - 1] == '\n')) {
		n--;
	}
	if (n > 6 && !strncmp(cmd, "flush:", 6)) {
		cmd[n] = 0;
		return pdx_hot_flush(cmd + 6);
	}
	return pdx_hot_change(cmd, n);
}

SYSCTL_PROC(_debug, OID_AUTO, pdx_hotload,
    CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_KERN | CTLFLAG_LOCKED, NULL, 0,
    pdx_hot_sysctl, "A", "Development code hashes: add:<40 hex>, del:<40 hex>, clear, flush:<path>");

/* Port 27027: HOTCDH LIST | ADD <40 hex> | DEL <40 hex> | CLEAR. Returns the length of the answer. */
int
pdx_hot_ctl(const char *args, char *out, unsigned cap)
{
	char cmd[45];
	unsigned n = 0;
	int error = 0;
	while (*args == ' ') {
		args++;
	}
	size_t length = strlen(args);
	while (length && (args[length - 1] == '\r' || args[length - 1] == '\n' || args[length - 1] == ' ')) {
		length--;
	}
	if (cap < PDX_HOTCDH_TEXT + 16) {
		return 0;
	}
	if (length == 5 && !strncmp(args, "CLEAR", 5)) {
		error = pdx_hot_change("clear", 5);
	} else if (length == 44 && (!strncmp(args, "ADD ", 4) || !strncmp(args, "DEL ", 4))) {
		for (n = 0; n < 3; n++) {
			cmd[n] = (char)(args[n] | 32);
		}
		cmd[3] = ':';
		for (n = 4; n < 44; n++) {
			cmd[n] = args[n];
		}
		error = pdx_hot_change(cmd, 44);
	} else if (length != 4 || strncmp(args, "LIST", 4)) {
		error = EINVAL;
	}
	if (error) {
		return snprintf(out, cap, "ERR HOTCDH errno=%d\n", error);
	}
	out[0] = 'O'; out[1] = 'K'; out[2] = ' ';
	return (int)(3 + pdx_hot_list(out + 3));
}
