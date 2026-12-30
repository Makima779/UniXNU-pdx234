	/* PDX234 mode 3. Follow fuxi library-first bindfs order and fail closed. */
	{
		static const char lib[] = "/private/var/ngpu/bluetooth-lib", lp[] = "/usr/lib";
		static const char bin[] = "/private/var/ngpu/bluetooth-bin", bp[] = "/usr/sbin";
		static volatile int ls, le, bs, be;
		extern void pdx_bt_runtime(int, int, int, int);
		native_gpu_addon_mount(p, scratch, 0x600, lib, sizeof(lib), lp, sizeof(lp),
		    "/usr/lib/dyld", "/usr/lib/QcaBTType0.dylib", &ls, &le);
		if (ls == 5 && !le) {
			native_gpu_addon_mount(p, scratch, 0x600, bin, sizeof(bin), bp, sizeof(bp),
			    "/usr/sbin/notifyd", "/usr/sbin/QcaBluetooth.runtime", &bs, &be);
		}
		pdx_bt_runtime(ls, le, bs, be);
	}
