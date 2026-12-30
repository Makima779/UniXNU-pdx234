static uint32_t
iris_count_session_dma_live_locked(void)
{
	uint32_t live = iris_dma_pool_live_count();

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		const struct iris_session *s = &g_iris.sessions[i];
		if (s->bitstream.kva != 0) live++;
		if (s->intern_slab.kva != 0) live++;
		if (s->intern_bin.kva != 0) live++;
		if (s->intern_comv.kva != 0) live++;
		if (s->intern_non_comv.kva != 0) live++;
		if (s->intern_line.kva != 0) live++;
		if (s->intern_persist.kva != 0) live++;
		if (s->intern_dpb.kva != 0) live++;
		for (uint32_t j = 0; j < IRIS_ENC_BS_POOL_COUNT; j++) {
			if (s->enc_bs[j].kva != 0) live++;
		}
		for (uint32_t j = 0; j < IRIS_RAW_POOL_MAX; j++) {
			if (s->raw[j].kva != 0) live++;
		}
	}
	return live;
}

size_t
iris_format_diag(char *buf, size_t cap)
{
	uint32_t active = 0, dma_live = 0;
	uint64_t enc_frames = 0, enc_avg_us = 0, dec_frames = 0, dec_avg_us = 0;
	uint32_t enc_max_us = 0, dec_max_us = 0, enc_sess = 0, dec_sess = 0;
	uint32_t mc0_kbps = 0, bringup_us = 0, rpmh_drops = 0, reaped = 0, cmdq_bp = 0;
	uint32_t rec = 0, rec_fail = 0, fault_code = 0;
	bool fw = false, hw = false, rpmh_act = false, uc_nc = false;
	char sfr_copy[96];
	int last_err = 0;
	int n;

	if (buf == NULL || cap == 0) {
		return 0;
	}
	sfr_copy[0] = '\0';
	iris_lock_acquire();
	fw = g_iris.fw_present;
	hw = g_iris.hw_ready;
	rpmh_act = g_iris.rpmh_active;
	uc_nc = g_iris.uc_nc_ready;
	enc_sess = g_iris.enc_sessions_opened;
	dec_sess = g_iris.dec_sessions_opened;
	enc_frames = g_iris.enc_frames_total;
	enc_avg_us = enc_frames > 0 ? (g_iris.enc_us_total / enc_frames) : 0;
	enc_max_us = g_iris.enc_us_max;
	dec_frames = g_iris.dec_frames_total;
	dec_avg_us = dec_frames > 0 ? (g_iris.dec_us_total / dec_frames) : 0;
	dec_max_us = g_iris.dec_us_max;
	last_err = g_iris.last_error;
	mc0_kbps = g_iris.mc0_bw_kbps;
	bringup_us = g_iris.bringup_us;
	rpmh_drops = g_iris.rpmh_drops;
	reaped = g_iris.reap_count;
	cmdq_bp = g_iris.cmdq_backpressure;
	rec = g_iris.recovery_count;
	rec_fail = g_iris.recovery_fail_count;
	fault_code = g_iris.last_fault_code;
	/* Never expose firmware log bytes across clients. */
	sfr_copy[sizeof(sfr_copy) - 1u] = '\0';
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (g_iris.sessions[i].active) {
			active++;
		}
	}
	dma_live = iris_count_session_dma_live_locked();
	iris_lock_release();

	n = snprintf(buf, cap,
	    "fw=%u hw=%u active=%u enc_sess=%u enc_frames=%llu enc_avg_us=%llu enc_max_us=%u dec_sess=%u dec_frames=%llu last_err=%d dec_avg_us=%llu dec_max_us=%u rpmh_active=%u dma_live=%u mc0_kbps=%u bringup_us=%u rpmh_drops=%u reaped=%u cmdq_bp=%u uc_nc=%u rec=%u rec_fail=%u fault_code=0x%x sfr=%s",
	    fw ? 1u : 0u, hw ? 1u : 0u, active, enc_sess,
	    (unsigned long long)enc_frames, (unsigned long long)enc_avg_us, enc_max_us,
	    dec_sess, (unsigned long long)dec_frames, last_err,
	    (unsigned long long)dec_avg_us, dec_max_us, rpmh_act ? 1u : 0u, dma_live,
	    mc0_kbps, bringup_us, rpmh_drops, reaped, cmdq_bp,
	    uc_nc ? 1u : 0u, rec, rec_fail, fault_code,
	    sfr_copy[0] != '\0' ? sfr_copy : "none");
	if (n < 0) {
		buf[0] = '\0';
		return 0;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

size_t
iris_format_stats(char *buf, size_t cap)
{
	uint32_t active = 0, dma_live = 0;
	uint32_t enc_sess = 0, dec_sess = 0, p010_sess = 0;
	uint64_t enc_frames = 0, dec_frames = 0, p010_enc = 0, p010_dec = 0;
	uint32_t faults = 0, hangs = 0, timeouts = 0, oob_drops = 0, corrupt_frames = 0;
	uint32_t smmu_tables = 0, smmu_l3_batches = 0, smmu_tlb_syncs = 0, smmu_tlb_fails = 0;
	uint64_t smmu_pages_mapped = 0, dma_pool_hits = 0;
	uint32_t mc0_kbps = 0, cmdq_bp = 0, msgq_drops = 0, reaped = 0;
	uint32_t rec = 0, rec_fail = 0;
	bool fw = false, hw = false, rpmh_act = false, uc_nc = false;
	int last_err = 0;
	int n;

	if (buf == NULL || cap == 0) {
		return 0;
	}
	iris_lock_acquire();
	fw = g_iris.fw_present;
	hw = g_iris.hw_ready;
	rpmh_act = g_iris.rpmh_active;
	uc_nc = g_iris.uc_nc_ready;
	enc_sess = g_iris.enc_sessions_opened;
	dec_sess = g_iris.dec_sessions_opened;
	p010_sess = g_iris.p010_sessions_opened;
	enc_frames = g_iris.enc_frames_total;
	dec_frames = g_iris.dec_frames_total;
	p010_enc = g_iris.p010_enc_frames_total;
	p010_dec = g_iris.p010_dec_frames_total;
	faults = g_iris.fault_count;
	hangs = g_iris.hang_count;
	timeouts = g_iris.timeout_count;
	oob_drops = g_iris.oob_drop_count;
	corrupt_frames = g_iris.corrupt_frame_count;
	rec = g_iris.recovery_count;
	rec_fail = g_iris.recovery_fail_count;
	smmu_tables = g_iris.table_count;
	smmu_l3_batches = g_iris.smmu_l3_batches;
	smmu_pages_mapped = g_iris.smmu_pages_mapped;
	smmu_tlb_syncs = g_iris.smmu_tlb_syncs;
	smmu_tlb_fails = g_iris.smmu_tlb_fails;
	dma_pool_hits = g_iris.dma_pool_hits;
	mc0_kbps = g_iris.mc0_bw_kbps;
	cmdq_bp = g_iris.cmdq_backpressure;
	msgq_drops = g_iris.msgq_drops;
	reaped = g_iris.reap_count;
	last_err = g_iris.last_error;
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (g_iris.sessions[i].active) {
			active++;
		}
	}
	dma_live = iris_count_session_dma_live_locked();
	iris_lock_release();

	n = snprintf(buf, cap,
	    "fw=%u hw=%u active=%u enc_sess=%u dec_sess=%u p010_sess=%u enc_frames=%llu dec_frames=%llu p010_enc=%llu p010_dec=%llu faults=%u hangs=%u timeouts=%u oob_drops=%u corrupt_frames=%u smmu_tables=%u smmu_l3_batches=%u smmu_pages_mapped=%llu smmu_tlb_syncs=%u smmu_tlb_fails=%u dma_live=%u rpmh_active=%u mc0_kbps=%u cmdq_bp=%u msgq_drops=%u reaped=%u last_err=%d dma_pool_hits=%llu uc_nc=%u rec=%u rec_fail=%u",
	    fw ? 1u : 0u, hw ? 1u : 0u, active, enc_sess, dec_sess, p010_sess,
	    (unsigned long long)enc_frames, (unsigned long long)dec_frames,
	    (unsigned long long)p010_enc, (unsigned long long)p010_dec,
	    faults, hangs, timeouts, oob_drops, corrupt_frames,
	    smmu_tables, smmu_l3_batches, (unsigned long long)smmu_pages_mapped,
	    smmu_tlb_syncs, smmu_tlb_fails, dma_live, rpmh_act ? 1u : 0u,
	    mc0_kbps, cmdq_bp, msgq_drops, reaped, last_err,
	    (unsigned long long)dma_pool_hits, uc_nc ? 1u : 0u, rec, rec_fail);
	if (n < 0) {
		buf[0] = '\0';
		return 0;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}
