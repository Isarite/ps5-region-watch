/* SPDX-License-Identifier: MIT */
/* Read-only dump of player region/disc state fields.
 *
 * PS5 13.60 Blu-ray region compatibility utility. Diagnoses the active
 * PSR20 source fields during playback.
 *
 * Safety contract: read-only sysctl + page-table walk/kernel_copyout reads
 * via rp_mem_read(); no writes, no kernel_copyin/set*, no mdbg/ptrace, no
 * registry/disc/drive/AACS access.
 */
#include "shim_common.h"

#define SS_DRIVE_OBJ   0x5045c0ull
#define SS_PLAYER_OBJ  0x504c98ull

static void
ss_u8(rp_log_t *log, pid_t pid, uint64_t va, const char *name) {
  uint8_t v = 0xa5;

  if(rp_mem_read(pid, (uintptr_t)va, &v, sizeof(v))) {
    rp_logf(log, "%s va=0x%llx status=read_failed errno=%d\n", name,
            (unsigned long long)va, errno);
  } else {
    rp_logf(log, "%s va=0x%llx value=%u hex=0x%02x\n", name,
            (unsigned long long)va, (unsigned)v, (unsigned)v);
  }
}

static void
ss_u32(rp_log_t *log, pid_t pid, uint64_t va, const char *name) {
  uint32_t v = 0xa5a5a5a5u;

  if(rp_mem_read(pid, (uintptr_t)va, &v, sizeof(v))) {
    rp_logf(log, "%s va=0x%llx status=read_failed errno=%d\n", name,
            (unsigned long long)va, errno);
  } else {
    rp_logf(log, "%s va=0x%llx value=%u hex=0x%08x\n", name,
            (unsigned long long)va, (unsigned)v, (unsigned)v);
  }
}

int
main(void) {
  rp_log_t log;
  sh_target_t targets[SH_MAX_TARGETS];
  size_t ntargets;

  memset(targets, 0, sizeof(targets));
  if(rp_open_report(&log, "shim_state", "app")) {
    return 1;
  }
  rp_logf(&log,
          "shim_state_start version=shim_state_v1 pid=%d fw_hex=0x%08x "
          "mode=read_only report_cap_bytes=%u\n",
          (int)getpid(), (unsigned)kernel_get_fw_version(),
          RP_MAX_REPORT_BYTES);
  ntargets = sh_find_targets(&log, "SceDiscPlayer", targets, SH_MAX_TARGETS);
  if(ntargets != 1) {
    rp_logf(&log, "status=abort reason=target_count_%zu\n", ntargets);
  } else {
    pid_t pid = targets[0].pid;

    /* Drive/auto-mounter object (0x402b70 singleton). */
    ss_u8(&log, pid, SS_DRIVE_OBJ + 0x6c8, "drive_flag_6c8");
    ss_u8(&log, pid, SS_DRIVE_OBJ + 0x6c9, "drive_byte_6c9");
    ss_u32(&log, pid, SS_DRIVE_OBJ + 0x6c4, "drive_u32_6c4");
    ss_u32(&log, pid, SS_DRIVE_OBJ + 0x690, "drive_idx_690");

    /* Main player object (0x504c98, passed to 0x406fb0 startup_param builder). */
    ss_u8(&log, pid, SS_PLAYER_OBJ + 0x285, "player_errflag_285");
    ss_u32(&log, pid, SS_PLAYER_OBJ + 0x288, "player_errcode_288");
    ss_u32(&log, pid, SS_PLAYER_OBJ + 0x19c, "player_bd_region_settings_19c");
    ss_u32(&log, pid, SS_PLAYER_OBJ + 0x690, "player_idx_690");
    ss_u32(&log, pid, SS_PLAYER_OBJ + 0x7918, "player_num_region_changes_7918");
    ss_u8(&log, pid, SS_PLAYER_OBJ + 0x791c, "player_m_dvd_region_code_791c");
    ss_u8(&log, pid, SS_PLAYER_OBJ + 0x791d, "player_dvd_region_mask_791d");
    ss_u32(&log, pid, SS_PLAYER_OBJ + 0x7920, "player_bdp_region_7920");
    ss_u32(&log, pid, SS_PLAYER_OBJ + 0x20, "player_settings_20");

    /* Region context singleton + settings subobject area. */
    ss_u32(&log, pid, SH_CTX_REGION_VA, "ctx_region");
    ss_u32(&log, pid, SH_CTX_BDMASK_VA, "ctx_bdmask");
    ss_u8(&log, pid, SH_CTX_ONCE_VA, "ctx_once");

    rp_logf(&log, "status=ok\n");
  }
  rp_logf(&log, "shim_state_end report_bytes_before_close=%zu truncated=%d\n",
          log.bytes, log.truncated);
  rp_close_log(&log);
  if(rp_publish_latest(&log, "shim_state")) {
    klog_printf("shim_state: failed to publish latest copy\n");
  }
  return 0;
}
