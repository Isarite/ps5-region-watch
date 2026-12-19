/* SPDX-License-Identifier: MIT */
/* Read-only anchor/context scan of the SceDiscPlayer region sites.
 *
 * PS5 13.60 Blu-ray region compatibility utility. No writes.
 *
 * Safety contract:
 *   - read-only: sysctl(KERN_PROC_PROC/VMMAP), page-table walk +
 *     kernel_copyout reads via rp_mem_read()
 *   - never calls kernel_copyin, kernel_set*, mdbg_*, kernel_proc_copy*,
 *     ptrace, or any ucred/capability helper
 *   - no registry/disc/drive/AACS access, no network access
 */
#include "shim_common.h"

static void
scan_anchor_at_cluster(rp_log_t *log, pid_t pid, const sh_range_t *ranges,
                       size_t first, size_t last, const char *label,
                       const uint8_t *anchor, size_t alen, size_t patch_off,
                       const uint8_t *orig, size_t olen,
                       const uint8_t *patch, sh_scan_result_t *res) {
  char old_hex[64];
  char new_hex[64];
  uint8_t at_site[8];

  memset(&at_site, 0, sizeof(at_site));
  if(sh_scan_cluster(log, pid, ranges, first, last, anchor, alen, res)) {
    rp_logf(log, "%s_scan status=read_error\n", label);
    return;
  }
  rp_logf(log, "%s_scan anchor_len=%zu count=%zu\n",
          label, alen, res->total);
  for(size_t h = 0; h < res->total && h < SH_MAX_HITS; h++) {
    rp_logf(log, "%s_hit n=%zu anchor_va=0x%llx patch_off=0x%zx\n",
            label, h, (unsigned long long)res->hits[h], patch_off);
  }
  if(res->total != 1) {
    return;
  }
  {
    uint64_t site_va = res->hits[0] + patch_off;

    rp_hex(orig, olen, olen, old_hex, sizeof(old_hex));
    rp_hex(patch, olen, olen, new_hex, sizeof(new_hex));
    rp_logf(log, "%s_site va=0x%llx old_expected=%s patch_expected=%s\n",
            label, (unsigned long long)site_va, old_hex, new_hex);
    if(rp_mem_read(pid, (uintptr_t)site_va, at_site, olen)) {
      rp_logf(log, "%s_site_read status=failed errno=%d\n", label, errno);
      return;
    }
    rp_hex(at_site, olen, olen, old_hex, sizeof(old_hex));
    if(!memcmp(at_site, orig, olen)) {
      rp_logf(log, "%s_site_bytes=%s state=unpatched\n", label, old_hex);
    } else if(!memcmp(at_site, patch, olen)) {
      rp_logf(log, "%s_site_bytes=%s state=already_patched\n", label, old_hex);
    } else {
      rp_logf(log, "%s_site_bytes=%s state=unexpected\n", label, old_hex);
    }
  }
}

static void
log_ctx_diagnostics(rp_log_t *log, pid_t pid) {
  uint32_t region = 0;
  uint32_t bdmask = 0;
  uint8_t once = 0xa5;
  char hex[16];

  if(rp_mem_read(pid, (uintptr_t)SH_CTX_REGION_VA, &region, sizeof(region))) {
    rp_logf(log, "ctx_region va=0x%llx status=read_failed errno=%d\n",
            (unsigned long long)SH_CTX_REGION_VA, errno);
  } else {
    rp_logf(log, "ctx_region va=0x%llx value=%u hex=0x%08x\n",
            (unsigned long long)SH_CTX_REGION_VA, (unsigned)region,
            (unsigned)region);
  }
  if(rp_mem_read(pid, (uintptr_t)SH_CTX_BDMASK_VA, &bdmask, sizeof(bdmask))) {
    rp_logf(log, "ctx_bdmask va=0x%llx status=read_failed errno=%d\n",
            (unsigned long long)SH_CTX_BDMASK_VA, errno);
  } else {
    rp_logf(log, "ctx_bdmask va=0x%llx value=%u (1=A,2=B,4=C)\n",
            (unsigned long long)SH_CTX_BDMASK_VA, (unsigned)bdmask);
  }
  if(rp_mem_read(pid, (uintptr_t)SH_CTX_ONCE_VA, &once, sizeof(once))) {
    rp_logf(log, "ctx_once va=0x%llx status=read_failed errno=%d\n",
            (unsigned long long)SH_CTX_ONCE_VA, errno);
  } else {
    snprintf(hex, sizeof(hex), "%02x", (unsigned)once);
    rp_logf(log, "ctx_once va=0x%llx hex=%s\n",
            (unsigned long long)SH_CTX_ONCE_VA, hex);
  }
}

static void
scan_c3(rp_log_t *log, pid_t pid, const sh_range_t *ranges, size_t nr) {
  uint32_t handle = 0;
  intptr_t mapbase = 0;
  size_t ridx = nr;
  uint64_t scan_end;
  sh_scan_result_t res;
  char hex[64];

  errno = 0;
  if(kernel_dynlib_handle(pid, "libSceRegMgr.sprx", &handle)) {
    rp_logf(log, "c3_module status=handle_failed errno=%d\n", errno);
    return;
  }
  mapbase = kernel_dynlib_mapbase_addr(pid, handle);
  rp_logf(log, "c3_module handle=0x%x mapbase=0x%llx\n",
          (unsigned)handle, (unsigned long long)mapbase);
  if(mapbase <= 0) {
    rp_logf(log, "c3_module status=bad_mapbase\n");
    return;
  }
  for(size_t i = 0; i < nr; i++) {
    if((uint64_t)mapbase >= ranges[i].start &&
       (uint64_t)mapbase < ranges[i].end) {
      ridx = i;
      break;
    }
  }
  if(ridx == nr) {
    rp_logf(log, "c3_module status=mapbase_not_in_vmmap\n");
    return;
  }
  scan_end = (uint64_t)mapbase + SH_MAX_MODULE_SCAN;
  if(scan_end > ranges[ridx].end) {
    scan_end = ranges[ridx].end;
  }
  if(sh_scan_flat(log, pid, (uint64_t)mapbase, scan_end, sh_c3_anchor,
                  sizeof(sh_c3_anchor), &res)) {
    rp_logf(log, "c3_scan status=read_error\n");
    return;
  }
  rp_logf(log, "c3_scan anchor_len=%zu count=%zu range=0x%llx-0x%llx\n",
          sizeof(sh_c3_anchor), res.total, (unsigned long long)mapbase,
          (unsigned long long)scan_end);
  if(res.total != 1) {
    return;
  }
  {
    uint64_t anchor_va = res.hits[0];
    uint64_t imm_va = anchor_va + SH_C3_IMM_OFF;
    uint64_t call_va = anchor_va + SH_C3_CALL_OFF;
    uint8_t imm[4];
    uint8_t call[5];

    rp_logf(log,
            "c3_site anchor_va=0x%llx imm_va=0x%llx call_va=0x%llx\n",
            (unsigned long long)anchor_va, (unsigned long long)imm_va,
            (unsigned long long)call_va);
    if(rp_mem_read(pid, (uintptr_t)imm_va, imm, sizeof(imm)) ||
       rp_mem_read(pid, (uintptr_t)call_va, call, sizeof(call))) {
      rp_logf(log, "c3_site_read status=failed errno=%d\n", errno);
      return;
    }
    rp_hex(imm, sizeof(imm), sizeof(imm), hex, sizeof(hex));
    rp_logf(log, "c3_imm_bytes=%s (orig=00000000 patch=02000000)\n", hex);
    rp_hex(call, sizeof(call), sizeof(call), hex, sizeof(hex));
    rp_logf(log, "c3_call_bytes=%s (orig=e86d1d0000 patch=31c0909090)\n", hex);
  }
}

int
main(void) {
  rp_log_t log;
  sh_target_t targets[SH_MAX_TARGETS];
  sh_range_t *ranges = NULL;
  size_t nr = 0;
  size_t ntargets;
  size_t first = 0;
  size_t last = 0;
  uint64_t cstart = 0;
  uint64_t cend = 0;
  sh_scan_result_t res1;
  sh_scan_result_t res2;
  int status_abort = 0;

  memset(targets, 0, sizeof(targets));
  memset(&res1, 0, sizeof(res1));
  memset(&res2, 0, sizeof(res2));
  if(rp_open_report(&log, "shim_scan", "app")) {
    return 1;
  }
  rp_logf(&log,
          "shim_scan_start version=shim_scan_v1 pid=%d fw_hex=0x%08x "
          "mode=read_only report_cap_bytes=%u\n",
          (int)getpid(), (unsigned)kernel_get_fw_version(),
          RP_MAX_REPORT_BYTES);

  ntargets = sh_find_targets(&log, "SceDiscPlayer", targets, SH_MAX_TARGETS);
  if(ntargets != 1) {
    rp_logf(&log, "status=abort reason=target_count_%zu\n", ntargets);
    status_abort = 1;
  }
  if(!status_abort) {
    pid_t pid = targets[0].pid;

    if(!(ranges = calloc(SH_MAX_RANGES, sizeof(*ranges)))) {
      rp_logf(&log, "status=abort reason=calloc_failed\n");
      status_abort = 1;
    } else if(sh_vmmap_load(&log, pid, ranges, SH_MAX_RANGES, &nr)) {
      rp_logf(&log, "status=abort reason=vmmap_failed\n");
      status_abort = 1;
    } else if(sh_find_cluster(ranges, nr, SH_MAIN_BASE, &first, &last,
                              &cstart, &cend)) {
      rp_logf(&log, "status=abort reason=main_cluster_not_found\n");
      status_abort = 1;
    } else {
      rp_logf(&log,
              "main_cluster pid=%d start=0x%llx end=0x%llx span=0x%llx "
              "ranges=%zu\n",
              (int)pid, (unsigned long long)cstart,
              (unsigned long long)cend, (unsigned long long)(cend - cstart),
              last - first + 1);
      scan_anchor_at_cluster(&log, pid, ranges, first, last, "c1",
                             sh_c1_anchor, sizeof(sh_c1_anchor),
                             SH_C1_PATCH_OFF, sh_c1_orig, SH_C1_ORIG_SIZE,
                             sh_c1_patch, &res1);
      scan_anchor_at_cluster(&log, pid, ranges, first, last, "c2",
                             sh_c2_anchor, sizeof(sh_c2_anchor),
                             SH_C2_PATCH_OFF, sh_c2_orig, SH_C2_ORIG_SIZE,
                             sh_c2_patch, &res2);
      if(res1.read_error || res2.read_error) {
        rp_logf(&log, "status=abort reason=anchor_scan_read_error\n");
        status_abort = 1;
      } else if(res1.total != 1 || res2.total != 1) {
        rp_logf(&log, "status=abort reason=anchor_not_unique c1=%zu c2=%zu\n",
                res1.total, res2.total);
        status_abort = 1;
      } else {
        uint64_t c1_rva = (res1.hits[0] + SH_C1_PATCH_OFF) - cstart;
        uint64_t c2_rva = (res2.hits[0] + SH_C2_PATCH_OFF) - cstart;

        rp_logf(&log, "c1_patch_rva=0x%llx c2_patch_rva=0x%llx\n",
                (unsigned long long)c1_rva, (unsigned long long)c2_rva);
        if(c1_rva != 0x8a00cull || c2_rva != 0x71fcull) {
          rp_logf(&log, "status=abort reason=rva_mismatch\n");
          status_abort = 1;
        }
      }
      log_ctx_diagnostics(&log, pid);
      scan_c3(&log, pid, ranges, nr);
    }
  }
  if(!status_abort) {
    rp_logf(&log, "status=ok go=ready_for_apply\n");
  }
  rp_logf(&log, "shim_scan_end report_bytes_before_close=%zu truncated=%d\n",
          log.bytes, log.truncated);
  free(ranges);
  rp_close_log(&log);
  if(rp_publish_latest(&log, "shim_scan")) {
    klog_printf("shim_scan: failed to publish latest copy\n");
  }
  return status_abort ? 2 : 0;
}
