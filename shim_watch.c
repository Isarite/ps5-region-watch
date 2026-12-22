/* SPDX-License-Identifier: MIT */
/* Region watch - resident Blu-ray region compatibility watcher.
 *
 * Waits for SceDiscPlayer processes, scans the 13.60 region mapping
 * branches, applies the configured PSR20 target masks, verifies read-back,
 * and stays resident for the session (or exits after a patch in one-shot
 * builds).
 *
 * Safety contract:
 *   - unique-anchor + RVA gates before any write
 *   - single-site kernel_copyin writes via sh_mem_write to the DMAP alias
 *     of verified SceDiscPlayer branch immediates
 *   - read-back must match the target bytes; mismatch reverts and aborts
 *   - never calls kernel_set*, mdbg_*, kernel_proc_copy*, ptrace, or any
 *     ucred/capability helper; no registry/disc/drive/AACS access
 */
#include "shim_common.h"

#include <ctype.h>

#if defined(SHIM_RESIDENT)
#define SW_TIMEOUT_MS 0u
#define SW_HEARTBEAT_MS 1800000ull
#else
#define SW_TIMEOUT_MS 600000u
#define SW_HEARTBEAT_MS 30000ull
#endif
#define SW_POLL_MS    20u
#define SW_MAX_SEEN   64u

#if defined(SHIM_REGION_CONFIG)
#if defined(SHIM_RESIDENT)
#define SW_TOOL        "shim_region_watch_resident"
#else
#define SW_TOOL        "shim_region_watch"
#endif
#define SW_CANDIDATE   "REGION"
#elif defined(SHIM_CANDIDATE_C4)
#if defined(SHIM_RESIDENT)
#define SW_TOOL        "shim_watch_c4_resident"
#else
#define SW_TOOL        "shim_watch_c4"
#endif
#define SW_CANDIDATE   "C4"
#define SW_PATCH_OFF   0x06u
#define SW_ANCHOR_RVA  0xfe02ull
#define SW_SITE_RVA    0xfe08ull
#define SW_PATCHED_ANCHOR_EXPECT 2u
static const uint8_t sw_anchor[10] = {
  0xc7, 0x83, 0x7c, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00
};
static const uint8_t sw_patched_anchor[10] = {
  0xc7, 0x83, 0x7c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
};
static const uint8_t sw_orig[1]  = {0x02};
static const uint8_t sw_patch[1] = {0x01};
#define SW_BYTES ((size_t)sizeof(sw_orig))
#else
#define SW_TOOL        "shim_watch"
#define SW_CANDIDATE   "C1"
#define SW_PATCH_OFF   SH_C1_PATCH_OFF
#define SW_ANCHOR_RVA  0x8a000ull
#define SW_SITE_RVA    0x8a00cull
#define SW_PATCHED_ANCHOR_EXPECT 1u
static const uint8_t sw_anchor[36] = {
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x04, 0x00, 0x00, 0x00
};
static const uint8_t sw_patched_anchor[36] = {
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x04, 0x00, 0x00, 0x00
};
static const uint8_t sw_orig[4]  = {0x02, 0x00, 0x00, 0x00};
static const uint8_t sw_patch[4] = {0x01, 0x00, 0x00, 0x00};
#define SW_BYTES ((size_t)sizeof(sw_orig))
#endif

typedef struct {
  pid_t pid;
  int state; /* 1=seen, 2=skipped(already_patched) */
} sw_seen_t;

static int sw_debug = 0;

#if defined(SHIM_REGION_CONFIG)
typedef struct {
  char letter;
  uint64_t anchor_rva;
  uint64_t site_rva;
  uint32_t orig_value;
  uint8_t anchor[10];
} sw_region_branch_t;

static const sw_region_branch_t sw_region_branches[3] = {
  {'A', 0xfdc6ull, 0xfdccull, 1u,
   {0xc7, 0x83, 0x7c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}},
  {'B', 0xfe02ull, 0xfe08ull, 2u,
   {0xc7, 0x83, 0x7c, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}},
  {'C', 0xff25ull, 0xff2bull, 4u,
   {0xc7, 0x83, 0x7c, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00}},
};
#define SW_CFG_PATH "/data/region-study/shim_watch.conf"
/* Defaults present all Blu-ray regions: A/B/C -> mask 7. */
static uint32_t sw_region_target[3] = {7u, 7u, 7u};

/* DVD TestKit-spoof guard (Byepervisor/Relapse entry sets target_id 0x82):
 * SceDiscPlayer RVA 0x70c3 call 0x45c510. */
static const uint8_t sw_dvd_anchor[16] = {
  0xe8, 0x48, 0x54, 0x05, 0x00, 0x8b, 0x4b, 0x04,
  0x85, 0xc0, 0x74, 0x0e, 0x83, 0xf9, 0x01, 0x74
};
#define SW_DVD_ANCHOR_RVA 0x70c3ull
#define SW_DVD_SITE_RVA   0x70c3ull
static const uint8_t sw_dvd_orig[5]  = {0xe8, 0x48, 0x54, 0x05, 0x00};
static const uint8_t sw_dvd_patch[5] = {0x31, 0xc0, 0x90, 0x90, 0x90};
static int sw_dvd_unlock = 1;
static int sw_dry_run = 0;

static char *
sw_trim(char *s) {
  char *e;

  while(*s && isspace((unsigned char)*s)) {
    s++;
  }
  e = s + strlen(s);
  while(e > s && isspace((unsigned char)e[-1])) {
    e--;
  }
  *e = '\0';
  return s;
}

static int
sw_eq_ci(const char *a, const char *b) {
  while(*a && *b) {
    if(tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
      return 0;
    }
    a++;
    b++;
  }
  return tolower((unsigned char)*a) == tolower((unsigned char)*b);
}

static int
sw_load_region_config(rp_log_t *log) {
  FILE *fp = fopen(SW_CFG_PATH, "r");
  char line[256];
  unsigned seen = 0;

  if(!fp) {
    if(errno == ENOENT) {
      rp_logf(log,
              "config path=%s source=defaults A=%u B=%u C=%u "
              "dvd_unlock=%d dry_run=%d log_level=%s\n",
              SW_CFG_PATH, (unsigned)sw_region_target[0],
              (unsigned)sw_region_target[1],
              (unsigned)sw_region_target[2], sw_dvd_unlock, sw_dry_run,
              "info");
      return 0;
    }
    rp_logf(log, "config path=%s source=error errno=%d\n", SW_CFG_PATH,
            errno);
    return -1;
  }
  while(fgets(line, sizeof(line), fp)) {
    char *p = line;
    char *hash = strchr(p, '#');
    char *eq;
    char *end = NULL;
    unsigned long val;

    if(hash) {
      *hash = '\0';
    }
    p = sw_trim(p);
    if(!*p) {
      continue;
    }
    eq = strchr(p, '=');
    if(!eq) {
      rp_logf(log, "config status=bad_line line=%s\n", p);
      fclose(fp);
      return -1;
    }
    *eq = '\0';
    p = sw_trim(p);
    eq = sw_trim(eq + 1);
    if(sw_eq_ci(p, "LOG_LEVEL")) {
      if(sw_eq_ci(eq, "info")) {
        sw_debug = 0;
      } else if(sw_eq_ci(eq, "debug")) {
        sw_debug = 1;
      } else {
        rp_logf(log, "config status=bad_log_level value=%s\n", eq);
        fclose(fp);
        return -1;
      }
      continue;
    }
    if(sw_eq_ci(p, "DEBUG")) {
      errno = 0;
      val = strtoul(eq, &end, 0);
      if(errno || end == eq || (end && *sw_trim(end)) || val > 1ul) {
        rp_logf(log, "config status=bad_value key=DEBUG value=%s\n", eq);
        fclose(fp);
        return -1;
      }
      sw_debug = val ? 1 : 0;
      continue;
    }
    if(sw_eq_ci(p, "DVD_UNLOCK") || sw_eq_ci(p, "DVD_TESTKIT_BYPASS")) {
      errno = 0;
      val = strtoul(eq, &end, 0);
      if(errno || end == eq || (end && *sw_trim(end)) || val > 1ul) {
        rp_logf(log, "config status=bad_value key=%s value=%s\n", p, eq);
        fclose(fp);
        return -1;
      }
      sw_dvd_unlock = val ? 1 : 0;
      continue;
    }
    if(sw_eq_ci(p, "DRY_RUN")) {
      errno = 0;
      val = strtoul(eq, &end, 0);
      if(errno || end == eq || (end && *sw_trim(end)) || val > 1ul) {
        rp_logf(log, "config status=bad_value key=%s value=%s\n", p, eq);
        fclose(fp);
        return -1;
      }
      sw_dry_run = val ? 1 : 0;
      continue;
    }
    if(strlen(p) != 1) {
      rp_logf(log, "config status=bad_key key=%s\n", p);
      fclose(fp);
      return -1;
    }
    {
      char key = (char)toupper((unsigned char)p[0]);

      errno = 0;
      val = strtoul(eq, &end, 0);
      if(errno || end == eq || (end && *sw_trim(end))) {
        rp_logf(log, "config status=bad_value key=%c value=%s\n", key, eq);
        fclose(fp);
        return -1;
      }
      if(val < 1ul || val > 7ul) {
        rp_logf(log, "config status=out_of_range key=%c value=%lu\n",
                key, val);
        fclose(fp);
        return -1;
      }
      if(key == 'A') {
        sw_region_target[0] = (uint32_t)val;
        seen |= 1u;
      } else if(key == 'B') {
        sw_region_target[1] = (uint32_t)val;
        seen |= 2u;
      } else if(key == 'C') {
        sw_region_target[2] = (uint32_t)val;
        seen |= 4u;
      } else {
        rp_logf(log, "config status=unknown_key key=%c\n", key);
        fclose(fp);
        return -1;
      }
    }
  }
  fclose(fp);
  rp_logf(log,
          "config path=%s source=file keys_mask=0x%x A=%u B=%u C=%u "
          "dvd_unlock=%d dry_run=%d log_level=%s\n",
          SW_CFG_PATH, seen, (unsigned)sw_region_target[0],
          (unsigned)sw_region_target[1], (unsigned)sw_region_target[2],
          sw_dvd_unlock, sw_dry_run, sw_debug ? "debug" : "info");
  return 0;
}
#endif

static uint64_t
sw_now_ms(void) {
  struct timespec ts;

  if(clock_gettime(CLOCK_MONOTONIC, &ts)) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static size_t
sw_find_targets(pid_t *pids, char comms[][COMMLEN + 2], size_t max_targets) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t buf_size = 0;
  void *buf = NULL;
  size_t found = 0;

  errno = 0;
  if(sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0) {
    return 0;
  }
  if(buf_size == 0 || buf_size > (8u * 1024u * 1024u)) {
    return 0;
  }
  if(!(buf = malloc(buf_size))) {
    return 0;
  }
  errno = 0;
  if(sysctl(mib, 4, buf, &buf_size, NULL, 0) != 0) {
    free(buf);
    return 0;
  }
  for(size_t off = 0; off + sizeof(int) <= buf_size;) {
    const struct kinfo_proc *kp =
      (const struct kinfo_proc*)((const char*)buf + off);
    struct kinfo_proc k;
    char comm[COMMLEN + 2];
    int structsize = kp->ki_structsize;
    size_t copy_len;

    if(structsize <= 0 || (size_t)structsize > buf_size - off) {
      break;
    }
    memset(&k, 0, sizeof(k));
    copy_len = (size_t)structsize < sizeof(k) ? (size_t)structsize : sizeof(k);
    memcpy(&k, kp, copy_len);
    off += (size_t)structsize;
    sh_clean_comm(k.ki_comm, comm, sizeof(comm));
    if(k.ki_pid > 0 && strstr(comm, "SceDiscPlayer") && found < max_targets) {
      pids[found] = k.ki_pid;
      snprintf(comms[found], COMMLEN + 2, "%s", comm);
      found++;
    }
  }
  free(buf);
  return found;
}

static int
sw_vmmap_load(pid_t pid, sh_range_t *ranges, size_t max_ranges,
              size_t *nr_out) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, (int)pid};
  size_t vsz = 0;
  uint8_t *vm = NULL;
  size_t nr = 0;

  *nr_out = 0;
  errno = 0;
  if(sysctl(mib, 4, NULL, &vsz, NULL, 0) != 0) {
    return -1;
  }
  if(vsz == 0 || vsz > (16u * 1024u * 1024u)) {
    return -1;
  }
  if(!(vm = malloc(vsz))) {
    return -1;
  }
  errno = 0;
  if(sysctl(mib, 4, vm, &vsz, NULL, 0) != 0) {
    free(vm);
    return -1;
  }
  for(uint8_t *p = vm; p < vm + vsz && nr < max_ranges;) {
    const struct kinfo_vmentry *ve = (const struct kinfo_vmentry*)p;
    int ss = ve->kve_structsize;

    if(ss <= 0 || (size_t)(vm + vsz - p) < (size_t)ss) {
      break;
    }
    p += ss;
    if(ve->kve_end <= ve->kve_start) {
      continue;
    }
    ranges[nr].start = ve->kve_start;
    ranges[nr].end = ve->kve_end;
    ranges[nr].prot = ve->kve_protection;
    ranges[nr].type = ve->kve_type;
    nr++;
  }
  free(vm);
  *nr_out = nr;
  return 0;
}

static int
sw_scan_range(pid_t pid, uint64_t start, uint64_t end, const uint8_t *pat,
              size_t plen, sh_scan_result_t *res) {
  uint8_t *buf = NULL;
  size_t carry = 0;
  uint64_t a = start;

  memset(res, 0, sizeof(*res));
  if(end <= start || plen == 0 || plen > SH_SCAN_CHUNK) {
    return 0;
  }
  if(!(buf = malloc(SH_SCAN_CHUNK + plen))) {
    res->read_error = 1;
    return -1;
  }
  while(a < end) {
    size_t chunk = (size_t)(end - a);
    size_t got;
    uint64_t base_va;

    if(chunk > SH_SCAN_CHUNK) {
      chunk = SH_SCAN_CHUNK;
    }
    if(rp_mem_read(pid, (uintptr_t)a, buf + carry, chunk)) {
      free(buf);
      res->read_error = 1;
      return -1;
    }
    got = carry + chunk;
    base_va = a - carry;
    for(size_t i = 0; i + plen <= got; i++) {
      if(!memcmp(buf + i, pat, plen)) {
        if(res->total < SH_MAX_HITS) {
          res->hits[res->total] = base_va + i;
        }
        res->total++;
      }
    }
    carry = got >= plen - 1 ? plen - 1 : got;
    memmove(buf, buf + got - carry, carry);
    a += chunk;
  }
  free(buf);
  return 0;
}

static int
sw_scan_cluster(pid_t pid, const sh_range_t *ranges, size_t first, size_t last,
                const uint8_t *pat, size_t plen, sh_scan_result_t *out) {
  memset(out, 0, sizeof(*out));
  for(size_t i = first; i <= last; i++) {
    sh_scan_result_t r;

    if(!(ranges[i].prot & (KVME_PROT_READ | KVME_PROT_EXEC))) {
      continue;
    }
    if(sw_scan_range(pid, ranges[i].start, ranges[i].end, pat, plen, &r)) {
      out->read_error = 1;
      return -1;
    }
    for(size_t h = 0; h < r.total && h < SH_MAX_HITS; h++) {
      if(out->total < SH_MAX_HITS) {
        out->hits[out->total] = r.hits[h];
      }
      out->total++;
    }
  }
  return 0;
}

/* Returns 0 = retry, 1 = patched done, 2 = already patched/skip, -1 = abort. */
#if defined(SHIM_REGION_CONFIG)
static void
sw_put_u32(uint8_t b[4], uint32_t v) {
  b[0] = (uint8_t)(v & 0xffu);
  b[1] = (uint8_t)((v >> 8) & 0xffu);
  b[2] = (uint8_t)((v >> 16) & 0xffu);
  b[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t
sw_get_u32(const uint8_t b[4]) {
  return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
         ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static void
sw_revert_branches(rp_log_t *log, pid_t pid, const uint64_t site_va[3],
                   const int patched[3]) {
  for(int i = 0; i < 3; i++) {
    uint8_t ob[4];

    if(!patched[i]) {
      continue;
    }
    sw_put_u32(ob, sw_region_branches[i].orig_value);
    if(!sh_mem_write(log, pid, site_va[i], ob, sizeof(ob))) {
      uint8_t rb[4];

      if(!rp_mem_read(pid, (uintptr_t)site_va[i], rb, sizeof(rb)) &&
         !memcmp(rb, ob, sizeof(ob))) {
        rp_logf(log, "revert letter=%c status=ok value=%u\n",
                sw_region_branches[i].letter,
                (unsigned)sw_region_branches[i].orig_value);
      } else {
        rp_logf(log, "revert letter=%c status=readback_failed\n",
                sw_region_branches[i].letter);
      }
    } else {
      rp_logf(log, "revert letter=%c status=write_failed\n",
              sw_region_branches[i].letter);
    }
  }
}

static void
sw_revert_dvd(rp_log_t *log, pid_t pid, uint64_t dvd_site_va,
              int *dvd_patched) {
  uint8_t rb[5];

  if(!*dvd_patched) {
    return;
  }
  if(!sh_mem_write(log, pid, dvd_site_va, sw_dvd_orig, sizeof(sw_dvd_orig)) &&
     !rp_mem_read(pid, (uintptr_t)dvd_site_va, rb, sizeof(rb)) &&
     !memcmp(rb, sw_dvd_orig, sizeof(sw_dvd_orig))) {
    rp_logf(log, "revert letter=DVD_TESTKIT status=ok bytes=e848540500\n");
  } else {
    rp_logf(log, "revert letter=DVD_TESTKIT status=failed\n");
  }
  *dvd_patched = 0;
}

static int
sw_attempt(rp_log_t *log, pid_t pid, const char *comm, sh_range_t *ranges) {
  size_t nr = 0;
  size_t first = 0;
  size_t last = 0;
  uint64_t cstart = 0;
  uint64_t cend = 0;
  sh_scan_result_t res[3];
  sh_scan_result_t dres;
  uint64_t site_va[3];
  uint64_t dvd_site_va = 0;
  uint8_t cur[3][4];
  uint8_t dvd_cur[5];
  int patched[3];
  int dvd_patched = 0;
  int any_anchor = 0;
  int fresh_ok = 1;

  if(sw_vmmap_load(pid, ranges, SH_MAX_RANGES, &nr)) {
    return 0;
  }
  if(sh_find_cluster(ranges, nr, SH_MAIN_BASE, &first, &last, &cstart, &cend)) {
    return 0;
  }
  if(cstart != SH_MAIN_BASE) {
    rp_logf(log,
            "status=abort reason=cluster_base_mismatch pid=%d base=0x%llx\n",
            (int)pid, (unsigned long long)cstart);
    return -1;
  }
  memset(res, 0, sizeof(res));
  memset(&dres, 0, sizeof(dres));
  memset(site_va, 0, sizeof(site_va));
  memset(patched, 0, sizeof(patched));
  for(int i = 0; i < 3; i++) {
    if(sw_scan_cluster(pid, ranges, first, last,
                       sw_region_branches[i].anchor,
                       sizeof(sw_region_branches[i].anchor), &res[i])) {
      return 0;
    }
    if(res[i].total > 0) {
      any_anchor = 1;
    }
    if(res[i].total != 1) {
      fresh_ok = 0;
      continue;
    }
    site_va[i] = res[i].hits[0] + 6u;
    if((res[i].hits[0] - cstart) != sw_region_branches[i].anchor_rva ||
       (site_va[i] - cstart) != sw_region_branches[i].site_rva) {
      rp_logf(log,
              "status=abort reason=rva_mismatch pid=%d letter=%c "
              "anchor_rva=0x%llx site_rva=0x%llx\n",
              (int)pid, sw_region_branches[i].letter,
              (unsigned long long)(res[i].hits[0] - cstart),
              (unsigned long long)(site_va[i] - cstart));
      return -1;
    }
    if(rp_mem_read(pid, (uintptr_t)site_va[i], cur[i], 4)) {
      fresh_ok = 0;
      continue;
    }
    if(sw_get_u32(cur[i]) != sw_region_branches[i].orig_value) {
      fresh_ok = 0;
    }
  }
  if(sw_dvd_unlock) {
    if(sw_scan_cluster(pid, ranges, first, last, sw_dvd_anchor,
                       sizeof(sw_dvd_anchor), &dres)) {
      return 0;
    }
    if(dres.total > 0) {
      any_anchor = 1;
    }
    if(dres.total != 1) {
      fresh_ok = 0;
    } else {
      dvd_site_va = dres.hits[0];
      if((dvd_site_va - cstart) != SW_DVD_ANCHOR_RVA) {
        rp_logf(log,
                "status=abort reason=rva_mismatch pid=%d letter=DVD_TESTKIT "
                "site_rva=0x%llx\n",
                (int)pid, (unsigned long long)(dvd_site_va - cstart));
        return -1;
      }
      if(rp_mem_read(pid, (uintptr_t)dvd_site_va, dvd_cur,
                     sizeof(dvd_cur))) {
        fresh_ok = 0;
      } else if(memcmp(dvd_cur, sw_dvd_orig, sizeof(dvd_cur))) {
        fresh_ok = 0;
      }
    }
  }
  if(!fresh_ok) {
    /* Accept a process already carrying the configured values (e.g. watcher
     * restarted while player alive), otherwise wait/abort. */
    int all_target = 1;

    for(int i = 0; i < 3; i++) {
      uint8_t prefix[6];
      uint8_t valb[4];

      site_va[i] = cstart + sw_region_branches[i].site_rva;
      if(rp_mem_read(pid, (uintptr_t)(cstart + sw_region_branches[i].anchor_rva),
                     prefix, sizeof(prefix)) ||
         memcmp(prefix, sw_region_branches[i].anchor, 6) ||
         rp_mem_read(pid, (uintptr_t)site_va[i], valb, sizeof(valb))) {
        if(!any_anchor) {
          return 0; /* still initializing */
        }
        all_target = 0;
        continue;
      }
      if(sw_get_u32(valb) != sw_region_target[i]) {
        all_target = 0;
      }
    }
    if(sw_dvd_unlock) {
      uint8_t db[16];
      uint64_t dva = cstart + SW_DVD_SITE_RVA;

      dvd_site_va = dva;
      if(rp_mem_read(pid, (uintptr_t)dva, db, sizeof(db)) ||
         memcmp(db, sw_dvd_patch, sizeof(sw_dvd_patch)) ||
         memcmp(db + 5, sw_dvd_anchor + 5, sizeof(sw_dvd_anchor) - 5)) {
        all_target = 0;
      }
    }
    if(all_target) {
      rp_logf(log,
              "target pid=%d comm=\"%s\" candidate=REGION "
              "state=already_patched continue_waiting=1\n",
              (int)pid, comm);
      return 2;
    }
    if(!any_anchor) {
      return 0;
    }
    rp_logf(log,
            "status=abort reason=anchor_not_unique_or_missing pid=%d\n",
            (int)pid);
    return -1;
  }
  {
    int npatch = 0;

    for(int i = 0; i < 3; i++) {
      uint8_t nb[4];
      uint8_t rb[4];
      int wrc;

      if(sw_region_target[i] == sw_region_branches[i].orig_value) {
        continue;
      }
      sw_put_u32(nb, sw_region_target[i]);
      rp_logf(log,
              "patching pid=%d comm=\"%s\" candidate=REGION letter=%c "
              "site_va=0x%llx old=%u new=%u dry_run=%d\n",
              (int)pid, comm, sw_region_branches[i].letter,
              (unsigned long long)site_va[i],
              (unsigned)sw_region_branches[i].orig_value,
              (unsigned)sw_region_target[i], sw_dry_run);
      npatch++;
      if(sw_dry_run) {
        continue;
      }
      wrc = sh_mem_write(log, pid, site_va[i], nb, sizeof(nb));
      patched[i] = 1;
      if(wrc) {
        rp_logf(log,
                "status=abort reason=write_failed pid=%d letter=%c wrc=%d\n",
                (int)pid, sw_region_branches[i].letter, wrc);
        sw_revert_branches(log, pid, site_va, patched);
        sw_revert_dvd(log, pid, dvd_site_va, &dvd_patched);
        return -1;
      }
      memset(rb, 0, sizeof(rb));
      if(rp_mem_read(pid, (uintptr_t)site_va[i], rb, sizeof(rb)) ||
         memcmp(rb, nb, sizeof(nb))) {
        rp_logf(log,
                "status=abort reason=readback_failed pid=%d letter=%c "
                "expected=%u\n",
                (int)pid, sw_region_branches[i].letter,
                (unsigned)sw_region_target[i]);
        sw_revert_branches(log, pid, site_va, patched);
        sw_revert_dvd(log, pid, dvd_site_va, &dvd_patched);
        return -1;
      }
    }
    if(sw_dvd_unlock) {
      uint8_t rb[16];
      int wrc;

      rp_logf(log,
              "patching pid=%d comm=\"%s\" candidate=DVD_TESTKIT "
              "site_va=0x%llx old=e848540500 new=31c0909090 dry_run=%d\n",
              (int)pid, comm, (unsigned long long)dvd_site_va, sw_dry_run);
      npatch++;
      if(!sw_dry_run) {
        wrc = sh_mem_write(log, pid, dvd_site_va, sw_dvd_patch,
                           sizeof(sw_dvd_patch));
        dvd_patched = 1;
        if(wrc) {
          rp_logf(log,
                  "status=abort reason=write_failed pid=%d "
                  "letter=DVD_TESTKIT wrc=%d\n", (int)pid, wrc);
          sw_revert_branches(log, pid, site_va, patched);
          sw_revert_dvd(log, pid, dvd_site_va, &dvd_patched);
          return -1;
        }
        memset(rb, 0, sizeof(rb));
        if(rp_mem_read(pid, (uintptr_t)dvd_site_va, rb, sizeof(rb)) ||
           memcmp(rb, sw_dvd_patch, sizeof(sw_dvd_patch)) ||
           memcmp(rb + 5, sw_dvd_anchor + 5, sizeof(sw_dvd_anchor) - 5)) {
          rp_logf(log,
                  "status=abort reason=readback_failed pid=%d "
                  "letter=DVD_TESTKIT\n", (int)pid);
          sw_revert_branches(log, pid, site_va, patched);
          sw_revert_dvd(log, pid, dvd_site_va, &dvd_patched);
          return -1;
        }
      }
    }
    if(npatch == 0) {
      rp_logf(log,
              "target pid=%d comm=\"%s\" candidate=REGION "
              "state=native_no_change continue_waiting=1\n",
              (int)pid, comm);
      return 2;
    }
    if(sw_dry_run) {
      rp_logf(log,
              "status=ok dry_run=1 would_patch=%d targets=A:%u,B:%u,C:%u "
              "dvd_unlock=%d\n",
              npatch, (unsigned)sw_region_target[0],
              (unsigned)sw_region_target[1],
              (unsigned)sw_region_target[2], sw_dvd_unlock);
      return 2;
    }
    /* Final verification of all three configured values. */
    for(int i = 0; i < 3; i++) {
      uint8_t rb[4];

      if(rp_mem_read(pid, (uintptr_t)site_va[i], rb, sizeof(rb)) ||
         sw_get_u32(rb) != sw_region_target[i]) {
        rp_logf(log,
                "status=abort reason=final_verify_failed pid=%d letter=%c\n",
                (int)pid, sw_region_branches[i].letter);
        sw_revert_branches(log, pid, site_va, patched);
        sw_revert_dvd(log, pid, dvd_site_va, &dvd_patched);
        return -1;
      }
      rp_logf(log, "verify letter=%c rva=0x%llx value=%u\n",
              sw_region_branches[i].letter,
              (unsigned long long)sw_region_branches[i].site_rva,
              (unsigned)sw_region_target[i]);
    }
    if(dvd_patched) {
      uint8_t rb[16];

      if(rp_mem_read(pid, (uintptr_t)dvd_site_va, rb, sizeof(rb)) ||
         memcmp(rb, sw_dvd_patch, sizeof(sw_dvd_patch)) ||
         memcmp(rb + 5, sw_dvd_anchor + 5, sizeof(sw_dvd_anchor) - 5)) {
        rp_logf(log,
                "status=abort reason=final_verify_failed pid=%d "
                "letter=DVD_TESTKIT\n", (int)pid);
        sw_revert_branches(log, pid, site_va, patched);
        sw_revert_dvd(log, pid, dvd_site_va, &dvd_patched);
        return -1;
      }
      rp_logf(log,
              "verify letter=DVD_TESTKIT rva=0x%llx value=31c0909090\n",
              (unsigned long long)SW_DVD_SITE_RVA);
    }
    rp_logf(log,
            "status=ok patch_applied=1 pid=%d candidate=REGION patches=%d "
            "targets=A:%u,B:%u,C:%u dvd_unlock=%d\n",
            (int)pid, npatch, (unsigned)sw_region_target[0],
            (unsigned)sw_region_target[1], (unsigned)sw_region_target[2],
            sw_dvd_unlock);
    return 1;
  }
}
#else
static int
sw_attempt(rp_log_t *log, pid_t pid, const char *comm, sh_range_t *ranges) {
  size_t nr = 0;
  size_t first = 0;
  size_t last = 0;
  uint64_t cstart = 0;
  uint64_t cend = 0;
  sh_scan_result_t r1;
  uint64_t site_va;
  uint8_t cur[SW_BYTES];
  uint8_t readback[SW_BYTES];
  char hex[64];
  char new_hex[64];

  if(sw_vmmap_load(pid, ranges, SH_MAX_RANGES, &nr)) {
    return 0;
  }
  if(sh_find_cluster(ranges, nr, SH_MAIN_BASE, &first, &last, &cstart, &cend)) {
    return 0;
  }
  if(sw_scan_cluster(pid, ranges, first, last, sw_anchor,
                     sizeof(sw_anchor), &r1)) {
    return 0;
  }
  if(r1.total == 0) {
    sh_scan_result_t pr;

    /* The anchor includes the patch site, so a patched image matches the
     * patched anchor instead of the original one. */
    if(!sw_scan_cluster(pid, ranges, first, last, sw_patched_anchor,
                        sizeof(sw_patched_anchor), &pr) &&
       pr.total == SW_PATCHED_ANCHOR_EXPECT) {
      for(size_t h = 0; h < pr.total && h < SH_MAX_HITS; h++) {
        uint64_t pva = pr.hits[h] + SW_PATCH_OFF;
        uint8_t pb[SW_BYTES];

        if((pva - cstart) != SW_SITE_RVA) {
          continue;
        }
        if(!rp_mem_read(pid, (uintptr_t)pva, pb, sizeof(pb)) &&
           !memcmp(pb, sw_patch, sizeof(pb))) {
          rp_logf(log,
                  "target pid=%d comm=\"%s\" candidate=%s site_va=0x%llx "
                  "state=already_patched continue_waiting=1\n",
                  (int)pid, comm, SW_CANDIDATE, (unsigned long long)pva);
          return 2;
        }
      }
    }
    return 0; /* image still initializing */
  }
  if(r1.total != 1) {
    rp_logf(log,
            "status=abort reason=anchor_not_unique pid=%d candidate=%s "
            "count=%zu\n", (int)pid, SW_CANDIDATE, r1.total);
    return -1;
  }
  {
    uint64_t arva = r1.hits[0] - cstart;
    uint64_t srva = (r1.hits[0] + SW_PATCH_OFF) - cstart;

    if(arva != SW_ANCHOR_RVA || srva != SW_SITE_RVA) {
      rp_logf(log,
              "status=abort reason=rva_mismatch pid=%d candidate=%s "
              "anchor_rva=0x%llx site_rva=0x%llx\n",
              (int)pid, SW_CANDIDATE, (unsigned long long)arva,
              (unsigned long long)srva);
      return -1;
    }
  }
  site_va = r1.hits[0] + SW_PATCH_OFF;
  if(rp_mem_read(pid, (uintptr_t)site_va, cur, sizeof(cur))) {
    return 0;
  }
  if(!memcmp(cur, sw_patch, sizeof(cur))) {
    rp_logf(log,
            "target pid=%d comm=\"%s\" candidate=%s site_va=0x%llx "
            "state=already_patched continue_waiting=1\n",
            (int)pid, comm, SW_CANDIDATE, (unsigned long long)site_va);
    return 2;
  }
  if(memcmp(cur, sw_orig, sizeof(cur))) {
    rp_hex(cur, sizeof(cur), sizeof(cur), hex, sizeof(hex));
    rp_logf(log,
            "status=abort reason=unexpected_bytes pid=%d candidate=%s "
            "site_va=0x%llx bytes=%s\n",
            (int)pid, SW_CANDIDATE, (unsigned long long)site_va, hex);
    return -1;
  }
  {
    int wrc;
    int verify_ok = 0;

#if defined(SHIM_CANDIDATE_C4)
    {
      uint8_t drive_flag = 0xa5;
      uint32_t settings = 0xa5a5a5a5u;

      if(!rp_mem_read(pid, (uintptr_t)0x504c88ull, &drive_flag,
                      sizeof(drive_flag))) {
        rp_logf(log, "state_before drive_flag_6c8=%u\n",
                (unsigned)drive_flag);
      }
      if(!rp_mem_read(pid, (uintptr_t)0x504e34ull, &settings,
                      sizeof(settings))) {
        rp_logf(log, "state_before player_settings_19c=%u\n",
                (unsigned)settings);
      }
    }
#else
    {
      uint32_t bdmask = 0;
      uint8_t once = 0;

      if(!rp_mem_read(pid, (uintptr_t)SH_CTX_BDMASK_VA, &bdmask,
                      sizeof(bdmask)) &&
         !rp_mem_read(pid, (uintptr_t)SH_CTX_ONCE_VA, &once, sizeof(once))) {
        rp_logf(log, "ctx_before pid=%d bdmask=%u once=%u\n",
                (int)pid, (unsigned)bdmask, (unsigned)once);
        if(once) {
          rp_logf(log, "warning=ctx_already_initialized race=possible\n");
        }
      }
    }
#endif
    rp_hex(cur, sizeof(cur), sizeof(cur), hex, sizeof(hex));
    rp_hex(sw_patch, sizeof(sw_patch), sizeof(sw_patch), new_hex,
           sizeof(new_hex));
    rp_logf(log,
            "patching pid=%d comm=\"%s\" candidate=%s site_va=0x%llx "
            "old_bytes=%s new_bytes=%s\n",
            (int)pid, comm, SW_CANDIDATE, (unsigned long long)site_va, hex,
            new_hex);
    wrc = sh_mem_write(log, pid, site_va, sw_patch, sizeof(sw_patch));
    memset(readback, 0, sizeof(readback));
    if(!rp_mem_read(pid, (uintptr_t)site_va, readback, sizeof(readback))) {
      rp_hex(readback, sizeof(readback), sizeof(readback), hex, sizeof(hex));
      rp_logf(log, "readback pid=%d bytes=%s\n", (int)pid, hex);
      if(wrc == 0 && !memcmp(readback, sw_patch, sizeof(sw_patch))) {
        verify_ok = 1;
      }
    }
    if(verify_ok) {
      sh_scan_result_t pr;

      if(!sw_scan_cluster(pid, ranges, first, last, sw_patched_anchor,
                          sizeof(sw_patched_anchor), &pr)) {
        rp_logf(log,
                "%s_patched_anchor_scan pid=%d count=%zu expected=%u\n",
                SW_CANDIDATE, (int)pid, pr.total,
                (unsigned)SW_PATCHED_ANCHOR_EXPECT);
        if(pr.total != SW_PATCHED_ANCHOR_EXPECT) {
          verify_ok = 0;
        }
      } else {
        verify_ok = 0;
      }
    }
    if(verify_ok) {
#if !defined(SHIM_CANDIDATE_C4)
      uint32_t bdmask = 0;

      if(!rp_mem_read(pid, (uintptr_t)SH_CTX_BDMASK_VA, &bdmask,
                      sizeof(bdmask))) {
        rp_logf(log, "ctx_after pid=%d bdmask=%u\n", (int)pid,
                (unsigned)bdmask);
      }
#endif
      rp_logf(log,
              "status=ok patch_applied=1 pid=%d candidate=%s site_va=0x%llx "
              "old=%s new=%s\n",
              (int)pid, SW_CANDIDATE, (unsigned long long)site_va, hex,
              new_hex);
      return 1;
    }
    {
      uint8_t rb2[SW_BYTES];
      char orig_hex[64];

      rp_hex(sw_orig, sizeof(sw_orig), sizeof(sw_orig), orig_hex,
             sizeof(orig_hex));
      rp_logf(log,
              "status=abort reason=verify_failed pid=%d candidate=%s wrc=%d "
              "attempting_revert=1\n", (int)pid, SW_CANDIDATE, wrc);
      if(!sh_mem_write(log, pid, site_va, sw_orig, sizeof(sw_orig)) &&
         !rp_mem_read(pid, (uintptr_t)site_va, rb2, sizeof(rb2)) &&
         !memcmp(rb2, sw_orig, sizeof(sw_orig))) {
        rp_logf(log, "revert status=ok bytes=%s\n", orig_hex);
      } else {
        rp_logf(log, "revert status=failed\n");
      }
      return -1;
    }
  }
}

#endif

int
main(void) {
  rp_log_t log;
  sh_range_t *ranges = NULL;
  sw_seen_t seen[SW_MAX_SEEN];
  size_t nseen = 0;
  uint64_t start_ms;
#if defined(SHIM_RESIDENT)
  int patched_count = 0;
#endif
  int result = 3;
  const char *status_txt = "timeout";

  if(rp_open_report(&log, SW_TOOL, "app")) {
    return 1;
  }
  memset(seen, 0, sizeof(seen));
  rp_logf(&log,
          "%s_start version=region_watch_v1 pid=%d fw_hex=0x%08x "
          "candidate=%s timeout_ms=%u poll_ms=%u report_cap_bytes=%u\n",
          SW_TOOL, (int)getpid(), (unsigned)kernel_get_fw_version(), SW_CANDIDATE,
          (unsigned)SW_TIMEOUT_MS, (unsigned)SW_POLL_MS, RP_MAX_REPORT_BYTES);
  if(!(ranges = calloc(SH_MAX_RANGES, sizeof(*ranges)))) {
    rp_logf(&log, "status=abort reason=calloc_failed\n");
    rp_close_log(&log);
    return 2;
  }
#if defined(SHIM_REGION_CONFIG)
  if(sw_load_region_config(&log)) {
    rp_logf(&log, "status=abort reason=bad_config\n");
    rp_close_log(&log);
    free(ranges);
    return 2;
  }
#endif
  start_ms = sw_now_ms();
  {
  uint64_t last_hb_ms = start_ms;
  for(;;) {
    pid_t pids[SH_MAX_TARGETS];
    char comms[SH_MAX_TARGETS][COMMLEN + 2];
    size_t ntargets;
    int exit_loop = 0;

    memset(pids, 0, sizeof(pids));
    memset(comms, 0, sizeof(comms));
    ntargets = sw_find_targets(pids, comms, SH_MAX_TARGETS);
    for(size_t i = 0; i < ntargets && !exit_loop; i++) {
      size_t seen_idx = nseen;
      int rc;

      for(size_t s = 0; s < nseen; s++) {
        if(seen[s].pid == pids[i]) {
          seen_idx = s;
          break;
        }
      }
      if(seen_idx < nseen && seen[seen_idx].state == 2) {
        continue;
      }
      if(seen_idx == nseen) {
        rp_logf(&log, "target_seen pid=%d comm=\"%s\"\n",
                (int)pids[i], comms[i]);
        if(nseen < SW_MAX_SEEN) {
          seen[nseen].pid = pids[i];
          seen[nseen].state = 1;
          seen_idx = nseen;
          nseen++;
        } else {
          seen_idx = SW_MAX_SEEN;
        }
      }
      rc = sw_attempt(&log, pids[i], comms[i], ranges);
      if(rc == 2 && seen_idx < SW_MAX_SEEN) {
        seen[seen_idx].state = 2;
#if defined(SHIM_REGION_CONFIG)
        rp_publish_latest(&log, SW_TOOL);
#endif
      } else if(rc == 1) {
#if defined(SHIM_RESIDENT)
        if(seen_idx < SW_MAX_SEEN) {
          seen[seen_idx].state = 2;
        }
        patched_count++;
        rp_publish_latest(&log, SW_TOOL);
        rp_logf(&log, "resident continue_waiting=1 patched_count=%d\n",
                patched_count);
#else
        result = 0;
        status_txt = "ok";
        exit_loop = 1;
#endif
      } else if(rc < 0) {
        result = 2;
        status_txt = "abort";
        exit_loop = 1;
      }
    }
    if(exit_loop) {
      break;
    }
#if !defined(SHIM_RESIDENT)
    if(sw_now_ms() - start_ms >= SW_TIMEOUT_MS) {
      status_txt = "timeout";
      result = 3;
      rp_logf(&log, "status=timeout reason=no_unpatched_target elapsed_ms=%llu\n",
              (unsigned long long)(sw_now_ms() - start_ms));
      break;
    }
#endif
    {
      uint64_t now_ms = sw_now_ms();

      if(sw_debug && now_ms - last_hb_ms >= SW_HEARTBEAT_MS) {
        last_hb_ms = now_ms;
        rp_logf(&log, "heartbeat elapsed_ms=%llu\n",
                (unsigned long long)(now_ms - start_ms));
      }
    }
    {
      struct timespec ts;

      ts.tv_sec = 0;
      ts.tv_nsec = (long)SW_POLL_MS * 1000000l;
      nanosleep(&ts, NULL);
    }
  }
  }
  if(result == 0) {
    rp_logf(&log, "status=ok go=behaviour_test_ready\n");
  }
  rp_logf(&log, "%s_end status=%s result=%d report_bytes_before_close=%zu "
          "truncated=%d\n",
          SW_TOOL, status_txt, result, log.bytes, log.truncated);
  free(ranges);
  rp_close_log(&log);
  if(rp_publish_latest(&log, SW_TOOL)) {
    klog_printf("%s: failed to publish latest copy\n", SW_TOOL);
  }
  return result;
}
