/* SPDX-License-Identifier: MIT */
/* Region watcher helpers - target discovery, VMMAP, anchor scanning.
 *
 * PS5 13.60 Blu-ray region compatibility utility. Local use only.
 * Runtime compatibility shim with dry-run + read-back.
 *
 * Safety contract:
 *   - read-only helpers: sysctl(KERN_PROC_*) metadata, page-table walk +
 *     kernel_copyout reads via common.h rp_mem_read()
 *   - the only write helper (sh_mem_write) is compiled only when the
 *     caller defines SHIM_ENABLE_WRITE, and it uses a single approved
 *     primitive: kernel_copyin() to the DMAP alias of one verified
 *     page-table-walked physical page, confined to the override site
 *   - never calls mdbg_*, kernel_proc_copy*, ptrace, kernel_set*, or any
 *     ucred/capability helper
 */
#pragma once

#include "common.h"

#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#define SH_MAX_RANGES       4096u
#define SH_MAX_TARGETS      8u
#define SH_MAX_HITS         8u
#define SH_SCAN_CHUNK       0x10000u
#define SH_MAX_CLUSTER_SPAN (16u * 1024u * 1024u)
#define SH_MAX_MODULE_SCAN  0x40000u

/* SceDiscPlayer main image (base 0x400000) anchors, verified unique in
 * verified unique in the 13.60 SceDiscPlayer image.
 */
#define SH_MAIN_BASE        0x400000ull

static const uint8_t sh_c1_anchor[36] = {
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x04, 0x00, 0x00, 0x00
};
#define SH_C1_PATCH_OFF   0x0cu
#define SH_C1_ORIG_SIZE   4u
static const uint8_t sh_c1_orig[4]  = {0x02, 0x00, 0x00, 0x00};
static const uint8_t sh_c1_patch[4] = {0x01, 0x00, 0x00, 0x00};

/* Same anchor after applying C1, for post-write re-scan. */
static const uint8_t sh_c1_patched_anchor[36] = {
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x04, 0x00, 0x00, 0x00
};

static const uint8_t sh_c2_anchor[35] = {
  0xe8, 0xd0, 0x78, 0x00, 0x00, 0x49, 0x89, 0xc7,
  0x49, 0x83, 0xc7, 0x0c, 0xb9, 0x7c, 0x00, 0x00,
  0x00, 0x41, 0x8b, 0x07, 0x89, 0x04, 0x0b, 0x49,
  0x8b, 0x46, 0x28, 0x48, 0x89, 0x43, 0x0c, 0x41,
  0x8b, 0x46, 0x30
};
#define SH_C2_PATCH_OFF   0x11u
#define SH_C2_ORIG_SIZE   3u
static const uint8_t sh_c2_orig[3]  = {0x41, 0x8b, 0x07};
static const uint8_t sh_c2_patch[3] = {0x6a, 0x01, 0x58};

/* libSceRegMgr.sprx sceRegMgrSrvGetRegion wrapper prologue at module
 * RVA 0x910. Patch sites relative to anchor start: imm @ +0x2a,
 * call @ +0x2e.
 */
static const uint8_t sh_c3_anchor[25] = {
  0x55, 0x48, 0x89, 0xe5, 0x53, 0x48, 0x83, 0xec,
  0x18, 0x48, 0x8b, 0x1d, 0xf0, 0x76, 0x00, 0x00,
  0x48, 0x8d, 0x55, 0xec, 0xbf, 0x12, 0x00, 0x00,
  0x00
};
#define SH_C3_IMM_OFF     0x2au
#define SH_C3_CALL_OFF    0x2eu
static const uint8_t sh_c3_imm_orig[4]  = {0x00, 0x00, 0x00, 0x00};
static const uint8_t sh_c3_imm_patch[4] = {0x02, 0x00, 0x00, 0x00};
static const uint8_t sh_c3_call_orig[5]  = {0xe8, 0x6d, 0x1d, 0x00, 0x00};
static const uint8_t sh_c3_call_patch[5] = {0x31, 0xc0, 0x90, 0x90, 0x90};

/* Region context singleton diagnostics (SceDiscPlayer, base 0x400000). */
#define SH_CTX_SINGLETON_VA 0x50c6d8ull
#define SH_CTX_REGION_VA    0x50c6e0ull /* singleton + 0x8 */
#define SH_CTX_BDMASK_VA    0x50c6e4ull /* singleton + 0xc */
#define SH_CTX_ONCE_VA      0x50c6f0ull

typedef struct {
  uint64_t start;
  uint64_t end;
  int prot;
  int type;
} sh_range_t;

typedef struct {
  pid_t pid;
  char comm[COMMLEN + 2];
} sh_target_t;

typedef struct {
  uint64_t hits[SH_MAX_HITS];
  size_t total;
  int read_error;
} sh_scan_result_t;

static inline void
sh_clean_comm(const char *in, char *out, size_t outsz) {
  size_t n = strnlen(in, COMMLEN + 1);

  if(n > 96) {
    n = 96;
  }
  rp_clean_ascii(in, n, out, outsz);
}

static inline size_t
sh_find_targets(rp_log_t *log, const char *match, sh_target_t *targets,
                size_t max_targets) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t buf_size = 0;
  void *buf = NULL;
  size_t found = 0;
  int proc_total = 0;

  errno = 0;
  if(sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0) {
    rp_logf(log, "proc_scan status=sysctl_size_failed errno=%d\n", errno);
    return 0;
  }
  if(buf_size == 0 || buf_size > (8u * 1024u * 1024u)) {
    rp_logf(log, "proc_scan status=bad_size size=%zu\n", buf_size);
    return 0;
  }
  if(!(buf = malloc(buf_size))) {
    rp_logf(log, "proc_scan status=malloc_failed size=%zu\n", buf_size);
    return 0;
  }
  errno = 0;
  if(sysctl(mib, 4, buf, &buf_size, NULL, 0) != 0) {
    rp_logf(log, "proc_scan status=sysctl_query_failed errno=%d\n", errno);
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
      rp_logf(log, "proc_scan status=bad_entry at_offset=%zu structsize=%d\n",
              off, structsize);
      break;
    }
    memset(&k, 0, sizeof(k));
    copy_len = (size_t)structsize < sizeof(k) ? (size_t)structsize : sizeof(k);
    memcpy(&k, kp, copy_len);
    off += (size_t)structsize;
    proc_total++;
    sh_clean_comm(k.ki_comm, comm, sizeof(comm));
    if(k.ki_pid > 0 && strstr(comm, match)) {
      if(found < max_targets) {
        targets[found].pid = k.ki_pid;
        snprintf(targets[found].comm, sizeof(targets[found].comm), "%s", comm);
        rp_logf(log, "target pid=%d comm=\"%s\"\n", (int)k.ki_pid, comm);
        found++;
      } else {
        rp_logf(log, "target_extra pid=%d comm=\"%s\" (over max)\n",
                (int)k.ki_pid, comm);
      }
    }
  }
  free(buf);
  rp_logf(log, "proc_scan_summary total=%d targets=%zu\n", proc_total, found);
  return found;
}

static inline int
sh_vmmap_load(rp_log_t *log, pid_t pid, sh_range_t *ranges, size_t max_ranges,
              size_t *nr_out) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, (int)pid};
  size_t vsz = 0;
  uint8_t *vm = NULL;
  size_t nr = 0;

  *nr_out = 0;
  errno = 0;
  if(sysctl(mib, 4, NULL, &vsz, NULL, 0) != 0) {
    rp_logf(log, "vmmap pid=%d status=size_query_failed errno=%d\n",
            (int)pid, errno);
    return -1;
  }
  if(vsz == 0 || vsz > (16u * 1024u * 1024u)) {
    rp_logf(log, "vmmap pid=%d status=bad_size size=%zu\n", (int)pid, vsz);
    return -1;
  }
  if(!(vm = malloc(vsz))) {
    rp_logf(log, "vmmap pid=%d status=malloc_failed size=%zu\n", (int)pid, vsz);
    return -1;
  }
  errno = 0;
  if(sysctl(mib, 4, vm, &vsz, NULL, 0) != 0) {
    rp_logf(log, "vmmap pid=%d status=query_failed errno=%d\n", (int)pid, errno);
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
  rp_logf(log, "vmmap pid=%d ranges=%zu\n", (int)pid, nr);
  return 0;
}

/* Locate the contiguous mapping cluster containing 'base'. */
static inline int
sh_find_cluster(const sh_range_t *ranges, size_t nr, uint64_t base,
                size_t *first_out, size_t *last_out,
                uint64_t *start_out, uint64_t *end_out) {
  size_t first = nr;
  size_t last;

  for(size_t i = 0; i < nr; i++) {
    if(ranges[i].start <= base && base < ranges[i].end) {
      first = i;
      break;
    }
  }
  if(first == nr) {
    return -1;
  }
  last = first;
  while(last + 1 < nr &&
        ranges[last + 1].start == ranges[last].end &&
        ranges[last + 1].end - ranges[first].start <= SH_MAX_CLUSTER_SPAN) {
    last++;
  }
  *first_out = first;
  *last_out = last;
  *start_out = ranges[first].start;
  *end_out = ranges[last].end;
  return 0;
}

/* Scan [start,end) of a target process for a byte pattern. */
static inline int
sh_scan_range(rp_log_t *log, pid_t pid, uint64_t start, uint64_t end,
              const uint8_t *pat, size_t plen, sh_scan_result_t *res) {
  uint8_t *buf = NULL;
  size_t carry = 0;
  uint64_t a = start;

  memset(res, 0, sizeof(*res));
  if(end <= start || plen == 0 || plen > SH_SCAN_CHUNK) {
    return 0;
  }
  if(!(buf = malloc(SH_SCAN_CHUNK + plen))) {
    res->read_error = 1;
    rp_logf(log, "scan_malloc_failed len=0x%zx\n", SH_SCAN_CHUNK + plen);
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
      rp_logf(log, "scan_read_failed pid=%d va=0x%llx len=0x%zx errno=%d\n",
              (int)pid, (unsigned long long)a, chunk, errno);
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

/* Scan all readable/executable ranges of a mapping cluster. */
static inline int
sh_scan_cluster(rp_log_t *log, pid_t pid, const sh_range_t *ranges,
                size_t first, size_t last, const uint8_t *pat, size_t plen,
                sh_scan_result_t *out) {
  memset(out, 0, sizeof(*out));
  for(size_t i = first; i <= last; i++) {
    sh_scan_result_t r;

    if(!(ranges[i].prot & (KVME_PROT_READ | KVME_PROT_EXEC))) {
      continue;
    }
    if(sh_scan_range(log, pid, ranges[i].start, ranges[i].end, pat, plen, &r)) {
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

/* Scan [start,end) as a single flat range (used for mapped modules). */
static inline int
sh_scan_flat(rp_log_t *log, pid_t pid, uint64_t start, uint64_t end,
             const uint8_t *pat, size_t plen, sh_scan_result_t *out) {
  return sh_scan_range(log, pid, start, end, pat, plen, out);
}

#if defined(SHIM_ENABLE_WRITE)
/* Single-site write primitive for the region watcher:
 * walk the target page table, then kernel_copyin() the patch bytes to
 * the DMAP alias of that physical page. Caller MUST have verified the
 * exact site VA, length and old bytes first.
 */
static inline int
sh_mem_write(rp_log_t *log, pid_t pid, uint64_t va, const uint8_t *bytes,
             size_t len) {
  unsigned long paddr = 0;
  unsigned long plen = 0;
  int32_t rc;

  if(!KERNEL_ADDRESS_DMAP_BASE) {
    rp_logf(log, "write_failed va=0x%llx reason=dmap_base_zero\n",
            (unsigned long long)va);
    return -1;
  }
  errno = 0;
  if(kernel_proc_getpaddr(pid, (unsigned long)va, &paddr, &plen)) {
    rp_logf(log,
            "write_failed va=0x%llx reason=getpaddr_failed errno=%d\n",
            (unsigned long long)va, errno);
    return -1;
  }
  if(plen < len) {
    rp_logf(log,
            "write_failed va=0x%llx reason=plen_too_small plen=0x%lx len=0x%zx\n",
            (unsigned long long)va, plen, len);
    return -1;
  }
  rc = kernel_copyin(bytes, (intptr_t)(KERNEL_ADDRESS_DMAP_BASE + paddr), len);
  rp_logf(log,
          "write_call va=0x%llx paddr=0x%lx len=0x%zx rc=%d\n",
          (unsigned long long)va, paddr, len, (int)rc);
  if(rc) {
    return -1;
  }
  return 0;
}
#endif
