/* SPDX-License-Identifier: MIT */
/* Common helpers for read-only diagnostic payloads.
 *
 * PS5 13.60 Blu-ray region compatibility utility. Never upload generated
 * reports or dumps.
 *
 * Safety: this header contains only read-only helpers. It never calls
 * kernel_copyin, kernel_set... helpers, mdbg_* (the SDK's mdbg_* and
 * kernel_proc_* helpers temporarily edit the caller's ucred), never writes to registry
 * keys, and never logs serial numbers or account names/IDs.
 *
 * Cross-process reads use kernel_proc_getpaddr() (page-table walk via
 * kernel_copyout only) followed by kernel_copyout() from the direct map.
 */
#pragma once

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <ps5/nid.h>

/* From crt1.o; not declared in target/include/ps5/kernel.h. */
extern unsigned long KERNEL_ADDRESS_DMAP_BASE;
int kernel_proc_getpaddr(pid_t pid, unsigned long vaddr,
                         unsigned long *paddr, unsigned long *plen);

#define RP_MAX_REPORT_BYTES (32u * 1024u)
#define RP_MAX_DUMP_BYTES   (16u * 1024u * 1024u)
#define RP_MAX_EXPORT_SYMS  16384u
#define RP_MAX_STRTAB_BYTES (1024u * 1024u)

typedef struct rp_log {
  FILE *fp;
  char dir[256];
  char path[320];
  size_t bytes;
  int truncated;
} rp_log_t;

static inline void
rp_join_path(char *dst, size_t dstsz, const char *dir, const char *name) {
  if(!dstsz) {
    return;
  }
  snprintf(dst, dstsz, "%s/%s", dir, name);
}

/* Replace anything that is not [A-Za-z0-9._-] so names are safe in paths. */
static inline void
rp_sanitize_filename(const char *in, char *out, size_t outsz) {
  size_t j = 0;

  if(!outsz) {
    return;
  }
  for(size_t i = 0; in && in[i] && j + 1 < outsz; i++) {
    unsigned char c = (unsigned char)in[i];
    if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
       (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
      out[j++] = (char)c;
    } else {
      out[j++] = '_';
    }
  }
  out[j] = '\0';
}

/* Copy a bounded string and render non-printable bytes as '.'. */
static inline void
rp_clean_ascii(const void *data, size_t len, char *out, size_t outsz) {
  const unsigned char *p = (const unsigned char*)data;
  size_t n = len;

  if(!outsz) {
    return;
  }
  if(n >= outsz) {
    n = outsz - 1;
  }
  for(size_t i = 0; i < n; i++) {
    out[i] = (p[i] >= 0x20 && p[i] <= 0x7e) ? (char)p[i] : '.';
  }
  out[n] = '\0';
}

static inline void
rp_hex(const uint8_t *data, size_t len, size_t max, char *out, size_t outsz) {
  static const char hexdigits[] = "0123456789abcdef";
  size_t n = len < max ? len : max;
  size_t j = 0;

  if(!outsz) {
    return;
  }
  for(size_t i = 0; i < n && j + 2 < outsz; i++) {
    out[j++] = hexdigits[(data[i] >> 4) & 0xf];
    out[j++] = hexdigits[data[i] & 0xf];
  }
  out[j] = '\0';
}

static inline void
rp_vlog(rp_log_t *log, const char *fmt, va_list ap) {
  char buf[768];
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);

  if(n < 0) {
    return;
  }
  /* Mirror every report line into the payload log visible through the engine. */
  klog_printf("%s", buf);

  if(log && log->fp && log->bytes < RP_MAX_REPORT_BYTES) {
    size_t len = strlen(buf);
    size_t room = RP_MAX_REPORT_BYTES - log->bytes;
    if(len > room) {
      len = room;
      log->truncated = 1;
    }
    if(fwrite(buf, 1, len, log->fp) != len) {
      log->truncated = 1;
    }
    log->bytes += len;
    fflush(log->fp);
  }
}

static inline void __attribute__((format(printf, 2, 3)))
rp_logf(rp_log_t *log, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  rp_vlog(log, fmt, ap);
  va_end(ap);
}

static inline void
rp_log_bytes(rp_log_t *log, const char *label, const uint8_t *data, size_t len,
             size_t max) {
  char hex[192];
  char ascii[96];

  rp_hex(data, len, max, hex, sizeof(hex));
  rp_clean_ascii(data, len, ascii, sizeof(ascii));
  rp_logf(log, "%s len=%zu hex=%s ascii=\"%s\"%s\n", label, len, hex, ascii,
          len > max ? " (hex truncated)" : "");
}

/* Pick the first writable report root: internal /data, then USB fallback. */
static inline int
rp_select_base(char *out, size_t outsz) {
  static const char *candidates[] = {
    "/data/region-study",
    "/mnt/usb0/region-study",
  };

  for(size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
    char dumps[320];
    char exports[320];

    if(mkdir(candidates[i], 0755) && errno != EEXIST) {
      continue;
    }
    rp_join_path(dumps, sizeof(dumps), candidates[i], "dumps");
    rp_join_path(exports, sizeof(exports), candidates[i], "exports");
    if((mkdir(dumps, 0755) && errno != EEXIST) ||
       (mkdir(exports, 0755) && errno != EEXIST)) {
      continue;
    }
    /* Test writability by creating a probe file: access(W_OK) returned an
     * error on this payload runtime even after mkdir succeeded.
     */
    {
      char probe[384];
      int fd;

      snprintf(probe, sizeof(probe), "%s/.rp_write_test", candidates[i]);
      fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if(fd < 0) {
        continue;
      }
      close(fd);
      unlink(probe);
    }
    snprintf(out, outsz, "%s", candidates[i]);
    return 0;
  }
  return -1;
}

static inline int
rp_open_report_at(rp_log_t *log, const char *base, const char *tool,
                  const char *tag) {
  char stamp[32];
  char name[192];
  time_t now = time(NULL);
  struct tm tm;
  FILE *fp;

  memset(log, 0, sizeof(*log));
  localtime_r(&now, &tm);
  strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M%S", &tm);
  if(tag && tag[0]) {
    snprintf(name, sizeof(name), "%s_%s_%s_pid%d.txt", tool, tag, stamp,
             (int)getpid());
  } else {
    snprintf(name, sizeof(name), "%s_%s_pid%d.txt", tool, stamp,
             (int)getpid());
  }
  snprintf(log->dir, sizeof(log->dir), "%s", base);
  rp_join_path(log->path, sizeof(log->path), base, name);

  if(!(fp = fopen(log->path, "w"))) {
    klog_printf("rp_open_report: fopen(%s): %s\n", log->path, strerror(errno));
    return -1;
  }
  log->fp = fp;
  return 0;
}

static inline int
rp_open_report(rp_log_t *log, const char *tool, const char *tag) {
  char base[256];

  if(rp_select_base(base, sizeof(base))) {
    klog_printf("rp_open_report: no writable report root\n");
    return -1;
  }
  return rp_open_report_at(log, base, tool, tag);
}

static inline void
rp_close_log(rp_log_t *log) {
  if(log && log->fp) {
    fflush(log->fp);
    fsync(fileno(log->fp));
    fclose(log->fp);
    log->fp = NULL;
  }
}

/* Copy the finished report to <base>/<tool>_latest.txt for easy fetching. */
static inline int
rp_publish_latest(const rp_log_t *log, const char *tool) {
  char dst[320];
  char buf[4096];
  int in = -1;
  int out = -1;
  int ret = -1;

  if(!log || !log->path[0] || !log->dir[0]) {
    return -1;
  }
  snprintf(dst, sizeof(dst), "%s/%s_latest.txt", log->dir, tool);
  if((in = open(log->path, O_RDONLY)) < 0) {
    return -1;
  }
  if((out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644)) < 0) {
    close(in);
    return -1;
  }
  for(;;) {
    ssize_t n = read(in, buf, sizeof(buf));
    off_t off = 0;
    if(n < 0) {
      goto done;
    }
    if(n == 0) {
      break;
    }
    while(off < n) {
      ssize_t w = write(out, buf + off, (size_t)(n - off));
      if(w <= 0) {
        goto done;
      }
      off += w;
    }
  }
  if(fsync(out)) {
    goto done;
  }
  ret = 0;
done:
  close(in);
  close(out);
  return ret;
}

/* Read-only cross-process memory read.
 *
 * Walks the target's page tables from kernel memory (kernel_proc_getpaddr
 * uses kernel_copyout only) and reads each mapped chunk through the direct
 * map with kernel_copyout. Never calls mdbg_copyout/kernel_proc_copyout
 * because those SDK helpers temporarily modify the caller's ucred.
 *
 * Returns 0 on success, -1 on error with errno set.
 */
static inline int
rp_mem_read(pid_t pid, uintptr_t addr, void *buf, size_t len) {
  uint8_t *out = (uint8_t*)buf;
  size_t done = 0;

  if(len == 0) {
    return 0;
  }
  if(!KERNEL_ADDRESS_DMAP_BASE) {
    errno = ENOSYS;
    return -1;
  }

  while(done < len) {
    unsigned long paddr = 0;
    unsigned long plen = 0;
    size_t chunk = len - done;

    if(kernel_proc_getpaddr(pid, (unsigned long)(addr + done),
                            &paddr, &plen)) {
      errno = EFAULT;
      return -1;
    }
    if(!plen) {
      errno = EIO;
      return -1;
    }
    if((unsigned long)chunk > plen) {
      chunk = (size_t)plen;
    }
    if(kernel_copyout((intptr_t)(KERNEL_ADDRESS_DMAP_BASE + paddr),
                      out + done, chunk)) {
      errno = EIO;
      return -1;
    }
    done += chunk;
  }
  return 0;
}

static inline int
rp_mem_read_buf(pid_t pid, uintptr_t addr, void *buf, size_t len) {
  return rp_mem_read(pid, addr, buf, len);
}
