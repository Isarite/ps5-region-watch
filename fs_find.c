/* SPDX-License-Identifier: MIT */
/* Read-only locator for payload/autoload directories on the console.
 *
 * PS5 13.60 Blu-ray region compatibility utility. Finds where Payload
 * Manager and payload files live so the watcher can be added to autoload.
 *
 * Safety contract: read-only opendir/readdir/stat only; no writes, no
 * registry/disc/drive/AACS access, no kernel helpers, no network.
 */
#include "common.h"

#include <dirent.h>
#include <sys/mount.h>
#include <sys/stat.h>

#define FF_MAX_DEPTH      3
#define FF_MAX_ENTS_DIR   256u
#define FF_MAX_DIRS       256u
#define FF_MAX_FILE_LINES 256u

typedef struct {
  rp_log_t *log;
  unsigned dirs_seen;
  unsigned files_logged;
} ff_ctx_t;

static int
ff_match(const char *name) {
  if(strstr(name, "shadowmount") || strstr(name, "pldmgr") ||
     strstr(name, "nanodns") || strstr(name, "payload") ||
     strstr(name, "autoload") || strstr(name, "autoloader") ||
     strstr(name, "config") || strstr(name, "ps5upload")) {
    return 1;
  }
  {
    size_t n = strlen(name);
    if(n >= 4 && !strcmp(name + n - 4, ".elf")) {
      return 1;
    }
  }
  return 0;
}

static void
ff_walk(ff_ctx_t *c, const char *path, int depth) {
  DIR *d;
  struct dirent *de;
  unsigned shown = 0;

  if(c->dirs_seen >= FF_MAX_DIRS) {
    return;
  }
  if(strstr(path, "/data/region-study") ||
     strstr(path, "/data/nanodns") ||
     strstr(path, "/mnt/disc")) {
    return;
  }
  d = opendir(path);
  if(!d) {
    return;
  }
  c->dirs_seen++;
  rp_logf(c->log, "dir path=%s depth=%d\n", path, depth);
  while((de = readdir(d)) != NULL && shown < FF_MAX_ENTS_DIR) {
    char full[512];
    char nm[300];
    struct stat st;
    int is_dir = 0;

    if(de->d_name[0] == '.' &&
       (de->d_name[1] == '\0' ||
        (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
      continue;
    }
    shown++;
    rp_clean_ascii(de->d_name, strnlen(de->d_name, 255), nm, sizeof(nm));
    snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
    if(de->d_type == DT_DIR) {
      is_dir = 1;
    } else if(stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
      is_dir = 1;
    }
    if(is_dir) {
      if(depth < FF_MAX_DEPTH) {
        ff_walk(c, full, depth + 1);
      }
      continue;
    }
    if(ff_match(de->d_name) && c->files_logged < FF_MAX_FILE_LINES) {
      c->files_logged++;
      if(stat(full, &st) == 0) {
        rp_logf(c->log, "file path=%s name=\"%s\" size=%lld\n",
                path, nm, (long long)st.st_size);
      } else {
        rp_logf(c->log, "file path=%s name=\"%s\" stat_errno=%d\n",
                path, nm, errno);
      }
    }
  }
  closedir(d);
}

int
main(void) {
  static const char *roots[] = {
    "/data",
    "/mnt/usb0",
    "/mnt/usb1",
    "/mnt/usb2",
    "/mnt/ext0",
    "/mnt/ext1",
  };
  rp_log_t log;
  ff_ctx_t c;

  if(rp_open_report(&log, "fs_find", "app")) {
    return 1;
  }
  memset(&c, 0, sizeof(c));
  c.log = &log;
  rp_logf(&log,
          "fs_find_start version=fs_find_v1 pid=%d fw_hex=0x%08x "
          "max_depth=%d report_cap_bytes=%u\n",
          (int)getpid(), (unsigned)kernel_get_fw_version(), FF_MAX_DEPTH,
          RP_MAX_REPORT_BYTES);
  for(size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
    ff_walk(&c, roots[i], 0);
  }
  rp_logf(&log,
          "fs_find_summary dirs_seen=%u files_logged=%u status=ok\n",
          c.dirs_seen, c.files_logged);
  rp_logf(&log, "fs_find_end report_bytes_before_close=%zu truncated=%d\n",
          log.bytes, log.truncated);
  rp_close_log(&log);
  if(rp_publish_latest(&log, "fs_find")) {
    klog_printf("fs_find: failed to publish latest copy\n");
  }
  return 0;
}
