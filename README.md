# Region Watch — Blu-ray region compatibility watcher (PS5 13.60)

`region-watch` is a standalone runtime compatibility shim for the PS5 disc
player. It allows out of region Blu-ray disc playback through the native player.
It runs as a small resident payload, patches the disc player's
Blu-ray region mapping in memory when a fresh `SceDiscPlayer` process appears,
verifies the write, and can autoload through Payload Manager. Read-only
monitoring payloads are included to inspect the player state and locate
payload directories.

This is personal interoperability software for your own console and discs. It
does not touch drive firmware, EEPROM/Syscon, AACS/authentication, or disc
content.

## How it works

On 13.60, `SceDiscPlayer` reads the registry string
`BDDVD_ddd_bd_region_code` (`0x23400000`, values `"A"` / `"B"` / `"C"`) in its
settings loader (RVA `0x40fd4c`..`0x40ff2c`) and maps it to the player's
Blu-ray region bitmask (PSR20: bit0 = A = 1, bit1 = B = 2, bit2 = C = 4),
stored in the player object at `+0x19c`. With the observed drive flag
(`drive_flag_6c8=1`), that field is copied into `startup_param+0x7c` (PSR20)
for the navigation runtime.

The three mapping branches in the 13.60 `SceDiscPlayer` image (base
`0x400000`) are:

| Console letter | Branch RVA | Patch site RVA | Original value | Anchor (10 bytes) |
|---|---|---|---|---|
| `"A"` | `0xfdc6` | `0xfdcc` | `1` | `c7 83 7c 01 00 00 01 00 00 00` |
| `"B"` | `0xfe02` | `0xfe08` | `2` | `c7 83 7c 01 00 00 02 00 00 00` |
| `"C"` | `0xff25` | `0xff2b` | `4` | `c7 83 7c 01 00 00 04 00 00 00` |

The watcher scans each unique anchor before writing, pins the branch/site
RVAs, patches only branches whose configured target differs from the original
4-byte value, reads back every site, and reverts all patched branches if any
write or verification fails. The patch is in the `SceDiscPlayer` userland
image (not kernel), applied through the page-table walk / direct-map alias
with a single approved `kernel_copyin()` primitive confined to the verified
4-byte site(s).

Verified behaviour on a **EU console on 13.60**: Region A-only BD
(menu/main title/extras/audio/subtitles), Region B BD, 4K UHD + HDR, and a
PS5 game disc all worked with no AACS error. Region C is untested on real
media but is expected to work through the same PSR20 path (see Limitations).

## Files

| File | Purpose |
|---|---|
| `shim_watch.c` | Watcher source (configurable region build; also C1/C4 build variants) |
| `shim_common.h` | Target discovery, VMMAP cluster lookup, anchor scanning, single-site `sh_mem_write()` (`SHIM_ENABLE_WRITE`) |
| `common.h` | Report writer, bounded paths, `rp_mem_read()` (page-table walk + `kernel_copyout`) |
| `shim_state.c` | Read-only monitoring payload: dumps player/region state fields |
| `shim_scan.c` | Read-only monitoring payload: VMMAP + anchor/context scan |
| `fs_find.c` | Read-only monitoring payload: locates payload/autoload directories under `/data` and `/mnt/usb*` |
| `examples/*.conf` | Example region and debug configurations |
| `Makefile` | Build rules for the watcher and monitoring payloads |

## Build

Requires a `ps5-payload-sdk` checkout with `prospero-clang`. Host `gcc`
cannot build these ELFs. The build intentionally omits debug info so the
binaries do not contain local build paths.

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
cd region-watch
make
```

Outputs:

- `shim_region_watch_resident.elf` — the resident watcher
- `shim_state.elf`, `shim_scan.elf`, `fs_find.elf` — read-only monitoring payloads

There is no deploy target. Before sending any ELF to a console, show its
source/purpose and SHA-256 and get explicit approval. Run `sha256sum` after
building: the linker GNU build-id can differ between builds even with
identical source, so verify the exact hash you intend to send.

## Install and autoload

Copy the watcher ELF to a Payload Manager local slot and add it to the
autoload list:

1. Place the ELF at a slot path:
   `/data/pldmgr/payloads/local/<slot>/<filename>.elf`.
   For example:
   `/data/pldmgr/payloads/local/shim_region_watch_resident/shim_region_watch_resident.elf`.
   This can be done with the ps5upload engine transfer endpoint or a console
   file manager.
2. Add `local/shim_region_watch_resident` to `/data/pldmgr/autoload.txt`
   (or add the payload through Payload Manager's web UI on port 8084).
3. The autoload set runs after a full boot / entry path, or deploy manually
   for the current session:

```sh
$PS5_PAYLOAD_SDK/bin/prospero-deploy -h <console-ip> -p 9021 \
  shim_region_watch_resident.elf
```

The watcher starts resident, polls for `SceDiscPlayer` every 20 ms, waits for
its image to be mapped, applies configured branch patches, verifies them, and
keeps running for the whole session (no idle-exit, no timeout). It patches
every fresh `SceDiscPlayer` (for example after closing and reopening the movie
app).

Optional DVD TestKit-guard neutralization (Byepervisor/Relapse DVD fix;
default enabled, `DVD_UNLOCK=1`): `SceDiscPlayer` RVA `0x70c3` contains a 5-byte
call to the internal `machdep.idps` product-code check. That check returns true
when the console presents as a TestKit/DEX (target_id `0x82`, IDPS product
bytes `02 82`), and `0x406fb0` then rejects DVD media types with
`cannot play disc(Teskit can play only BDMV-DISC)` / error `0x41` /
CE-110552-4. The watcher replaces the call with `31 c0 90 90 90`
(`xor eax,eax; nop x3`) so the normal DVD branch is taken; original bytes are
`e8 48 54 05 00`. This is a player-side userland patch only (no drive
firmware/RPC/AACS changes). It restores the native DVD region path;
cross-region DVD playback still follows the player's DVD region
check/prompt (a separate DVD-region bypass is future work).

## Configuration

Optional config file on the console:

`/data/region-study/shim_watch.conf`

The file is read when the watcher starts (restart the watcher or reboot after
changing it). If the file is absent, built-in defaults are used:

```
A=7
B=7
C=7
DVD_UNLOCK=1
DRY_RUN=0
LOG_LEVEL=info
```

- `A=`, `B=`, `C=` are target PSR20 bitmasks for the console's
  `bd_region_code` letter (on an EU console the letter is `"B"`).
  Values are `1..7`: `1`=A, `2`=B, `4`=C; combine with OR (`3`=A|B,
  `5`=A|C, `6`=B|C, `7`=A|B|C). Unspecified keys keep their defaults.
- Lines starting with `#` and blank lines are ignored. Unknown keys, bad
  values, or a missing `=` abort the watcher safely (`status=abort
  reason=bad_config`) without writing.
- `DVD_UNLOCK=1` (default) enables the `0x70c3` TestKit-guard neutralization
  patch; `DVD_UNLOCK=0` disables it (only the A/B/C BD region branches are
  handled). `DVD_TESTKIT_BYPASS` is accepted as an alias.
- `DRY_RUN=1` (default 0) runs the full anchor/RVA/old-byte validation and
  logs `patching ... dry_run=1` + `status=ok dry_run=1 would_patch=...`
  without writing anything, for pre-write verification; set `DRY_RUN=0` and
  restart the watcher to enable writes.
- `LOG_LEVEL=info` (default) or `LOG_LEVEL=debug`; `DEBUG=0` / `DEBUG=1` is
  accepted as an alias. Debug enables the periodic heartbeat (30 minutes;
  `elapsed_ms=...`) and debug-only messages. At `info` the resident watcher
  emits no heartbeat while idle: it only writes when a new target appears,
  a patch/verification event happens, or an error occurs. Report files are
  capped at 32 KiB and each report line is mirrored to the kernel log by the
  shared helper (`klog_printf`), not continuously rewritten.

Examples are in `examples/`:

- `eu-default-region-a.conf` — EU console, present Region A only (B→1; explicit override of the all-regions default)
- `region-a-only.conf` — present A only on any console (`A=1 B=1 C=1`)
- `region-b-only.conf` — present B only (`A=2 B=2 C=2`)
- `region-c-only.conf` — present C only (`A=4 B=4 C=4`)
- `all-regions.conf` — present A|B|C (`A=7 B=7 C=7`)
- `eu-a-plus-c.conf` — EU console, present A|C (`B=5`)
- `debug-logging.conf` — defaults with `LOG_LEVEL=debug`
- `dry-run.conf` — defaults with `DRY_RUN=1` (no writes)

To upload a config with the ps5upload engine, POST JSON to
`http://127.0.0.1:19113/api/transfer/file-list` with `addr`,
`dest_root: "/data/region-study"`, and
`files: [{"src": "/local/path", "dest": "/data/region-study/shim_watch.conf"}]`.

### Console-region notes

- EU (`EU8`, registry letter `"B"`): built-in default `A=7 B=7 C=7` turns
  `"B"` into A|B|C (mask 7). For stricter matching set `B=1` (A only),
  `B=4` (C only), or `B=5` (A|C).
- US/JP consoles (region letters likely `"A"` on 13.60): their native mapping
  is already A (1). To present another mask set `A=4` (C) or `A=7` (all)
  (or set all three keys to the same target mask).
- The same 13.60 `SceDiscPlayer` anchors/RVAs are required; on a different
  firmware build the anchor scan fails closed and the watcher aborts without
  writing.

## Monitoring the watcher

Reports go to `/data/region-study/shim_region_watch_resident_latest.txt`
(and a timestamped copy per watcher run). Fetch it with the ps5upload engine
`fs/read-preview` (a JSON POST to
`http://127.0.0.1:19113/api/ps5/fs/read-preview` with `addr`, `path`, `offset`,
`max_bytes`; the response contains base64 `base64` and `size`).

A healthy patch log contains e.g.:

```
config path=/data/region-study/shim_watch.conf source=defaults A=7 B=7 C=7 log_level=info
target_seen pid=102 comm="SceDiscPlayer"
patching pid=102 comm="SceDiscPlayer" candidate=REGION letter=B site_va=0x40fe08 old=2 new=1
write_call va=0x40fe08 paddr=... len=0x4 rc=0
verify letter=A rva=0xfdcc value=1
verify letter=B rva=0xfe08 value=1
verify letter=C rva=0xff2b value=4
status=ok patch_applied=1 pid=102 candidate=REGION patches=1 targets=A:1,B:1,C:4
resident continue_waiting=1 patched_count=1
```

Abnormal lines to watch: `status=abort reason=anchor_not_unique_or_missing`,
`reason=rva_mismatch`, `reason=readback_failed`, `reason=final_verify_failed`,
`revert letter=... status=ok|failed`, or `reason=bad_config`.

### Included monitoring payloads

Build them from this directory with the same `PS5_PAYLOAD_SDK`, then deploy:

```sh
$PS5_PAYLOAD_SDK/bin/prospero-deploy -h <console-ip> -p 9021 shim_state.elf
$PS5_PAYLOAD_SDK/bin/prospero-deploy -h <console-ip> -p 9021 shim_scan.elf
$PS5_PAYLOAD_SDK/bin/prospero-deploy -h <console-ip> -p 9021 fs_find.elf
```

- `shim_state.elf` (read-only) — dumps the current `SceDiscPlayer` pid's
  `drive_flag_6c8`, `player_bd_region_settings_19c`, error fields,
  `ctx_region`/`ctx_bdmask`/`ctx_once` → `/data/region-study/shim_state_latest.txt`.
  Useful to confirm the active field became 1 and the error fields are 0.
- `shim_scan.elf` (read-only) — scans the main cluster for the C1/C2 anchors,
  logs site bytes/state, ctx diagnostics and the C3 module anchor →
  `/data/region-study/shim_scan_latest.txt`. (It expects the original C1/C2
  anchors; on a region-watch-patched process the C1 scan may show count 0
  because the anchor includes the patch site — this is expected for C1.)
- `fs_find.elf` (read-only) — walks `/data` and `/mnt/usb0..2` (depth 3) and
  reports directories plus payload/config/ELF names →
  `/data/region-study/fs_find_latest.txt`. Use it to locate Payload Manager
  slots or a configuration folder.

All three monitoring payloads use only `sysctl` metadata and page-table-walk
`kernel_copyout` reads (`rp_mem_read`), write only bounded reports, and have no
write imports (`shim_state`/`shim_scan`/`fs_find` are read-only).

## Limitations and caveats

- **Firmware scope:** anchors/RVAs are for the 13.60 `SceDiscPlayer` image
  (base `0x400000`); a different firmware build fails the anchor/RVA gate and
  aborts without writing. Do not expect cross-version offsets.
- **Region C is theoretical:** the same PSR20 bitmask path should support C
  (`B=4`, `B=5`, `B=7`, or `A=4` on A consoles), but this has not been tested
  with real Region C media. Some discs enforce exact mask comparisons, BD-J
  self-checks (e.g. `disc.regions` in Java), or PSR19 country-code checks;
  the country code is not overridden by this watcher.
- **Disc-side checks:** a disc that checks the region in BD-J/HDMV can still
  refuse playback even with PSR20 changed. UHD discs are region-free by
  design.
- **Drive / AACS:** Blu-ray region enforcement observed on 13.60 is in the
  player software/navigation runtime, not the drive; AACS authentication is
  separate and untouched. If a drive-side rejection or `CE-110538-8` appears
  after an override, stop, report, and revert. Never touch drive firmware,
  EEPROM/Syscon, or AACS.
- **Process-local patch:** the override exists only in a live
  `SceDiscPlayer` process image. The resident watcher re-applies it to each
  fresh `SceDiscPlayer`; if the watcher is not running (not autoloaded, killed,
  or rebooted), the console uses the native region mapping.
- **Autoload dependency:** Payload Manager autoload (`pldmgr`) must contain the
  watcher's local slot. nanoDNS is expected to autoload if configured; the
  PS5Upload helper may need to be loaded manually after a full reboot.
- **Country/region variables:** the registry letter may vary by console SKU;
  verify `bd_region_code` / state with `shim_state` before choosing a config.
- **Logging:** reports are bounded at 32 KiB and `LOG_LEVEL=info` avoids
  periodic heartbeat writes; `LOG_LEVEL=debug` intentionally emits a heartbeat
  every 30 minutes and increases log volume. Keep `info` for everyday use.
- **Personal use:** do not redistribute modified console binaries, dumps, or
  findings. Keep any console-generated artifacts local.

## Quick start

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
cd region-watch
make
sha256sum shim_region_watch_resident.elf   # show hash before any deploy
# Copy to /data/pldmgr/payloads/local/<slot>/<name>.elf and add
# local/<slot> to /data/pldmgr/autoload.txt, or deploy for the session:
$PS5_PAYLOAD_SDK/bin/prospero-deploy -h <console-ip> -p 9021 shim_region_watch_resident.elf
# Insert a disc; watch /data/region-study/shim_region_watch_resident_latest.txt
```

## License

MIT License — see `LICENSE` for the full text. Third-party tools and
repositories acknowledged below retain their own licenses; no third-party
code or binaries are bundled in this directory.

## Acknowledgments

This utility was informed by and built with community research and tooling:

- **ps5-payload-dev/sdk** — prospero-clang toolchain, PS5 headers, and
  crt/helper symbols used to build the payloads.
- **phantomptr/ps5upload** — PS5 upload engine/helper used for payload
  deployment, file transfer, and file preview during development.
- **Payload Manager by PLK (itsPLK)** — payload manager/autoload framework
  used to run the resident watcher on the console.
- **Relapse (ntfargo)** and **Byepervisor-Reborn (PS5Dev)** — entry path and
  hypervisor research environment on 13.60.
- **nanoDNS (drakmor)** and **nanoDNS-Encore (niakw)** — DNS filtering
  environment used to keep the test console pinned to 13.60.
- **VideoLAN libbluray** — the `MovieObject.bdmv` HDMV command bit-layout
  used as a format reference while analysing the disc's navigation metadata.
- **PS5 13.60 research community** — public 13.60 kernel/export references,
  including ZigZagBoi1/PS5-V13.60-Research, terrafirma2021/ps5-13.60-kernel-dump,
  wooluo/ps5-firmware-research, earthonion/anyps5, and DNNDHH/PS5-3.20_Libs.
