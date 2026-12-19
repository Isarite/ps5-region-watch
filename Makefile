# SPDX-License-Identifier: MIT
# Region watch — PS5 13.60 Blu-ray region compatibility watcher
#
# Builds the resident watcher plus read-only monitoring payloads.
#
# Usage:
#   export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
#   make
#
# There is intentionally no deploy target. Sending an ELF to a console
# requires the operator's explicit approval (with the ELF hash shown).

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined; export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk)
endif

CFLAGS := -Wall -Werror -O2 -fno-ident -I.

ELFS := shim_region_watch_resident.elf shim_state.elf shim_scan.elf fs_find.elf

all: $(ELFS)

shim_region_watch_resident.elf: shim_watch.c shim_common.h common.h
	$(CC) $(CFLAGS) -DSHIM_ENABLE_WRITE=1 -DSHIM_REGION_CONFIG=1 -DSHIM_RESIDENT=1 -o $@ shim_watch.c

# Read-only monitoring payloads
shim_state.elf: shim_state.c shim_common.h common.h
	$(CC) $(CFLAGS) -o $@ shim_state.c

shim_scan.elf: shim_scan.c shim_common.h common.h
	$(CC) $(CFLAGS) -o $@ shim_scan.c

fs_find.elf: fs_find.c common.h
	$(CC) $(CFLAGS) -o $@ fs_find.c

clean:
	rm -f $(ELFS) *.o

.PHONY: all clean
