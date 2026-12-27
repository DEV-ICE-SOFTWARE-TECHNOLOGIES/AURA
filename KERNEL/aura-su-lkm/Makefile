# SPDX-License-Identifier: GPL-2.0-only
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)
HOST_CC ?= gcc
HOST_CFLAGS := -Wall -Wextra -Werror -std=c11 -O2 -Iinclude -Isrc

.PHONY: all clean test

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	if [ -d "$(KDIR)" ]; then $(MAKE) -C $(KDIR) M=$(PWD) clean; fi
	rm -f tests/test_lkm_core

test:
	$(HOST_CC) $(HOST_CFLAGS) \
		tests/test_lkm_core.c \
		src/ed25519.c \
		src/vfs_rcu.c \
		src/grants.c \
		src/prompts.c \
		src/hooks.c \
		-o tests/test_lkm_core
	./tests/test_lkm_core
	rm -f tests/test_lkm_core
