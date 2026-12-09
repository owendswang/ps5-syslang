PS5_HOST ?= ps5
PS5_PORT ?= 9021

PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

LANGUAGES ?= ja:0 en-US:1 fr-FR:2 es-ES:3 de:4 it:5 nl:6 pt-PT:7 ru:8 ko:9 zh-Hant:10 zh-Hans:11 fi:12 sv:13 da:14 no:15 pl:16 pt-BR:17 en-GB:18 tr:19 es-419:20 ar:21 fr-CA:22 cs:23 hu:24 el:25 ro:26 th:27 vi:28 in:29 uk:30
BUILD_DIR ?= build
INTERMEDIATE_DIR ?= hook-build
lang_code = $(word 1,$(subst :, ,$(1)))
lang_id = $(word 2,$(subst :, ,$(1)))
ELFS := $(foreach lang,$(LANGUAGES),$(BUILD_DIR)/syslang-$(call lang_code,$(lang)).elf)
HOOK_ELFS := $(foreach lang,$(LANGUAGES),$(INTERMEDIATE_DIR)/shellui-hook-$(call lang_code,$(lang)).elf)
EMBEDDEDS := $(foreach lang,$(LANGUAGES),$(INTERMEDIATE_DIR)/shellui-hook-$(call lang_code,$(lang)).c)
HOME_HOOK_ELF := $(INTERMEDIATE_DIR)/shellui-home.elf
HOME_EMBEDDED := $(INTERMEDIATE_DIR)/shellui-home.c
ELFLDR_DIR ?= third_party/elfldr
HOST_CC ?= cc

SYSLANG_DEBUG ?= 0
SYSLANG_LOGGING ?= $(SYSLANG_DEBUG)
SYSLANG_DIAGNOSTIC ?= 0
SYSLANG_GO_HOME ?= 1
SYSLANG_GO_HOME_DELAY_MS ?= 1000
SYSLANG_GO_HOME_DEBUG ?= 0
BUILD_CONFIG := $(INTERMEDIATE_DIR)/.syslang-config-$(SYSLANG_DEBUG)-$(SYSLANG_LOGGING)-$(SYSLANG_DIAGNOSTIC)-$(SYSLANG_GO_HOME)-$(SYSLANG_GO_HOME_DELAY_MS)-$(SYSLANG_GO_HOME_DEBUG)
BUILD_FLAGS := -O0 -DSYSLANG_LOGGING=$(SYSLANG_LOGGING) -DSYSLANG_DIAGNOSTIC=$(SYSLANG_DIAGNOSTIC)
ifeq ($(SYSLANG_DEBUG),1)
BUILD_FLAGS += -g
else
BUILD_FLAGS += -g0 -Wl,--strip-debug
endif

CXXFLAGS := -Wall -Werror $(BUILD_FLAGS) -std=c++17 -Isrc
CFLAGS := -Wall -Werror $(BUILD_FLAGS) -I$(ELFLDR_DIR) -DSYSLANG_GO_HOME=$(SYSLANG_GO_HOME) -DSYSLANG_GO_HOME_DELAY_MS=$(SYSLANG_GO_HOME_DELAY_MS) -DSYSLANG_GO_HOME_DEBUG=$(SYSLANG_GO_HOME_DEBUG)
HOOK_FLAGS := -nostdlib -nostartfiles -shared -fPIC -ffreestanding -fno-exceptions -fno-rtti -fvisibility=hidden -Wl,-T,src/hook.ld -Wl,-Bsymbolic -Wl,--no-undefined
LDLIBS := -lSceSystemService -lkernel_sys

all: $(ELFS)

.SECONDARY: $(HOOK_ELFS) $(EMBEDDEDS) $(HOME_HOOK_ELF) $(HOME_EMBEDDED)

$(HOME_HOOK_ELF): src/main.cpp src/hook_args.h src/syslang_log.h src/hook.ld Makefile $(BUILD_CONFIG) | $(INTERMEDIATE_DIR)
	$(CXX) $(CXXFLAGS) $(HOOK_FLAGS) -DSYSLANG_HOOK_HOME=1 -o $@ src/main.cpp

$(HOME_EMBEDDED): $(HOME_HOOK_ELF)
	xxd -i -n shellui_home_elf $< > $@

$(BUILD_DIR):
	mkdir -p $@

$(INTERMEDIATE_DIR):
	mkdir -p $@

$(BUILD_CONFIG): | $(INTERMEDIATE_DIR)
	rm -f $(INTERMEDIATE_DIR)/.syslang-config-*
	touch $@

define BUILD_LANGUAGE
$(INTERMEDIATE_DIR)/shellui-hook-$(call lang_code,$(1)).elf: src/main.cpp src/hook_args.h src/syslang_log.h src/hook.ld Makefile $(BUILD_CONFIG) | $(INTERMEDIATE_DIR)
	$$(CXX) $$(CXXFLAGS) $$(HOOK_FLAGS) -DLANGUAGE_ID=$(call lang_id,$(1)) -o $$@ $$(filter %.cpp,$$^)

$(INTERMEDIATE_DIR)/shellui-hook-$(call lang_code,$(1)).c: $(INTERMEDIATE_DIR)/shellui-hook-$(call lang_code,$(1)).elf
	xxd -i -n shellui_hook_elf $$< > $$@

$(BUILD_DIR)/syslang-$(call lang_code,$(1)).elf: src/loader.c src/hook_args.h src/syslang_log.h $(INTERMEDIATE_DIR)/shellui-hook-$(call lang_code,$(1)).c $(HOME_EMBEDDED) $$(ELFLDR_DIR)/elfldr.c $$(ELFLDR_DIR)/elfldr.h $$(ELFLDR_DIR)/log.h $$(ELFLDR_DIR)/pt.c $$(ELFLDR_DIR)/pt.h $$(ELFLDR_DIR)/thread_bootstrap.S $$(ELFLDR_DIR)/thread_bootstrap.h Makefile $(BUILD_CONFIG) | $(BUILD_DIR)
	$$(CC) $$(CFLAGS) -DLANGUAGE_ID=$(call lang_id,$(1)) -o $$@ $$(filter %.c %.S,$$^) $$(LDLIBS)
endef

$(foreach lang,$(LANGUAGES),$(eval $(call BUILD_LANGUAGE,$(lang))))

clean:
	rm -rf $(BUILD_DIR) $(INTERMEDIATE_DIR)

test: $(BUILD_DIR)/syslang-zh-Hans.elf
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^

$(BUILD_DIR)/syslang-probe.elf: diagnostics/probe.c src/syslang_log.h $(ELFLDR_DIR)/elfldr.c $(ELFLDR_DIR)/pt.c $(ELFLDR_DIR)/thread_bootstrap.S $(ELFLDR_DIR)/thread_bootstrap.h Makefile $(BUILD_CONFIG) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $(filter %.c %.S,$^) $(LDLIBS) -lSceRegMgr

$(BUILD_DIR)/test-bootstrap: diagnostics/test_bootstrap.c diagnostics/test_bootstrap.S $(ELFLDR_DIR)/thread_bootstrap.S $(ELFLDR_DIR)/thread_bootstrap.h | $(BUILD_DIR)
	$(HOST_CC) -Wall -Werror -O2 -mavx -I$(ELFLDR_DIR) $(filter-out %.h,$^) -o $@

.PHONY: check-bootstrap
check-bootstrap: $(BUILD_DIR)/test-bootstrap
	$<

$(BUILD_DIR)/test-pt: diagnostics/test_pt.c diagnostics/test_pt_platform.h $(ELFLDR_DIR)/pt.c src/syslang_log.h | $(BUILD_DIR)
	$(HOST_CC) -Wall -Werror -O2 -DSYSLANG_LOGGING=1 diagnostics/test_pt.c -o $@

.PHONY: check-pt
check-pt: $(BUILD_DIR)/test-pt
	$<

$(BUILD_DIR)/test-injection: tests/test_injection.c tests/injection_platform.h $(ELFLDR_DIR)/elfldr.c $(ELFLDR_DIR)/elfldr.h $(ELFLDR_DIR)/thread_bootstrap.S $(ELFLDR_DIR)/thread_bootstrap.h src/hook_args.h src/syslang_log.h | $(BUILD_DIR)
	$(HOST_CC) -Wall -Werror -O2 -I$(ELFLDR_DIR) tests/test_injection.c $(ELFLDR_DIR)/thread_bootstrap.S -o $@

.PHONY: check-injection
check-injection: $(BUILD_DIR)/test-injection
	$<

.PHONY: check-hook
check-hook: $(HOOK_ELFS)
	python3 tests/check_hook.py $(HOOK_ELFS)
