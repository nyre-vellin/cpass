CC          ?= gcc
AR          ?= ar
LTO         ?= 1
NATIVE      ?= 0
STATIC      ?= 0
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
RESOLVED_VERSION := $(if $(strip $(VERSION)),$(VERSION),dev)
EXTRA_CFLAGS  ?=
EXTRA_LDFLAGS ?=

WARN_FLAGS  := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion
DEP_FLAGS   := -MMD -MP
INC_FLAGS   := -Iinclude

OPT_CFLAGS  := -O3
LTO_LDFLAGS :=
ifeq ($(LTO),1)
OPT_CFLAGS  += -flto=auto -ffat-lto-objects
LTO_LDFLAGS += -flto=auto
endif

LDLIBS      := -lsqlite3 -lsodium

ifeq ($(STATIC),1)
ifneq ($(NATIVE),0)
$(warning STATIC=1 forces portable architecture flags; ignoring NATIVE=$(NATIVE))
override NATIVE := 0
endif
REL_PIE_CFLAGS :=
STATIC_LIBS    := $(shell pkg-config --static --libs sqlite3 libsodium 2>/dev/null || echo "-lsqlite3 -lsodium -lm -lpthread")
REL_LDFLAGS    := -static -Wl,-z,relro,-z,now $(LTO_LDFLAGS) $(EXTRA_LDFLAGS) $(STATIC_LIBS)
else
ifeq ($(NATIVE),1)
OPT_CFLAGS     += -march=native
endif
REL_PIE_CFLAGS := -fPIE
REL_LDFLAGS    := -pie -Wl,-z,relro,-z,now $(LTO_LDFLAGS) $(EXTRA_LDFLAGS) $(LDLIBS)
endif

BASE_CFLAGS := $(WARN_FLAGS) $(DEP_FLAGS) $(INC_FLAGS) -DLOCKFAST_VERSION=\"$(RESOLVED_VERSION)\"
REL_CFLAGS  := $(BASE_CFLAGS) $(OPT_CFLAGS) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong $(REL_PIE_CFLAGS) $(EXTRA_CFLAGS)
DBG_CFLAGS  := $(BASE_CFLAGS) -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer

DBG_LDFLAGS := -fsanitize=address,undefined $(LDLIBS)

LIB_SRCS    := src/crypto.c src/bw_crypto.c src/pgp_sym.c src/proton_crypto.c src/zip_mini.c src/sss.c src/db.c src/clipboard.c src/vault.c src/totp.c src/transfer.c src/transfer_json.c src/transfer_proton.c src/runtime.c src/sandbox.c src/session.c src/agent_client.c
LIB_OBJS    := $(patsubst src/%.c,build/lib/%.o,$(LIB_SRCS))
LIB_DEPS    := $(LIB_OBJS:.o=.d)

MAIN_SRC    := src/main.c
MAIN_OBJ    := src/main.o
MAIN_DEP    := src/main.d

DBG_LIB_OBJS := $(patsubst src/%.c,build/debug/lib/%.o,$(LIB_SRCS))
DBG_LIB_DEPS := $(DBG_LIB_OBJS:.o=.d)
DBG_MAIN_OBJ := build/debug/main.o
DBG_MAIN_DEP := build/debug/main.d

TEST_SRC    := tests/test_vault.c
TEST_OBJ    := build/test/test_vault.o
TEST_DEP    := build/test/test_vault.d

TEST_TUI_SRC := tests/test_tui.c
TEST_TUI_OBJ := build/test/test_tui.o
TEST_TUI_DEP := build/test/test_tui.d

TEST_AGENT_SRC := tests/test_agent.c
TEST_AGENT_OBJ := build/test/test_agent.o
TEST_AGENT_DEP := build/test/test_agent.d

TEST_BW_CRYPTO_SRC := tests/test_bw_crypto.c
TEST_BW_CRYPTO_OBJ := build/test/test_bw_crypto.o
TEST_BW_CRYPTO_DEP := build/test/test_bw_crypto.d

TEST_PROTON_CRYPTO_SRC := tests/test_proton_crypto.c
TEST_PROTON_CRYPTO_OBJ := build/test/test_proton_crypto.o
TEST_PROTON_CRYPTO_DEP := build/test/test_proton_crypto.d

TEST_PGP_SYM_SRC := tests/test_pgp_sym.c
TEST_PGP_SYM_OBJ := build/test/test_pgp_sym.o
TEST_PGP_SYM_DEP := build/test/test_pgp_sym.d

TEST_SSS_SRC := tests/test_sss.c
TEST_SSS_OBJ := build/test/test_sss.o
TEST_SSS_DEP := build/test/test_sss.d

TUI_SRCS     := tui/term.c tui/tui_util.c tui/tui_main.c
TUI_OBJS     := $(patsubst tui/%.c,build/tui/%.o,$(TUI_SRCS))
TUI_DEPS     := $(TUI_OBJS:.o=.d)
DBG_TUI_OBJS := $(patsubst tui/%.c,build/debug/tui/%.o,$(TUI_SRCS))
DBG_TUI_DEPS := $(DBG_TUI_OBJS:.o=.d)

AGENT_SRC    := agent/agent_main.c
AGENT_OBJ    := build/agent/agent_main.o
AGENT_DEP    := $(AGENT_OBJ:.o=.d)
DBG_AGENT_OBJ := build/debug/agent/agent_main.o
DBG_AGENT_DEP := $(DBG_AGENT_OBJ:.o=.d)

LIB_TARGET        := build/liblockfast.a
DBG_LIB_TARGET    := build/debug/liblockfast.a
TARGET            := lockfast
DBG_TARGET        := lockfast_debug
TUI_TARGET        := lockfast-tui
DBG_TUI_TARGET    := lockfast-tui-debug
AGENT_TARGET      := lockfast-agent
DBG_AGENT_TARGET  := lockfast-agent-debug
TEST_TARGET           := build/test/test_vault
TEST_TUI_TARGET       := build/test/test_tui
TEST_AGENT_TARGET     := build/test/test_agent
TEST_BW_CRYPTO_TARGET     := build/test/test_bw_crypto
TEST_PROTON_CRYPTO_TARGET := build/test/test_proton_crypto
TEST_PGP_SYM_TARGET       := build/test/test_pgp_sym
TEST_SSS_TARGET           := build/test/test_sss

DESTDIR     ?=
PREFIX      ?= $(HOME)/.local
BINDIR      := $(DESTDIR)$(PREFIX)/bin

FUZZ_CC         ?= clang
FUZZ_TIME       ?= 3
FUZZ_CFLAGS     := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Iinclude -Itui -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer
FUZZ_LIB_CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -MMD -MP -Iinclude -Itui -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer
FUZZ_LIB_OBJS   := $(patsubst src/%.c,build/fuzz/lib/%.o,$(LIB_SRCS)) build/fuzz/lib/term.o build/fuzz/lib/tui_util.o
FUZZ_LIB_DEPS   := $(FUZZ_LIB_OBJS:.o=.d)
FUZZ_TARGET_SRCS := fuzz/fuzz_totp.c fuzz/fuzz_tui.c fuzz/fuzz_bw_json.c fuzz/fuzz_csv.c fuzz/fuzz_lockfast_backup.c fuzz/fuzz_bw_enc.c fuzz/fuzz_proton.c fuzz/fuzz_pgp.c fuzz/fuzz_sss.c
FUZZ_TARGETS    := $(patsubst fuzz/%.c,build/fuzz/%,$(FUZZ_TARGET_SRCS))

.PHONY: all lib debug test test-tui test-agent test-bw-crypto test-proton-crypto test-pgp-sym test-sss tui tui-debug agent agent-debug fuzz fuzz-smoke install install-tui install-agent uninstall clean

all: $(TARGET)

lib: $(LIB_TARGET)

$(LIB_TARGET): $(LIB_OBJS)
	@mkdir -p $(dir $@)
	rm -f $@
	$(AR) rcs $@ $^

$(DBG_LIB_TARGET): $(DBG_LIB_OBJS)
	@mkdir -p $(dir $@)
	rm -f $@
	$(AR) rcs $@ $^

$(TARGET): $(MAIN_OBJ) $(LIB_TARGET)
	$(CC) -o $@ $(MAIN_OBJ) $(LIB_TARGET) $(REL_LDFLAGS)

src/%.o: src/%.c
	$(CC) $(REL_CFLAGS) -c $< -o $@

build/lib/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(REL_CFLAGS) -c $< -o $@

debug: $(DBG_TARGET)

$(DBG_TARGET): $(DBG_MAIN_OBJ) $(DBG_LIB_TARGET)
	$(CC) -o $@ $(DBG_MAIN_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/debug/main.o: src/main.c
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

build/debug/lib/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

test: $(TEST_TARGET) $(TEST_TUI_TARGET) $(TEST_AGENT_TARGET) $(TEST_BW_CRYPTO_TARGET) $(TEST_PROTON_CRYPTO_TARGET) $(TEST_PGP_SYM_TARGET) $(TEST_SSS_TARGET) $(DBG_TARGET) $(DBG_AGENT_TARGET)
	./$(TEST_TARGET)
	./$(TEST_TUI_TARGET)
	./$(TEST_AGENT_TARGET)
	./$(TEST_BW_CRYPTO_TARGET)
	./$(TEST_PROTON_CRYPTO_TARGET)
	./$(TEST_PGP_SYM_TARGET)
	./$(TEST_SSS_TARGET)

test-tui: $(TEST_TUI_TARGET)
	./$(TEST_TUI_TARGET)

test-agent: $(TEST_AGENT_TARGET) $(DBG_TARGET) $(DBG_AGENT_TARGET)
	./$(TEST_AGENT_TARGET)

test-bw-crypto: $(TEST_BW_CRYPTO_TARGET)
	./$(TEST_BW_CRYPTO_TARGET)

test-proton-crypto: $(TEST_PROTON_CRYPTO_TARGET)
	./$(TEST_PROTON_CRYPTO_TARGET)

test-pgp-sym: $(TEST_PGP_SYM_TARGET)
	./$(TEST_PGP_SYM_TARGET)

test-sss: $(TEST_SSS_TARGET)
	./$(TEST_SSS_TARGET)

$(TEST_TARGET): $(TEST_OBJ) $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_vault.o: $(TEST_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

$(TEST_TUI_TARGET): $(TEST_TUI_OBJ) build/debug/tui/term.o build/debug/tui/tui_util.o $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_TUI_OBJ) build/debug/tui/term.o build/debug/tui/tui_util.o $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_tui.o: $(TEST_TUI_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -Itui -c $< -o $@

$(TEST_AGENT_TARGET): $(TEST_AGENT_OBJ) $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_AGENT_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_agent.o: $(TEST_AGENT_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

$(TEST_BW_CRYPTO_TARGET): $(TEST_BW_CRYPTO_OBJ) $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_BW_CRYPTO_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_bw_crypto.o: $(TEST_BW_CRYPTO_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

$(TEST_PROTON_CRYPTO_TARGET): $(TEST_PROTON_CRYPTO_OBJ) $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_PROTON_CRYPTO_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_proton_crypto.o: $(TEST_PROTON_CRYPTO_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

$(TEST_PGP_SYM_TARGET): $(TEST_PGP_SYM_OBJ) $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_PGP_SYM_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_pgp_sym.o: $(TEST_PGP_SYM_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

$(TEST_SSS_TARGET): $(TEST_SSS_OBJ) $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_SSS_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_sss.o: $(TEST_SSS_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

tui: $(TUI_TARGET)

$(TUI_TARGET): $(TUI_OBJS) $(LIB_TARGET)
	$(CC) -o $@ $(TUI_OBJS) $(LIB_TARGET) $(REL_LDFLAGS)

build/tui/%.o: tui/%.c
	@mkdir -p $(dir $@)
	$(CC) $(REL_CFLAGS) -Itui -c $< -o $@

tui-debug: $(DBG_TUI_TARGET)

$(DBG_TUI_TARGET): $(DBG_TUI_OBJS) $(DBG_LIB_TARGET)
	$(CC) -o $@ $(DBG_TUI_OBJS) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/debug/tui/%.o: tui/%.c
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -Itui -c $< -o $@

agent: $(AGENT_TARGET)

$(AGENT_TARGET): $(AGENT_OBJ) $(LIB_TARGET)
	$(CC) -o $@ $(AGENT_OBJ) $(LIB_TARGET) $(REL_LDFLAGS)

build/agent/agent_main.o: $(AGENT_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(REL_CFLAGS) -c $< -o $@

agent-debug: $(DBG_AGENT_TARGET)

$(DBG_AGENT_TARGET): $(DBG_AGENT_OBJ) $(DBG_LIB_TARGET)
	$(CC) -o $@ $(DBG_AGENT_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/debug/agent/agent_main.o: $(AGENT_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

fuzz: $(FUZZ_TARGETS)

fuzz-smoke: $(FUZZ_TARGETS)
	@mkdir -p build/fuzz/work/totp build/fuzz/work/tui build/fuzz/work/bw_json build/fuzz/work/csv build/fuzz/work/lockfast_backup build/fuzz/work/bw_enc build/fuzz/work/proton build/fuzz/work/pgp build/fuzz/work/sss
	./build/fuzz/fuzz_totp build/fuzz/work/totp fuzz/corpus/totp -artifact_prefix=build/fuzz/work/totp/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_tui build/fuzz/work/tui fuzz/corpus/tui -artifact_prefix=build/fuzz/work/tui/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_bw_json build/fuzz/work/bw_json fuzz/corpus/bw_json -artifact_prefix=build/fuzz/work/bw_json/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_csv build/fuzz/work/csv fuzz/corpus/csv -artifact_prefix=build/fuzz/work/csv/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_lockfast_backup build/fuzz/work/lockfast_backup fuzz/corpus/lockfast_backup -artifact_prefix=build/fuzz/work/lockfast_backup/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_bw_enc build/fuzz/work/bw_enc fuzz/corpus/bw_enc -artifact_prefix=build/fuzz/work/bw_enc/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_proton build/fuzz/work/proton fuzz/corpus/proton -artifact_prefix=build/fuzz/work/proton/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_pgp build/fuzz/work/pgp fuzz/corpus/pgp -artifact_prefix=build/fuzz/work/pgp/ -max_total_time=$(FUZZ_TIME) -max_len=16384
	./build/fuzz/fuzz_sss build/fuzz/work/sss fuzz/corpus/sss -artifact_prefix=build/fuzz/work/sss/ -max_total_time=$(FUZZ_TIME) -max_len=16384

build/fuzz/lib/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_LIB_CFLAGS) -c $< -o $@

build/fuzz/lib/term.o: tui/term.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_LIB_CFLAGS) -c $< -o $@

build/fuzz/lib/tui_util.o: tui/tui_util.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_LIB_CFLAGS) -c $< -o $@

build/fuzz/%: fuzz/%.c $(FUZZ_LIB_OBJS)
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) $< $(FUZZ_LIB_OBJS) -o $@ $(LDLIBS)

install: $(TARGET)
	install -d "$(BINDIR)"
	install -m 0755 $(TARGET) "$(BINDIR)/$(TARGET)"

install-tui: $(TUI_TARGET)
	install -d "$(BINDIR)"
	install -m 0755 $(TUI_TARGET) "$(BINDIR)/$(TUI_TARGET)"

install-agent: $(AGENT_TARGET)
	install -d "$(BINDIR)"
	install -m 0755 $(AGENT_TARGET) "$(BINDIR)/$(AGENT_TARGET)"

uninstall:
	rm -f "$(BINDIR)/$(TARGET)" "$(BINDIR)/$(TUI_TARGET)" "$(BINDIR)/$(AGENT_TARGET)"

clean:
	rm -f $(MAIN_OBJ) $(MAIN_DEP) $(TARGET) $(DBG_TARGET) $(TUI_TARGET) $(DBG_TUI_TARGET) $(AGENT_TARGET) $(DBG_AGENT_TARGET)
	rm -rf build

-include $(MAIN_DEP) $(LIB_DEPS) $(DBG_MAIN_DEP) $(DBG_LIB_DEPS) $(TEST_DEP) $(TEST_TUI_DEP) $(TEST_AGENT_DEP) $(TEST_BW_CRYPTO_DEP) $(TEST_PROTON_CRYPTO_DEP) $(TEST_PGP_SYM_DEP) $(TEST_SSS_DEP) $(TUI_DEPS) $(DBG_TUI_DEPS) $(AGENT_DEP) $(DBG_AGENT_DEP) $(FUZZ_LIB_DEPS)
