CC          ?= gcc
AR          ?= ar
LTO         ?= 1
NATIVE      ?= 0

WARN_FLAGS  := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion
DEP_FLAGS   := -MMD -MP
INC_FLAGS   := -Iinclude

OPT_CFLAGS  := -O3
LTO_LDFLAGS :=
ifeq ($(LTO),1)
OPT_CFLAGS  += -flto=auto -ffat-lto-objects
LTO_LDFLAGS += -flto=auto
endif
ifeq ($(NATIVE),1)
OPT_CFLAGS  += -march=native
endif

BASE_CFLAGS := $(WARN_FLAGS) $(DEP_FLAGS) $(INC_FLAGS)
REL_CFLAGS  := $(BASE_CFLAGS) $(OPT_CFLAGS) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
DBG_CFLAGS  := $(BASE_CFLAGS) -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer

LDLIBS      := -lsqlite3 -lsodium
REL_LDFLAGS := -pie -Wl,-z,relro,-z,now $(LTO_LDFLAGS) $(LDLIBS)
DBG_LDFLAGS := -fsanitize=address,undefined $(LDLIBS)

LIB_SRCS    := src/crypto.c src/db.c src/clipboard.c src/vault.c src/totp.c src/transfer.c src/runtime.c src/session.c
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

TUI_SRCS     := tui/term.c tui/tui_util.c tui/tui_main.c
TUI_OBJS     := $(patsubst tui/%.c,build/tui/%.o,$(TUI_SRCS))
TUI_DEPS     := $(TUI_OBJS:.o=.d)
DBG_TUI_OBJS := $(patsubst tui/%.c,build/debug/tui/%.o,$(TUI_SRCS))
DBG_TUI_DEPS := $(DBG_TUI_OBJS:.o=.d)

LIB_TARGET      := build/libcpass.a
DBG_LIB_TARGET  := build/debug/libcpass.a
TARGET          := cpass
DBG_TARGET      := cpass_debug
TUI_TARGET      := cpass-tui
DBG_TUI_TARGET  := cpass-tui-debug
TEST_TARGET     := build/test/test_vault
TEST_TUI_TARGET := build/test/test_tui

PREFIX      ?= $(HOME)/.local
BINDIR      := $(DESTDIR)$(PREFIX)/bin

.PHONY: all lib debug test test-tui tui tui-debug install install-tui uninstall clean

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

test: $(TEST_TARGET) $(TEST_TUI_TARGET)
	./$(TEST_TARGET)
	./$(TEST_TUI_TARGET)

test-tui: $(TEST_TUI_TARGET)
	./$(TEST_TUI_TARGET)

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

install: $(TARGET)
	install -d "$(BINDIR)"
	install -m 0755 $(TARGET) "$(BINDIR)/$(TARGET)"

install-tui: $(TUI_TARGET)
	install -d "$(BINDIR)"
	install -m 0755 $(TUI_TARGET) "$(BINDIR)/$(TUI_TARGET)"

uninstall:
	rm -f "$(BINDIR)/$(TARGET)" "$(BINDIR)/$(TUI_TARGET)"

clean:
	rm -f $(MAIN_OBJ) $(MAIN_DEP) $(TARGET) $(DBG_TARGET) $(TUI_TARGET) $(DBG_TUI_TARGET)
	rm -rf build

-include $(MAIN_DEP) $(LIB_DEPS) $(DBG_MAIN_DEP) $(DBG_LIB_DEPS) $(TEST_DEP) $(TEST_TUI_DEP) $(TUI_DEPS) $(DBG_TUI_DEPS)
