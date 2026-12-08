CC          ?= gcc
AR          ?= ar
WARN_FLAGS  := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion
DEP_FLAGS   := -MMD -MP
INC_FLAGS   := -Iinclude

BASE_CFLAGS := $(WARN_FLAGS) $(DEP_FLAGS) $(INC_FLAGS)
REL_CFLAGS  := $(BASE_CFLAGS) -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
DBG_CFLAGS  := $(BASE_CFLAGS) -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer

LDLIBS      := -lsqlite3 -lsodium
REL_LDFLAGS := -pie -Wl,-z,relro,-z,now $(LDLIBS)
DBG_LDFLAGS := -fsanitize=address,undefined $(LDLIBS)

LIB_SRCS    := src/crypto.c src/db.c src/clipboard.c src/vault.c src/totp.c src/transfer.c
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

LIB_TARGET     := build/libcpass.a
DBG_LIB_TARGET := build/debug/libcpass.a
TARGET         := cpass
DBG_TARGET     := cpass_debug
TEST_TARGET    := build/test/test_vault

PREFIX      ?= $(HOME)/.local
BINDIR      := $(DESTDIR)$(PREFIX)/bin

.PHONY: all lib debug test install uninstall clean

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

test: $(TEST_TARGET)
	./$(TEST_TARGET)

$(TEST_TARGET): $(TEST_OBJ) $(DBG_LIB_TARGET)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_OBJ) $(DBG_LIB_TARGET) $(DBG_LDFLAGS)

build/test/test_vault.o: $(TEST_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

install: $(TARGET)
	install -d "$(BINDIR)"
	install -m 0755 $(TARGET) "$(BINDIR)/$(TARGET)"

uninstall:
	rm -f "$(BINDIR)/$(TARGET)"

clean:
	rm -f $(MAIN_OBJ) $(MAIN_DEP) $(TARGET) $(DBG_TARGET)
	rm -rf build

-include $(MAIN_DEP) $(LIB_DEPS) $(DBG_MAIN_DEP) $(DBG_LIB_DEPS) $(TEST_DEP)
