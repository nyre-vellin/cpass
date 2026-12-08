CC          ?= gcc
WARN_FLAGS  := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion
DEP_FLAGS   := -MMD -MP
INC_FLAGS   := -Iinclude

BASE_CFLAGS := $(WARN_FLAGS) $(DEP_FLAGS) $(INC_FLAGS)
REL_CFLAGS  := $(BASE_CFLAGS) -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
DBG_CFLAGS  := $(BASE_CFLAGS) -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer

LDLIBS      := -lsqlite3 -lsodium
REL_LDFLAGS := -pie -Wl,-z,relro,-z,now $(LDLIBS)
DBG_LDFLAGS := -fsanitize=address,undefined $(LDLIBS)

SRCS        := src/main.c src/crypto.c src/db.c
OBJS        := $(SRCS:.c=.o)
DEPS        := $(SRCS:.c=.d)

DBG_OBJS    := $(patsubst src/%.c,build/debug/%.o,$(SRCS))
DBG_DEPS    := $(DBG_OBJS:.o=.d)

TEST_SRCS   := tests/test_vault.c src/crypto.c src/db.c
TEST_OBJS   := $(patsubst %.c,build/test/%.o,$(TEST_SRCS))
TEST_DEPS   := $(TEST_OBJS:.o=.d)

TARGET      := cpass
DBG_TARGET  := cpass_debug
TEST_TARGET := build/test/test_vault

PREFIX      ?= $(HOME)/.local
BINDIR      := $(DESTDIR)$(PREFIX)/bin

.PHONY: all debug test install uninstall clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) -o $@ $(OBJS) $(REL_LDFLAGS)

src/%.o: src/%.c
	$(CC) $(REL_CFLAGS) -c $< -o $@

debug: $(DBG_TARGET)

$(DBG_TARGET): $(DBG_OBJS)
	$(CC) -o $@ $(DBG_OBJS) $(DBG_LDFLAGS)

build/debug/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

test: $(TEST_TARGET)
	./$(TEST_TARGET)

$(TEST_TARGET): $(TEST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) -o $@ $(TEST_OBJS) $(DBG_LDFLAGS)

build/test/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(DBG_CFLAGS) -c $< -o $@

install: $(TARGET)
	install -d "$(BINDIR)"
	install -m 0755 $(TARGET) "$(BINDIR)/$(TARGET)"

uninstall:
	rm -f "$(BINDIR)/$(TARGET)"

clean:
	rm -f $(OBJS) $(DEPS) $(TARGET) $(DBG_TARGET)
	rm -rf build

-include $(DEPS) $(DBG_DEPS) $(TEST_DEPS)
