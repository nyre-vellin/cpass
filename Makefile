CC      ?= gcc
CFLAGS  := -std=c11 -Wall -Wextra -Wpedantic -Iinclude -O2
LDFLAGS := -lsqlite3 -lsodium

SRCS    := src/main.c src/crypto.c src/db.c
OBJS    := $(SRCS:.c=.o)
TARGET  := cpass

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET) $(TARGET)_debug
