CC ?= gcc
CFLAGS = -std=c11 -O2 -Wall -Wextra -Ibackend/src
SRCS = backend/src/common.c \
       backend/src/ring_buffer.c \
       backend/src/linked_list.c \
       backend/src/stack_expr.c \
       backend/src/hash_table.c \
       backend/src/trie.c \
       backend/src/heap.c \
       backend/src/rbtree.c \
       backend/src/segtree.c \
       backend/src/skiplist.c \
       backend/src/graph.c \
       backend/src/siem_engine.c \
       backend/src/server.c \
       backend/src/main.c

ifeq ($(OS),Windows_NT)
  TARGET = backend/chronos_siem.exe
  LDFLAGS = -lws2_32
else
  TARGET = backend/chronos_siem
  LDFLAGS = -lpthread
endif

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)

clean:
	rm -f backend/chronos_siem backend/chronos_siem.exe

.PHONY: all clean
