@echo off
echo [CHRONOS SIEM] Compiling C11 Backend with MinGW GCC...
gcc -std=c11 -O2 -Wall -Wextra -Ibackend/src ^
  backend/src/common.c ^
  backend/src/ring_buffer.c ^
  backend/src/linked_list.c ^
  backend/src/stack_expr.c ^
  backend/src/hash_table.c ^
  backend/src/trie.c ^
  backend/src/heap.c ^
  backend/src/rbtree.c ^
  backend/src/segtree.c ^
  backend/src/skiplist.c ^
  backend/src/graph.c ^
  backend/src/siem_engine.c ^
  backend/src/server.c ^
  backend/src/main.c ^
  -o backend/chronos_siem.exe -lws2_32

if %ERRORLEVEL% NEQ 0 (
  echo [CHRONOS SIEM] Build FAILED!
  exit /b %ERRORLEVEL%
)
echo [CHRONOS SIEM] Build SUCCEEDED: backend\chronos_siem.exe
