# CHRONOS SIEM

**Real-Time Log-Streaming SIEM & Brute-Force Anomaly Detector**
Built for **CS233AI — Data Structures & Applications (Experiential Learning)**.

## Architecture Overview

- **Backend (`/backend`)**: Pure **C11** with zero external libraries — compiles in one command with standard `gcc` (Winsock2 on Windows, POSIX sockets + pthreads on Linux/macOS). Runs an embedded HTTP/1.1 + CORS + JSON + SSE (`/api/stream`) server on `http://localhost:8080`.
- **Frontend (`/frontend`)**: React + TypeScript + Vite + Tailwind CSS + Three.js (`@react-three/fiber`, `@react-three/drei`) + GSAP (`ScrollTrigger`) + Lenis inertial scrolling.

### Implemented C11 Data Structures (`/backend/src/`)

| Unit | File | Data Structure | Purpose in CHRONOS SIEM |
| :--- | :--- | :--- | :--- |
| Unit III | `ring_buffer.c/.h` | Circular Queue + Monotonic Deque | High-speed log ingestion + sliding-window max fail velocity |
| Unit I | `linked_list.c/.h` | Doubly Linked List + Circular Linked List | Per-IP chronological history + round-robin sensor ingestion |
| Unit II & IV | `stack_expr.c/.h` | Linked-List Stack + Infix→Postfix + Expression Tree | Analyst Undo/Redo IP-ban stack + SIEM rule AST evaluator |
| Unit V | `hash_table.c/.h` | Open-Addressing Double Hashing | `O(1)` avg IPv4 → session stats with collision & load-factor tracking |
| Unit V | `trie.c/.h` | Prefix Trie | Fast malicious URL, SSH username, and payload signature scanning |
| Unit V | `heap.c/.h` | Binary Max-Heap Priority Queue | Real-time Top-K Threat Actors ranked by dynamic risk score |
| Part B #1 | `rbtree.c/.h` | Red-Black Tree (Left/Right rotations + fixup) | Quarantined/blocked IP registry with guaranteed `O(log n)` ops |
| Part B #2 | `segtree.c/.h` | Segment Tree (60-second rolling window) | `O(log W)` range-sum & range-max anomaly queries over `[t1, t2]` |
| Part B #3 | `skiplist.c/.h` | Multi-Level Probabilistic Skip List | `O(log n)` forensic lookup of high-severity alerts by timestamp |
| Unit V + Part B #4 | `graph.c/.h` | Directed Adjacency-List Graph + BFS/DFS + Tarjan SCC | Attack topology & cyclic botnet ring / lateral movement detection |

---

## Quick Start (2 Steps)

### Step 1 — Compile & Run the C11 Backend (`http://localhost:8080`)

**Windows (MinGW GCC):**
```bat
build_windows.bat
backend\chronos_siem.exe
```

**Linux / macOS:**
```bash
make
./backend/chronos_siem
```

### Step 2 — Run the React + Three.js Frontend (`http://localhost:5173`)

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser. The dashboard connects automatically to `http://localhost:8080/api/stream` via Server-Sent Events (SSE).

---

## Backend API Endpoints

- `GET /api/state` — Full JSON telemetry snapshot across all 10 C data structures.
- `GET /api/stream` — Real-time Server-Sent Events (SSE) stream pushing live updates.
- `POST /api/simulate` — Injects `{ "mode": "normal" | "ssh_bruteforce" | "credential_stuffing" | "botnet_ring" | "burst" | "reset" }`.
- `POST /api/query/range` — Queries the C Segment Tree for `{ "start": 10, "end": 45 }`.
- `POST /api/rule/eval` — Compiles & evaluates `{ "expr": "(fails > 5 & risk >= 70)" }` via Stack → Expression Tree.
- `POST /api/block`, `POST /api/unblock`, `POST /api/undo`, `POST /api/redo` — Red-Black Tree quarantine & Undo/Redo Stack operations.

---

## Deploy on Render (Docker Web Service)

This repository includes [Dockerfile](Dockerfile), [render.yaml](render.yaml), and [deploy/](deploy/) so Render compiles the C11 backend on Linux (`gcc`), builds the React + Three.js bundle (`vite build`), and serves both behind Nginx on a single URL:

1. Push this project to a GitHub repository:
   ```bash
   git init
   git add .
   git commit -m "Initial CHRONOS SIEM release"
   git branch -M main
   git remote add origin https://github.com/<your-username>/chronos-siem.git
   git push -u origin main
   ```
2. Open [Render Dashboard](https://dashboard.render.com/), click **New + → Blueprint** (or **New + → Web Service**), and connect your GitHub repo.
3. Render automatically detects `render.yaml` (`runtime: docker`, `healthCheckPath: /api/health`). Click **Apply** / **Create Web Service**.
4. Once live, open your `https://<service>.onrender.com` URL — both the 3D frontend and `/api/stream` SSE C11 engine run together on the same origin.
