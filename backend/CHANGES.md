# CHRONOS backend changes for cef7286

Extract at the project root alongside Makefile. Merge the backend folder and replace the eight matching C source/header files. Keep the other backend files. Rebuild with build_windows.bat or make. Restart the backend. No frontend rebuild is needed for a local run.

## Metric definitions

- Peak Fail Velocity shows the largest number of failed authentications from one tracked IP in the last 12 seconds. The oldest boundary is excluded. A timestamp FIFO expires events. The monotonic deque is rebuilt from the session counts when failures expire. This costs O(table capacity + expired events) on an expiry batch. Risk scoring and rule evaluation still use cumulative failure counts.
- The dashboard reads kpis.total_anomalies. It now counts anomalous events in the last 60 one-second buckets, including the current second. Consumers needing the previous cumulative value should use kpis.anomalies_since_reset.
- Reset returns to six sample events and three historical blocks, including two initial anomaly events. Background telemetry resumes immediately. Quarantine is a simulation.

## Complexity

- Indexed heap updates are O(log n) after session lookup. Top-K snapshots copy the heap and extract K items in O(n + K log n). Each tracked hash slot owns one possible heap position.
- A segment tree query or one bucket rotation costs O(log W). Advancing d seconds takes O(d log W) for gaps shorter than W. At least W seconds of inactivity clears all buckets in O(W). Logical bucket 0 is oldest and 59 is newest.

## Regression checks

From the repository root in PowerShell with MinGW GCC available, run the following commands. The test includes the engine source itself for deterministic window checks.

    $core = Get-ChildItem backend/src/*.c | Where-Object { $_.BaseName -notin 'main','server','siem_engine' }
    gcc -std=c11 -O2 -Wall -Wextra $core.FullName backend/tests/regression.c -o regression.exe -lws2_32
    .\regression.exe | ConvertFrom-Json | Select-Object -ExpandProperty kpis

Expect exit code 0 and a final snapshot with zero active anomalies and two since reset.
