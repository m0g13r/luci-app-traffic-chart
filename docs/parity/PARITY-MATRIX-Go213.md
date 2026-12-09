# Historical parity matrix Go213 – initial persistence-timeout port

Go213 introduced the isolated `trafficchartd persist` process boundary and
timeout/signal behavior. The initial state did not yet provide full shell
parity:

| Shell behavior | Initial Go213 state | Go214 correction |
|---|---|---|
| `tc_cfg PERSIST_TIMEOUT 10 int` | Read only `os.Getenv("PERSIST_TIMEOUT")`; ignored the global UCI option | UCI source `trafficchart.global.persist_timeout` plus environment-variable precedence |
| `TOUT`/`TOUT4` | Applied the deadline regardless of applet availability | Search `PATH`; without the `timeout` applet, no deadline is applied |
| No timeout applet | No original warning message | Logger warning when persistence targets are configured |
| Signal after deadline | Escalated from SIGTERM to SIGKILL after 250 ms | SIGTERM only; without `-k`, BusyBox continues waiting |
| Final history flush | Always assumed 4 s | 4 s only when `timeout` is found |

The corrected parity is documented in `PARITY-MATRIX-Go214.md`. Go213 is
documented as an intermediate state, not as a complete 1:1 acceptance.
