# Go405 single-path – validation

The architecture review for the integrated single-path state is described in
`ARCHITECTURE-Go405-INTEGRATED-CANDIDATE.md`. The current CPU hot-path change
scope and the checks actually performed are recorded in
`CPU-HOTPATH-OPTIMIZATION.md` and `VALIDATION-Go405-CPU-HOTPATH.md`.

The complete `internal/traffic` test suite was not counted as passed. No live
capture test on the R7800, OpenWrt SDK/IPK build or CPU A/B run on the R7800
was performed. No percentage reduction in whole-system CPU usage is claimed.
