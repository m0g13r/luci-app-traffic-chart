# Go144 – OpenWrt startup and shell parity

Baseline: Go143. This step closes the four deviations explicitly identified
in the Go143 working state between the Go backend and the shipped
OpenWrt/BusyBox behavior.

Changes:

- `service_init.go`: `uciBool()` now reproduces `get_bool()` from OpenWrt
  `lib/functions.sh` exactly. Values are case-sensitive; leading and trailing
  whitespace is not trimmed. Unknown values use the supplied default.
- `config.go`: `loadGlobalUCI()` selects the section solely by its name,
  `global`, regardless of the UCI section type. This matches `config_get`/
  `config_get_bool`, which address the section by name in `rc.common`.
- `service_init.go` and `appstream.go`: socket-name validation now also
  permits `.sock`. The shell pattern `/var/run/netifyd/*.sock` followed by
  its character-class check permits an empty part before `.sock`.
- `service_init.go`: runtime-map cleanup now refuses directories even when
  they are empty. `os.Remove()` alone would remove an empty directory, whereas
  the original `rm -f` refuses directories. `Lstat` ensures that symlinks to
  directories are still removed as file entries.
- `service_init.go`: `/var/run/trafficchart` is created and set to `0700` only
  when `dns_names=1`. App-map removal happens first; missing runtime
  directories are harmless for `rm -f`.

New or extended regression tests:

- `TestUCIBoolMatchesOpenWrtGetBoolUnderBusyBox` compares Go evaluation of
  valid, invalid, uppercase and whitespace-containing values directly with
  `get_bool()` under BusyBox `sh`.
- `TestLoadGlobalUCISelectsGlobalBySectionNameNotType` checks type-independent
  selection of the section named `global`.
- `TestValidNetifySocketMatchesBusyBoxShellSelector` compares the Go rule with
  the socket `case` statement from `trafficchart-apps`.
- `TestPrepareServiceEmptyAppsMapDirectoryMatchesBusyBoxRMF` checks behavior
  for empty `apps.map` directories against BusyBox `rm -f`.
- Additional startup tests verify that the directory is created only in the
  DNS branch and that `.sock` is recognized.

Go144 is another parity step, not a complete acceptance. Real OpenWrt/Qualcomm
NSS runtime and hardware tests, external aggregator reference seeds, and full
kernel/iproute2/qdisc matrices are still required.
