# Go384 porting audit

## Implemented in this source state

- Linux `PACKET_AUXDATA` captures VLAN TCI and explicitly detects untagged
  packets.
- VLAN information survives IPv4/IPv6 reassembly and GTPv1-U decapsulation.
- A bounded `vlan.map`/`.ver` associates observed packet tuples with conntrack
  flows.
- Ambiguous tuples are not exported with a guessed VLAN ID.
- Known `vlan_id` values are included in `Flow.Key()` and Flow JSON.
- Package version, change notes and parity matrix are synchronized to Go384.

## Still outstanding

- `detection_guessed` and `detection_updated`, including the nDPI give-up/
  extra-packet lifecycle.
- Full nDPI 4.14/4.6 protocol, risk, master-protocol and registry parity.
- Additional Netify capture Layer-2 encapsulation paths (for example complete
  PPPoE/MPLS/QinQ handling), plugin/event lifecycle, and complete interface
  role/MAC mapping.
- Complete conntrack/NAT/flow-rekey/expiration semantics beyond the portions
  already ported.
- GTPv2 is marked as TODO in Netify Agent 4.5.13 `src/nd-capture.cpp` itself
  and is therefore not a 1:1 port of a finished reference path.
- VLAN capture on non-Linux platforms and cross-platform Layer-2 metadata.

## Not performed

No router installation or router tests. No code regression tests, no correction
round and no Go build. Source formatting uses `gofmt`; the ZIP check verifies
only archive readability.
