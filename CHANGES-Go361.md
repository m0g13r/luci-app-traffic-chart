# Go361 – LINE Call IPv4 signatures

Ported nDPI 4.14's IPv4-only LINE Call packet signatures and the built-in LINE
IPv4 network prefixes that gate them. The generic bidirectional packet-counter
heuristic remains the fallback. The IPv6 LINE prefix is intentionally not
used by these signatures because the nDPI code guards them with `packet->iph`
(IPv4 only).

Focused tests cover every signature form, the Netify LINE_CALL map output, and
the IPv4 address gate. Other LINE protocol IP guessing and IPv6-specific
classification remain separate.
