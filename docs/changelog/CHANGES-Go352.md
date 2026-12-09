# Go352 – Mixed-`any` Capture Parity

When `dns_iface` contains `any` and one or more named interfaces, the shell
capture binds `tcpdump -i any`, but the DNS/SNI readers still filter packet
records to the configured interface names. Native AF_PACKET likewise binds
the all-interface socket while retaining that per-interface filter. A lone
`any` remains unrestricted.

Explicit interface lists remain scoped to those interfaces, whether or not
the underlying capture device is the synthetic `any` device.

## Verification

Focused capture regressions cover the shell-selected all-interface device,
availability behavior, and effective reader filtering for mixed `any` lists.
Live OpenWrt capture remains unverified.
