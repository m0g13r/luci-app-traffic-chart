# Go356 – AF_PACKET filter fallback

If the optimized classic-BPF packet filter cannot be attached, capture now
tries a smaller filter that admits IPv4 and IPv6 packets. It also switches all
sockets to that fallback if a later dynamic UDP-filter update is rejected.
This keeps Go-side DNS, TLS metadata, and native DPI processing available on
kernels that reject the optimized filter, while logging the fallback. The
broader filter can increase packet-processing load.

Dynamic UDP-port snapshots continue to update in fallback mode without
replacing the IP-only filter: that filter already admits the TFTP reply ports.
Regression coverage checks IPv4/IPv6 admission and rejection of empty or
unknown-version packets, and confirms a failed dynamic update switches every
capture socket to the fallback.

This does not verify privileged live capture or OpenWrt driver behavior.
