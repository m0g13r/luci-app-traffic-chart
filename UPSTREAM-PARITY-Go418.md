# Upstream-Parität Go418 – Capture-Default

Go418 ändert keine Protokollkennung und übernimmt keine nDPI-/Netify-Implementierung. Die Änderung betrifft ausschließlich die Admission Policy vor dem Userspace-Parser: statt sämtlicher TCP-/UDP-Pakete wird standardmäßig der bereits bestehende, feste Kandidaten-Portfilter verwendet. Der Full-Port-Modus bleibt explizit aktivierbar, um Erkennungen auf nicht standardisierten Ports zu ermöglichen.

Dies ist eine Traffic-Chart-Betriebseinstellung zur Begrenzung des Capture-Aufwands, keine Behauptung identischer Capture-Semantik zur vollständigen nDPI-Installation.
