# Go402 – verworfener Performance-Versuch (nicht ausgeliefert)

Go402 war ein Zwischenversuch mit einer DPI-Map-Refresh-Drosselung und
Classic-BPF-Payload-Filtern für große TLS-Segmente/QUIC-Short-Header. Diese
Änderungen wurden nach Nutzerfeedback ausdrücklich verworfen: Sie konnten
Verkehr aus der Erkennung auslassen bzw. Intervalle verändern und stellten
keine verhaltensneutrale Optimierung dar.

**Keine der Go402-Payload-Drop-, QUIC-Short-Header- oder Refresh-Throttle-
Änderungen ist Bestandteil von Go403.** Der aktuelle Go403-Quellstand basiert
auf Go401 und enthält ausschließlich Implementierungsoptimierungen mit
unveränderter Paket-/Protokollabdeckung und unveränderten Zeitparametern.
