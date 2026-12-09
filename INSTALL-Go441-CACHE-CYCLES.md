# Go441 – Installation und Upgrade

Go441 enthält den Cache-Retention-Fix gegenüber Go440. Die öffentliche
Datenstruktur `Flow` und persistierte Datenformate bleiben unverändert.

Der Release-Build für OpenWrt verwendet weiterhin den vorhandenen
Package-Mechanismus und die Target-Architektur des installierten SDK/Feeds.
Der statische ARMv7-Build in diesem Paket ist ein separates Host-Artefakt und
kein Ersatz für einen echten OpenWrt-SDK-/IPK-Build.

Vor einem produktiven Upgrade auf dem Router sind ein passender echter
OpenWrt-SDK-Build, die Installation des daraus erzeugten IPK und ein
Live-Test auf dem Zielgerät separat durchzuführen. Diese Hardware-Schritte
werden durch die lokalen Tests nicht simuliert oder als bestanden ausgegeben.
