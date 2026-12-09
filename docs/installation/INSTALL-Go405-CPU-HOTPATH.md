# Installation – Go405 CPU hot-path follow-up v2

This binary is statically linked for Linux ARMv7 (32-bit). It belongs to the
existing single-path service, in which capture and the aggregator run in the
same `trafficchartd` backend.

**Prerequisite:** The router is already running the matching single-path
version with `/etc/init.d/trafficchart`, which starts `/usr/bin/trafficchartd`.
This update does not require an init-script change. Do not install it over a
classic Go405 installation that runs a separate `trafficchartd capture`
process.

## Transfer the file

From the PC:

```sh
scp trafficchartd-go405-cpu-followup-v2-armv7 root@ROUTER:/tmp/trafficchartd-go405-cpu-followup-v2-armv7
```

Replace `ROUTER` with the host name or IP address.

## Install on the router

```sh
/etc/init.d/trafficchart stop
cp -p /usr/bin/trafficchartd /usr/bin/trafficchartd.before-cpu-followup-v2
install -m 0755 /tmp/trafficchartd-go405-cpu-followup-v2-armv7 /usr/bin/trafficchartd.new
mv /usr/bin/trafficchartd.new /usr/bin/trafficchartd
/etc/init.d/trafficchart start
```

## Rollback

```sh
/etc/init.d/trafficchart stop
cp -p /usr/bin/trafficchartd.before-cpu-followup-v2 /usr/bin/trafficchartd
/etc/init.d/trafficchart start
```

## Identity of the supplied binary

SHA-256:

```text
60b52b72ee20c38bcb51dc6ef9cf9866d954e6c896c7b0a29033b289a717c205
```

Built with `CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7`, statically linked;
ELF32 ARM EABI5.

This remains a performance candidate, not a production acceptance for the
R7800. Local microbenchmarks are not a substitute for an A/B run on the router.
