# Go build- and runtime dependencies

## Direct Go module dependencies

There are no direct third-party Go module dependencies in Go432.

`go.mod` declares only the module path and `go 1.22`; `go.sum` is empty. The
backend builds with the Go standard library, `CGO_ENABLED=0`, `GOPROXY=off`
and `GOSUMDB=off`. The OpenWrt package recipe does not need a third-party module
cache, Go proxy, SumDB access, vendored source archive or patch-application step.

## OpenWrt package dependencies

The package uses the Go host compiler selected by the installed OpenWrt Go
feed. Target architecture and ABI values are passed through from that feed;
the recipe does not infer a board-specific architecture. OpenWrt 24.10 remains
the minimum supported release. Runtime package dependencies are documented in
`../openwrt/DEPENDENCIES.md`.

## Removed with Go429

The following build-time components are no longer part of the project:

- `github.com/corazawaf/libinjection-go` and its `go.sum` checksums
- `go/third_party/goproxy/` and the local module-cache fallback
- `prepare-hardened-libinjection.sh` and LibInjection security patch files
- all HTTP URL/query risk inspection helpers that consumed the dependency

Historical Go376–Go428 notes may mention these components because they describe
older releases; they are not dependencies of Go432.

## Reproducible checks

```sh
cd go
GOPROXY=off GOSUMDB=off go list -deps ./...
CGO_ENABLED=0 GOPROXY=off GOSUMDB=off go build ./...
CGO_ENABLED=0 GOPROXY=off GOSUMDB=off go vet ./...
```
