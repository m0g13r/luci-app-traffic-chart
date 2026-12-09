# Go438 – Conntrack-Payload-Speicherbenchmark

Command:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=2 \
  go test -p=1 ./internal/traffic -run '^$' \
  -bench '^BenchmarkConntrackCanonicalPayloadStorage1000Entries$' \
  -benchmem -count=3 -benchtime=500ms
```

Linux/amd64, Intel Xeon Platinum 8573C:

| Variante | Run 1 | Run 2 | Run 3 | Median |
|---|---:|---:|---:|---:|
| Ein Slice: ns/op | 182.084 | 190.050 | 172.485 | 182.084 |
| Shared blocks: ns/op | 160.281 | 177.357 | 172.347 | 172.347 |
| Ein Slice: B/op | 224.001 | 224.000 | 224.000 | 224.000 |
| Shared blocks: B/op | 218.784 | 218.784 | 218.784 | 218.784 |
| Ein Slice: allocs/op | 1.000 | 1.000 | 1.000 | 1.000 |
| Shared blocks: allocs/op | 106 | 106 | 106 | 106 |

Die gemessenen Byte-Allokationen sinken um 5.216 B/op (2,3 %), die Zahl der
Allokationen um 894/op (89,4 %). Die Laufzeitmessung ist auf den isolierten
Speicherpfad beschränkt; sie erlaubt keine Aussage über den gesamten
Conntrack-Pollpfad oder RSS im laufenden Routerbetrieb.
