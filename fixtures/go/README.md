# Go metadata test fixtures

`fixture.go` is a small program owned by this repository. The Go metadata
tests (`rust/fission-data/tests/go_metadata.rs`) build it with the local Go
toolchain when one is available and compare the parsed pclntab functions,
source locations and stripped-binary handling with `go tool nm` and
`go tool addr2line`.

The synthetic ELF, pclntab, moduledata and runtime type fixtures are built in
the test from Go 1.20-1.27 structure layouts from `runtime/symtab.go`,
`runtime/runtime2.go` and `internal/abi/type.go`. They are synthetic bytes
owned by this repository, not binaries extracted from third-party programs.
No third-party binary is committed.

The fuzz seeds under `rust/fission-data/fuzz/seeds/go_metadata/` are generated
from the same synthetic builders by the test:
`GO_METADATA_UPDATE_FUZZ_SEEDS=1 cargo test --test go_metadata`.
