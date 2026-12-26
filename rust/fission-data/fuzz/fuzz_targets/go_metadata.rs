//! Fuzz the Go pclntab, moduledata, build-info and runtime type parsers: no
//! input may panic, hang or allocate without bound.
#![no_main]

use fission_data::go::GoBinary;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(binary) = GoBinary::parse(data) {
        let _ = binary.functions();
        let _ = binary.types();
        let _ = binary.report();
    }
});
