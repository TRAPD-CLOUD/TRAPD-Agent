#![no_main]

//! The run report and the catalog parse from untrusted bytes without panic,
//! and whatever parses re-serializes and parses back to the same value.

use libfuzzer_sys::fuzz_target;
use trapd_validation::{Catalog, RunMessage};

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = serde_json::from_slice::<RunMessage>(data) {
        let again = serde_json::to_vec(&msg).expect("serializes");
        let back: RunMessage = serde_json::from_slice(&again).expect("round trip");
        assert_eq!(back, msg);
    }
    if let Ok(catalog) = serde_json::from_slice::<Catalog>(data) {
        // The check must decide, never panic.
        let _ = trapd_validation::catalog::check(&catalog);
    }
});
