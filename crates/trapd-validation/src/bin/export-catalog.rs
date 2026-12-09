//! Print the compiled-in validation catalog as JSON (used by the backend seed
//! generator and by `trapd-agent validation list --json`).
fn main() {
    let c = trapd_validation::catalog();
    println!(
        "{}",
        serde_json::to_string_pretty(c).expect("catalog serializes")
    );
}
