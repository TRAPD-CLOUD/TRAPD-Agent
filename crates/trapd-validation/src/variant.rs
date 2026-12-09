//! Deterministic variant choice: `sha256(run_id || 0x00 || scenario_id)`, first
//! eight bytes big-endian, modulo the variant count. Deterministic so the
//! backend can tell which variant a run used without trusting the report, and
//! varied so rules cannot overfit to one literal carrier (spec §5.3).

use sha2::{Digest, Sha256};
use uuid::Uuid;

pub fn pick(run_id: Uuid, scenario_id: &str, variants: usize) -> usize {
    if variants <= 1 {
        return 0;
    }
    let mut h = Sha256::new();
    h.update(run_id.as_bytes());
    h.update([0u8]);
    h.update(scenario_id.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    (u64::from_be_bytes(b) % variants as u64) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed vectors; the console's TypeScript port must produce the same.
    #[test]
    fn vectors() {
        let nil = Uuid::nil();
        let one = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let got: Vec<usize> = vec![
            pick(nil, "lnx.exec.revshell_dev_tcp", 3),
            pick(one, "lnx.exec.revshell_dev_tcp", 3),
            pick(nil, "lnx.exec.download_pipe_shell", 2),
            pick(one, "lnx.exec.download_pipe_shell", 2),
        ];
        // Pinned once from this implementation; a change breaks cross-language agreement.
        assert_eq!(got, VECTORS.to_vec(), "vectors changed: {got:?}");
    }

    pub(crate) const VECTORS: [usize; 4] = [2, 1, 0, 0];

    #[test]
    fn single_variant_is_zero_and_range_holds() {
        assert_eq!(pick(Uuid::new_v4(), "x", 1), 0);
        for _ in 0..200 {
            assert!(pick(Uuid::new_v4(), "lnx.a", 5) < 5);
        }
    }

    #[test]
    fn spreads_over_variants() {
        let mut seen = [0usize; 3];
        for _ in 0..300 {
            seen[pick(Uuid::new_v4(), "lnx.a", 3)] += 1;
        }
        assert!(seen.iter().all(|&n| n > 50), "{seen:?}");
    }
}
