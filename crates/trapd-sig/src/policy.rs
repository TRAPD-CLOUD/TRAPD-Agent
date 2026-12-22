use std::collections::{BTreeMap, BTreeSet};

use crate::{Context, SigAlg};

/// Default upper bound for the decoded `protected` bytes. Commands and
/// configs are far smaller; the bound only stops memory abuse.
pub const DEFAULT_MAX_PROTECTED_BYTES: usize = 256 * 1024;

/// Agent configs carry the operator's Sigma rules and may be large. The agent
/// reads at most 4 MiB of config response (`MAX_CONFIG_BYTES`); base64 grows
/// the protected bytes by 4/3, so 3 MiB minus headroom for the envelope fields
/// and signatures keeps a maximal v2 config inside that read limit.
pub const MAX_CONFIG_PROTECTED_BYTES: usize = 3 * 1024 * 1024 - 64 * 1024;

/// Commands may carry honeytoken files (one `content_b64` up to 1,000,000
/// characters plus breadcrumbs); the console bounds a whole command to this.
pub const MAX_COMMAND_PROTECTED_BYTES: usize = 2 * 1024 * 1024;

/// The control channels the operator's online keys sign (phase 5).
pub const CONTROL_CONTEXTS: [Context; 5] = [
    Context::Command,
    Context::Config,
    Context::UpdateDirective,
    Context::Maintenance,
    Context::Time,
];

/// Whether `c` follows the control-channel algorithm floor. Recovery messages
/// are signed by a delegated key instead of a pinned one, but raising the
/// control epoch must not leave them as an Ed25519-only way in.
fn follows_control_floor(c: Context) -> bool {
    CONTROL_CONTEXTS.contains(&c) || c == Context::Recovery
}

/// The epoch at which agents require hybrid signatures on [`CONTROL_CONTEXTS`]
/// ([`VerifierPolicy::hybrid_control`]). Off unless the control plane
/// delivers it; see `docs/pq-control-epoch.md` for the rollout order.
pub const CONTROL_HYBRID_EPOCH: u64 = 1;

fn max_protected_bytes_for(c: Context) -> usize {
    match c {
        Context::Config => MAX_CONFIG_PROTECTED_BYTES,
        Context::Command => MAX_COMMAND_PROTECTED_BYTES,
        _ => DEFAULT_MAX_PROTECTED_BYTES,
    }
}

/// Which targets a context may address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeRule {
    /// Exactly this agent (commands, maintenance tokens).
    Agent,
    /// This agent, or a cohort / policy group the agent belongs to (configs,
    /// update directives / rollout waves).
    AgentOrGroup,
    /// Tenant-wide object (audit checkpoints).
    Tenant,
    /// Not tenant-scoped at all (release statements, delegations).
    Global,
    /// Exactly this agent; the project is optional and only compared when both
    /// sides name one. For recovery: the challenge an offline operator signs
    /// binds installation, tenant and agent, not the current project.
    AgentAnyProject,
}

/// Verification rules for one [`Context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextPolicy {
    /// Every one of these must be present and valid.
    pub required_algs: BTreeSet<SigAlg>,
    pub max_protected_bytes: usize,
    /// If set, `expires_at` is mandatory and may be at most this far after
    /// `issued_at`.
    pub max_ttl_secs: Option<i64>,
    pub scope: ScopeRule,
}

/// The verifier policy is **data**: it is shipped (later: inside a signed
/// delegation), compared by epoch, and never hard-coded in a channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierPolicy {
    /// Monotone version. See [`crate::admit_policy`].
    pub epoch: u64,
    /// Whether the channel may still accept its legacy (v1, Ed25519-only,
    /// pre-envelope) wire format. Turned off by a later epoch.
    pub accept_legacy_v1: bool,
    /// Require scope.cell / scope.tenant_id to be present *and* known locally.
    /// Off until enrollment provides tenant and cell to the agent.
    pub require_tenant_and_cell: bool,
    pub contexts: BTreeMap<Context, ContextPolicy>,
}

fn rule_for(c: Context) -> ScopeRule {
    match c {
        Context::Command | Context::Maintenance | Context::Time => ScopeRule::Agent,
        Context::Recovery => ScopeRule::AgentAnyProject,
        Context::Config | Context::UpdateDirective => ScopeRule::AgentOrGroup,
        Context::Audit => ScopeRule::Tenant,
        Context::Release | Context::Delegation | Context::RecoveryDelegation => ScopeRule::Global,
    }
}

fn ttl_for(c: Context) -> Option<i64> {
    match c {
        // Mirrors the v1 limits: maintenance tokens live <= 1 h, commands are
        // short-lived. Configs/updates/releases are guarded by watermarks.
        Context::Maintenance => Some(3600),
        Context::Command => Some(24 * 3600),
        Context::Recovery => Some(crate::policy_trust::MAX_RECOVERY_LIFETIME_SECS),
        Context::RecoveryDelegation => {
            Some(crate::policy_trust::MAX_RECOVERY_DELEGATION_LIFETIME_SECS)
        }
        _ => None,
    }
}

impl VerifierPolicy {
    fn with(epoch: u64, accept_legacy_v1: bool, algs: impl Fn(Context) -> Vec<SigAlg>) -> Self {
        let contexts = Context::ALL
            .into_iter()
            .map(|c| {
                (
                    c,
                    ContextPolicy {
                        required_algs: algs(c).into_iter().collect(),
                        max_protected_bytes: max_protected_bytes_for(c),
                        max_ttl_secs: ttl_for(c),
                        scope: rule_for(c),
                    },
                )
            })
            .collect();
        VerifierPolicy {
            epoch,
            accept_legacy_v1,
            require_tenant_and_cell: false,
            contexts,
        }
    }

    /// Phase-2 production policy (epoch 0): v2 accepted with Ed25519 alone,
    /// legacy v1 still accepted. Lets the format ship before large PQ
    /// signatures do.
    pub fn production_default() -> Self {
        Self::with(0, true, |_| vec![SigAlg::Ed25519])
    }

    /// Target hybrid policy (BSI TR-02102-1 style: every part must verify):
    /// online keys Ed25519 + ML-DSA-65; root-signed delegations SLH-DSA +
    /// Ed25519. Legacy v1 is refused.
    pub fn hybrid(epoch: u64) -> Self {
        Self::with(epoch, false, |c| match c {
            Context::Delegation | Context::RecoveryDelegation => {
                vec![SigAlg::SlhDsaShake192s, SigAlg::Ed25519]
            }
            _ => vec![SigAlg::Ed25519, SigAlg::MlDsa65],
        })
    }

    /// Control-channel hybrid policy (plan phase 5.3): commands, configs,
    /// update directives, maintenance tokens, signed time and recovery messages
    /// need Ed25519 **and** ML-DSA-65 and legacy v1 is refused; every other context keeps the
    /// [`Self::production_default`] rules, so release and delegation
    /// verification (phase 4) are not changed by switching this on.
    pub fn hybrid_control(epoch: u64) -> Self {
        Self::with(epoch, false, |c| {
            if follows_control_floor(c) {
                vec![SigAlg::Ed25519, SigAlg::MlDsa65]
            } else {
                vec![SigAlg::Ed25519]
            }
        })
    }

    pub fn context(&self, c: Context) -> Option<&ContextPolicy> {
        self.contexts.get(&c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_control_only_tightens_control_contexts() {
        let p = VerifierPolicy::hybrid_control(CONTROL_HYBRID_EPOCH);
        let base = VerifierPolicy::production_default();
        assert!(!p.accept_legacy_v1);
        for c in Context::ALL {
            let got = &p.context(c).unwrap().required_algs;
            if follows_control_floor(c) {
                assert_eq!(
                    got,
                    &[SigAlg::Ed25519, SigAlg::MlDsa65].into_iter().collect()
                );
            } else {
                assert_eq!(got, &base.context(c).unwrap().required_algs, "{c:?}");
            }
            // Limits and scope rules are unchanged by the epoch.
            assert_eq!(
                p.context(c).unwrap().max_protected_bytes,
                base.context(c).unwrap().max_protected_bytes
            );
        }
    }

    #[test]
    fn new_contexts_have_their_own_rules_and_old_ones_are_unchanged() {
        let p = VerifierPolicy::production_default();
        let rule = |c| {
            let cp = p.context(c).unwrap();
            (cp.scope, cp.max_ttl_secs)
        };
        // Unchanged since phase 5.
        assert_eq!(rule(Context::Command), (ScopeRule::Agent, Some(86_400)));
        assert_eq!(rule(Context::Config), (ScopeRule::AgentOrGroup, None));
        assert_eq!(
            rule(Context::UpdateDirective),
            (ScopeRule::AgentOrGroup, None)
        );
        assert_eq!(rule(Context::Maintenance), (ScopeRule::Agent, Some(3600)));
        assert_eq!(rule(Context::Release), (ScopeRule::Global, None));
        assert_eq!(rule(Context::Delegation), (ScopeRule::Global, None));
        assert_eq!(rule(Context::Audit), (ScopeRule::Tenant, None));
        // Policy trust (B-0041).
        assert_eq!(rule(Context::Time), (ScopeRule::Agent, None));
        assert_eq!(
            rule(Context::Recovery),
            (ScopeRule::AgentAnyProject, Some(900))
        );
        assert_eq!(
            rule(Context::RecoveryDelegation),
            (ScopeRule::Global, Some(90 * 86_400))
        );
    }
}
