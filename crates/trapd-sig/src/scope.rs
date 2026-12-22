use serde::{Deserialize, Serialize};

use crate::{Error, ScopeRule};

/// Who a signed object is addressed to. Mandatory in every envelope.
///
/// `cell`, `tenant_id` and `project_id` are optional on the wire because a
/// release statement or delegation is global, but the per-context
/// [`ScopeRule`] decides which of them must be present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub target: Target,
}

/// What inside the tenant/project the object addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// One agent (globally unique agent id).
    Agent(String),
    /// A rollout cohort / wave (update rollouts, C3 of the plan).
    Cohort(String),
    /// A policy group (one signed config for many agents).
    PolicyGroup(String),
    /// Not addressed to a subset (release statements, delegations).
    Global,
}

impl Scope {
    pub fn agent(project_id: impl Into<String>, agent_id: impl Into<String>) -> Self {
        Scope {
            cell: None,
            tenant_id: None,
            project_id: Some(project_id.into()),
            target: Target::Agent(agent_id.into()),
        }
    }

    pub fn global() -> Self {
        Scope {
            cell: None,
            tenant_id: None,
            project_id: None,
            target: Target::Global,
        }
    }
}

/// What the verifying agent knows about itself.
///
/// Today an enrolled agent knows its `agent_id` and `project_id` (from
/// enrollment), but **not** its tenant or cell. Those are `None` until
/// enrollment hands them out; a policy can then demand them via
/// [`crate::VerifierPolicy::require_tenant_and_cell`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    pub agent_id: String,
    pub project_id: Option<String>,
    pub tenant_id: Option<String>,
    pub cell: Option<String>,
    pub cohorts: Vec<String>,
    pub policy_groups: Vec<String>,
}

/// Compare one optional scope field with what the agent knows.
fn field(
    wire: &Option<String>,
    local: &Option<String>,
    required: bool,
    what: &'static str,
) -> Result<(), Error> {
    match (wire, local) {
        (Some(w), Some(l)) if w != l => Err(Error::ScopeMismatch(what)),
        (None, _) if required => Err(Error::ScopeMismatch(what)),
        (Some(_), None) if required => Err(Error::ScopeMismatch(what)),
        _ => Ok(()),
    }
}

pub(crate) fn check_scope(
    scope: &Scope,
    id: &Identity,
    rule: ScopeRule,
    require_tenant_and_cell: bool,
) -> Result<(), Error> {
    for s in [&scope.cell, &scope.tenant_id, &scope.project_id]
        .into_iter()
        .flatten()
    {
        if s.is_empty() || s.len() > 128 {
            return Err(Error::ScopeMismatch("field length"));
        }
    }
    let strict = require_tenant_and_cell;
    match rule {
        ScopeRule::Global => {
            if scope.target != Target::Global {
                return Err(Error::ScopeMismatch("target must be global"));
            }
            if scope.tenant_id.is_some() || scope.project_id.is_some() {
                return Err(Error::ScopeMismatch("global object names a tenant"));
            }
            // A cell-specific global object (a cell delegation) must match a
            // known cell; one without a cell is valid everywhere.
            field(&scope.cell, &id.cell, false, "cell")
        }
        ScopeRule::Tenant => {
            if scope.target != Target::Global {
                return Err(Error::ScopeMismatch("target must be tenant-wide"));
            }
            field(&scope.cell, &id.cell, strict, "cell")?;
            if scope.tenant_id.is_none() {
                return Err(Error::ScopeMismatch("tenant"));
            }
            field(&scope.tenant_id, &id.tenant_id, strict, "tenant")?;
            field(&scope.project_id, &id.project_id, false, "project")
        }
        ScopeRule::AgentAnyProject => {
            field(&scope.cell, &id.cell, strict, "cell")?;
            field(&scope.tenant_id, &id.tenant_id, strict, "tenant")?;
            field(&scope.project_id, &id.project_id, false, "project")?;
            match &scope.target {
                Target::Agent(a) if *a == id.agent_id => Ok(()),
                Target::Agent(_) => Err(Error::ScopeMismatch("agent")),
                _ => Err(Error::ScopeMismatch("target kind")),
            }
        }
        ScopeRule::Agent | ScopeRule::AgentOrGroup => {
            field(&scope.cell, &id.cell, strict, "cell")?;
            field(&scope.tenant_id, &id.tenant_id, strict, "tenant")?;
            // The project is always known locally after enrollment, so it is
            // mandatory for every tenant-scoped object.
            field(&scope.project_id, &id.project_id, true, "project")?;
            match (&scope.target, rule) {
                (Target::Agent(a), _) if *a == id.agent_id => Ok(()),
                (Target::Agent(_), _) => Err(Error::ScopeMismatch("agent")),
                (Target::Cohort(c), ScopeRule::AgentOrGroup) if id.cohorts.contains(c) => Ok(()),
                (Target::PolicyGroup(g), ScopeRule::AgentOrGroup)
                    if id.policy_groups.contains(g) =>
                {
                    Ok(())
                }
                (Target::Cohort(_) | Target::PolicyGroup(_), ScopeRule::AgentOrGroup) => {
                    Err(Error::ScopeMismatch("group membership"))
                }
                _ => Err(Error::ScopeMismatch("target kind")),
            }
        }
    }
}
