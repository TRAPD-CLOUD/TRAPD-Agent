# Recovery messages of the backend signer

`messages.json` was issued by the code of the backend's `trapd-signer` crate,
not by test code of this repository. It holds one message per action, the public
root set and the state and challenge the messages answer. The keys were created
for this file and discarded; the root is worthless.

- Backend: repository TRAPD, `backend/services/signer` as of commit
  `4e6daca18a3ebd9188899fad769985f3494291f9`, 2026-12-22.
- Root, recovery key and delegation: its lab tool,
  `recovery_lab_root init DIR` and
  `recovery_lab_root delegate DIR/root.key INFO.json 1 30`.
- Authorisations: the program below, linked against `trapd-signer`. It calls
  `Recovery::new`, `check`, `authorization_payload` and `Recovery::sign`. The
  challenge is fixed (counter 7), since no agent took part.

Offline the agent does not judge the expiry of an authorisation, and the
delegation only against a signed time, so the file does not go stale.

<details><summary>Generator</summary>

```rust
//! Interop fixtures from the real signer code. Usage: gen info LAB | gen issue LAB DELEGATION.json
use anyhow::{Context, Result};
use serde_json::{json, Value};
use trapd_sig::SignedEnvelope;
use trapd_signer::keys::{FileBackend, Role};
use trapd_signer::recovery::*;

const INSTALLATION: &str = "0b9f6a52-6f0e-4a58-9c65-0f1d7f1f2a10";
const TENANT: &str = "5c1d2e3f-1111-4222-8333-944455556666";
const AGENT: &str = "agent_0123456789abcdef";
const COUNTER: u64 = 7;
const VALUE: &str = "00112233445566778899aabbccddeeff";

struct NoStore;
#[async_trait::async_trait]
impl RecoveryStore for NoStore {
    async fn delegation(&self, _: &str) -> Result<StoredDelegation, StoreError> { Err(StoreError) }
    async fn import(&self, _: &str, _: &Delegation, _: &str, _: &SignedEnvelope) -> Result<String, StoreError> { Err(StoreError) }
    async fn issue(&self, _: IssueRequest<'_>) -> Result<Issue, StoreError> { Err(StoreError) }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let read = |p: String| std::fs::read_to_string(&p).context(p);
    let root = read(format!("{}/root-set.json", a[2]))?;
    let key = SoftwareRecoveryKey::from_json(&read(format!("{}/recovery-key.json", a[2]))?, Deployment::Lab)?;
    let own = key.public();
    if a[1] == "info" {
        let (_, wire) = Recovery::wire_key(&own);
        println!("{}", json!({"tenant_id": TENANT, "installation_id": INSTALLATION, "key": wire}));
        return Ok(());
    }
    let now = trapd_signer::channels::now();
    let ring = FileBackend::from_seeds(vec![(Role::Control, true, None, [7; 32], Some([8; 32]))])?;
    let r = Recovery::new(key, &root, Box::new(NoStore), 300, &ring, now)?;
    let d: Value = serde_json::from_str(&read(a[3].clone())?)?;
    let env: SignedEnvelope = serde_json::from_value(d["delegation"].clone())?;
    r.check(&env, INSTALLATION, TENANT, &own, now).map_err(|e| anyhow::anyhow!(e.code()))?;
    let challenge = Challenge { counter: COUNTER, value: VALUE.into() };
    let mut messages = json!({});
    for action in [Action::Deisolate, Action::RaiseTrustGeneration] {
        let reserved = Reserved {
            installation_id: INSTALLATION.into(), control_epoch: 2, membership_epoch: 3, trust_generation: 4,
            nonce: uuid::Uuid::new_v4().simple().to_string(), issued_at: now, expires_at: now + 900,
        };
        let payload = authorization_payload(&reserved, TENANT, AGENT, action, Some(&challenge));
        let authorization = r.sign(TENANT, AGENT, Some("eu-lab-1"), &own, &reserved, payload).await?;
        messages[action.as_str()] = json!({"delegation": env, "authorization": authorization});
    }
    println!("{:#}", json!({
        "installation_id": INSTALLATION, "tenant_id": TENANT, "agent_id": AGENT,
        "control_epoch": 2, "membership_epoch": 3, "trust_generation": 4,
        "challenge": {"counter": COUNTER, "value": VALUE},
        "root_set": serde_json::from_str::<Value>(&root)?, "messages": messages,
    }));
    Ok(())
}
```

</details>
