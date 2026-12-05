# Offline root ceremony (trust chain v2)

Status: procedure. No production root exists yet. `agent/trust/root-set.json`
is empty, so every agent still runs the v1 (Ed25519-only) release path.

## Trust chain

```
root (offline, SLH-DSA-SHAKE-192s + Ed25519, both must verify)
  └─ delegation  trapd/delegation/v1   ≤ 400 days, per cell or global, epoch
       └─ release key (online, CI)  ML-DSA-65 + Ed25519, both must verify
            └─ release statement  trapd/release/v1  (sha256, size, binary.sig)
```

* The root set is compiled into the agent (`agent/trust/root-set.json`). A
  `root-set.json` in the release key directory is only read when the compiled
  set is empty (test and sovereign installs).
* A delegation that has expired is refused, which also stops a frozen mirror
  from serving one old release forever. Renew it at least 60 days before
  `expires_at`.
* Delegation epochs and the release floor are stored in the root-only trust
  state directory (`/var/lib/trapd-trust`, Windows `…\config\trust`). They only
  ever go up. A stored release floor ≥ 1 refuses every v1 release.

## Roles and open decision (D3)

Shamir 2-of-3 over the root private keys. **Who holds the three shares is still
open (D3).** The ceremony must not run before D3 is decided and written down here.

| Role | Task |
|------|------|
| Operator | runs the commands on the air-gapped machine |
| Witness | reads every hash aloud, checks it against the log, signs the log |
| Share holders (3, D3) | each receives one share on separate media |

## Equipment

* Air-gapped laptop: no network hardware enabled, booted from a verified live
  image. OpenSSL **≥ 3.5** (SLH-DSA support), for example Alpine 3.22.
* `ssss` (or another audited Shamir tool), checked by its hash.
* Three encrypted USB sticks for the shares, plus one stick for public output.
* Printed ceremony log.

## Generation (once)

```sh
openssl version                       # must be 3.5.x or later
openssl genpkey -algorithm SLH-DSA-SHAKE-192s -out root-slh.pem
openssl genpkey -algorithm ED25519          -out root-ed.pem
openssl pkey -in root-slh.pem -pubout -outform DER -out root-slh.pub.der
openssl pkey -in root-ed.pem  -pubout -outform DER -out root-ed.pub.der
sha256sum root-slh.pub.der root-ed.pub.der   # read aloud, write in the log
cargo xtask root-set --slh-pub root-slh.pub.der --ed25519-pub root-ed.pub.der \
  --out root-set.json                 # prints the key id k1-…
```

(`xtask` is built beforehand from a tagged commit, and its hash is logged.)

Split (ssss only takes short secrets, so split a passphrase, not the keys):
generate a random 32-byte passphrase (`openssl rand -hex 32`), encrypt
`tar c root-slh.pem root-ed.pem` with it (`age -p`, checked by hash on the
live image), split the passphrase
with `ssss-split -t 2 -n 3`, and give each share holder one share plus a copy
of the encrypted archive on separate media. Then delete the PEM files and wipe the machine's RAM by
powering off.

**Public-key hash protocol:** the SHA-256 of both SPKI files and the key id are
written in the log, signed by the operator and the witness, and published
through at least two channels (repo commit of `agent/trust/root-set.json` plus
the website). Customers compare with `cargo xtask verify-release`, which prints
`root_key_id`.

## Signing a delegation (every ≤ 12 months, or when a release key rotates)

Online, before the ceremony:

```sh
cargo xtask delegation-request --root-set agent/trust/root-set.json \
  --root-key-id k1-… --release-pub release.pub.json \
  --epoch N --release-policy-epoch 0 --days 365 [--cell eu-1] --out req
# prints sha256 of signing-input.bin
```

Offline: move `req/` over, combine 2 of 3 shares, check the signing-input
hash aloud, then:

```sh
openssl pkeyutl -sign -rawin -inkey root-slh.pem -in req/signing-input.bin -out slh.sig
openssl pkeyutl -sign -rawin -inkey root-ed.pem  -in req/signing-input.bin -out ed.sig
```

Power off. Online again:

```sh
cargo xtask delegation-assemble --root-set agent/trust/root-set.json \
  --protected req/protected.json --slh-sig slh.sig --ed25519-sig ed.sig \
  > delegation.json                    # refuses anything that does not verify
```

Upload `delegation.json` to the CDN as `agent/delegation/global.json` (or
`agent/delegation/<cell>.json`), `public, max-age=60`, next to `agent/channels/`.

Rules:
* `--epoch` must be higher than every delegation ever published. Revoking a
  release key = new delegation with a higher epoch without that key.
* `--release-policy-epoch 1` is only set once every supported agent can read v2
  bundles (see the transition in `RELEASE-RUNBOOK.md`).
* Global delegations may only carry release keys. Control and maintenance keys
  need a cell-scoped delegation.

## Test environments

`cargo xtask dev-root --out DIR` and `cargo xtask dev-delegation` create
throwaway roots with the same format. Never commit a dev root into
`agent/trust/root-set.json`.

`deploy/ci/slh-dsa-openssl-crosscheck.sh` runs this whole ceremony with OpenSSL
3.5 (alpine:3.22) and checks that trapd-sig accepts the result and refuses a
corrupted SLH-DSA signature.
