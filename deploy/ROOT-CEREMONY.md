# Offline root ceremony (trust chain v2)

Status: procedure, D3 decided, image in `deploy/ceremony/`. No production
root exists yet. `agent/trust/root-set.json`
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

## Roles and share custody (D3, decided 2026-12-06)

Shamir 2-of-3 over the passphrase of the encrypted root key archive.

| Share | Medium | Held by |
|-------|--------|---------|
| 1 | Stick 2 (`TRAPD-SHARE`), recommended also on paper | owner; location known only to the owner |
| 2 | Paper | owner; separate location |
| 3 | Paper | owner; separate location |

The encrypted archive (`root-keys.tar.age`) is on stick 1 and stick 2; it is
useless without two shares. The three locations are chosen and recorded by the
owner (not in this repository). No two shares may be kept in the same place.

| Role | Task |
|------|------|
| Operator | runs the ceremony script on the offline image |
| Witness (optional for now) | reads every hash aloud, checks it against the log, signs the log |

## Equipment

* The live image built by `deploy/ceremony/build-image.sh` (Debian 13,
  OpenSSL 3.5, `age`, `ssss`, `qrencode`, pinned `xtask`), checked by its
  sha256 before it is written to the stick. See `deploy/ceremony/README.md`
  for what makes it offline.
* **Machine:** there is no spare laptop, so the owner's everyday PC boots the
  live stick with Secure Boot on, network cable unplugged, Wi-Fi/Bluetooth
  without drivers in the image. The internal disk is never mounted. The
  residual risk (firmware, management engine, anything persistent in the PC)
  is accepted for the first root. **Repeat the ceremony on dedicated hardware
  later** (new root, new delegation, old root retired via the root set) once
  such hardware exists.
* Stick 1 (`TRAPD-PUB`, ≥ 8 GB): the image (Rufus ISO mode) plus public output.
  Stick 1 is writable and goes back to the online PC, so after every session
  its image counts as untrusted: Secure Boot authenticates shim, grub and the
  kernel, but not `live/filesystem.squashfs` or the initrd, and the in-image
  xtask hash check cannot detect a replaced squashfs. **Before every session
  that touches shares, rewrite stick 1 with Rufus from an ISO whose sha256
  matches the value in the paper log of the first session**, then copy
  `req/` onto it. Never boot a stick 1 that has been used online since it was
  last written.
* Stick 2 (`TRAPD-SHARE`): share 1 and an archive copy.
* Paper for shares 2 and 3 and a printed or handwritten ceremony log.

## Generation (once)

On the live image: `trapd-root-ceremony generate`. The script does, and
refuses to continue on any error:

```sh
openssl genpkey -algorithm SLH-DSA-SHAKE-192s -out root-slh.pem   # in a tmpfs
openssl genpkey -algorithm ED25519          -out root-ed.pem
openssl pkey -in root-slh.pem -pubout -outform DER -out root-slh.pub.der
openssl pkey -in root-ed.pem  -pubout -outform DER -out root-ed.pub.der
sha256sum root-slh.pub.der root-ed.pub.der   # shown large: read aloud, write in the log
xtask root-set --slh-pub root-slh.pub.der --ed25519-pub root-ed.pub.der \
  --out root-set.json                 # prints the key id k1-…
```

then: random 32-byte passphrase (`openssl rand -hex 32`), `age -p` over
`tar root-slh.pem root-ed.pem`, a test decryption, `ssss-split -t 2 -n 3 -x`
on the passphrase. Share 1 and the archive go to stick 2, an archive copy and
`root-set.json`, both SPKI files, `SHA256SUMS` and the log go to stick 1
(`TRAPD-ROOT/`). Shares 2 and 3 are shown one at a time as text and QR code
for paper and then typed back from paper; every pair (1+2, 1+3, 2+3) must
rebuild the passphrase and decrypt both archive copies before the PEM files
are deleted. Power off clears RAM.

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

Offline: rewrite stick 1 from the hash-checked ISO (see Equipment; this
removes any change an online host made to the image), copy back the `TRAPD-ROOT/`
folder saved after generation (`public/`, `root-keys.tar.age`,
`root-keys.tar.age.sha256`; all public or encrypted) and `req/` as
`TRAPD-ROOT/req/`, boot the image and run
`trapd-root-ceremony sign-delegation`. It shows the delegation and the
signing-input hash (compare aloud with the online output), takes two shares
(share 1 from stick 2 or typed), decrypts, checks the keys against
`root-set.json`, then:

```sh
openssl pkeyutl -sign -rawin -inkey root-slh.pem -in req/signing-input.bin -out slh.sig
openssl pkeyutl -sign -rawin -inkey root-ed.pem  -in req/signing-input.bin -out ed.sig
xtask delegation-assemble …           # offline check; refuses a bad signature
```

and writes `slh.sig`, `ed.sig`, `delegation.json` to `TRAPD-ROOT/out/`.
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
* This root never delegates control keys. Agents accept those only from the
  installation root (B-0020), with the installation id as `--cell` and at most
  `--days 90`; see `docs/runbooks/command-key-rotation.md` in TRAPD.

## Test environments

`cargo xtask dev-root --out DIR` and `cargo xtask dev-delegation` create
throwaway roots with the same format. Never commit a dev root into
`agent/trust/root-set.json`.

`deploy/ci/slh-dsa-openssl-crosscheck.sh` runs this whole ceremony with OpenSSL
3.5 (alpine:3.22) and checks that trapd-sig accepts the result and refuses a
corrupted SLH-DSA signature.

`deploy/ceremony/test/qemu-test.sh` boots the real ceremony image under OVMF
with Secure Boot and runs `generate` and `sign-delegation` with throwaway keys,
then checks the result with `delegation-assemble` and `verify-release`.
