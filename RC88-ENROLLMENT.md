# RC.88 public policy enrollment

Use Studio on the original Linux controller to prepare the request, check the public return and install the first policy. A separate custodian supplies the approved role identities and reconciles the original evidence. No command here issues an incident signature, grants a lease, starts the relay, clears a quarantine or changes a VE.

## Controller request

Use Node 24 and a verified checkout as the original journal owner. The existing public proxy.csr must match its retained request fingerprint. Use a fresh private directory outside Git. Keep hashes and inventory metadata private.

~~~bash
set -euo pipefail
umask 077
d=$(mktemp -d)
node scripts/rc88-enrollment.mjs request > "$d/request.json"
cp /etc/insight-studio/proxy.csr "$d/proxy.csr"
(cd "$d" && sha256sum request.json proxy.csr > SHA256SUMS)
~~~

The request contains the controller CSR digest, inventory digest, incident history digest and ordered target and scope digests. It contains no secret keys. Confirm its SHA-256 through an authenticated channel. The CSR self-signature proves no administrator approval.

## Assemble the public policy under separate custody

The authority administrator must reconcile the inventory, original journal history and ordered pair using independently held records. Follow [RC.88 administration](RC88-ADMIN.md) for the TLS certificate, CA, server pin and writer controls. Never derive the independent records by copying the request. Stop on missing or conflicting evidence.

Provide a compact UTF-8 JSON document named records.json with no trailing newline. Include the following ordered fields.

* csrSha256 is the reviewed digest of the public request file proxy.csr.
* binding contains inventory, journalDigest and pair in that order under the [broker contract](RC65.md#broker-contract).
* roles contains observer, reviewer, disposition, broker and coordinator in that order. Each value is a distinct approved base64 Ed25519 SPKI public key. Keep the private keys with the appropriate custodians.

Confirm both document digests separately. From a verified Studio checkout, with the two public documents in the working directory, run the following in a private shell. Use a fresh output file.

~~~bash
set -euo pipefail -C
umask 077
node --input-type=module -e '
 import {readFileSync} from "node:fs";
 const read=name=>JSON.parse(readFileSync(name+".json"));
 process.stdout.write(JSON.stringify({request:read("request"),records:read("records")}));
' | node scripts/rc88-enrollment.mjs assemble "$REQUEST_PIN" "$RECORDS_PIN" > disposition.json
sha256sum disposition.json
~~~

The assembler checks the two canonical document hashes, CSR binding, pair, role count and key formats. It cannot establish who supplied the pins. Return the public policy and its independently authenticated digest to the controller. Never install the fixtures used by the container tests.

## First installation

Use root-controlled release files and a verified Node 24 executable. Keep the relay stopped. Verify the owner UID and GID of the original controller account and the independently confirmed PIN. The policy digest covers compact JSON without the optional final LF. As that owner, check the public policy first.

~~~bash
node scripts/rc88-policy-check.mjs --staged "$PIN" < disposition.json
~~~

Require STAGED_PIN_AND_BINDINGS_MATCH. From the protected release directory as administrator, with the path to the reviewed file in POLICY, run the following.

~~~bash
"$NODE" scripts/rc88-install-policy.mjs "$OWNER_UID" "$OWNER_GID" "$PIN" < "$POLICY"
~~~

The installer uses Linux setpriv to perform both comparisons as the original owner. It checks the controller history before publishing and again after reading back the fixed file. It refuses an existing policy or listener. The root-owned public file is mode 0444. A post-publication failure can leave a file present. Keep the relay stopped, inspect the destination and reconcile before proceeding. Never overwrite or automatically retry.

As the original owner, verify independently.

~~~bash
node scripts/rc88-policy-check.mjs --installed "$PIN"
~~~

A confirmed policy check or installation deliberately exits 1 with HOLD. An unconfirmed result exits 2. A match establishes only the pinned public bindings. Complete [relay authentication](RC75-PROXY.md) and [incident checks](RC88-INCIDENTS.md) separately. The Studio lock covers cooperating local operations. Exclusive access across other management paths requires independent enforcement.

## Disposable regression

Run `bash test/rc88-policy-container.sh "$IMAGE"` with a tested Studio image. It installs a synthetic public policy under tmpfs in a container with no network. The separate `RC76_PROVIDER=1 bash test/rc75-installed.sh "$IMAGE"` checks the isolated provider and its reaction to loss of custody.
