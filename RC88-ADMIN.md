# RC.88 independent recovery handoff

Two reserved Virtual Editions are quarantined after loss of recovery keys. The controller has a staged, disabled relay. This package contains public material and software only. The first milestone is an authenticated read-only broker preflight. Keep both holds in place.

## Verify before installation

Obtain the ZIP digest and the controller request fingerprint from the controller owner over an authenticated channel. Check the ZIP before extraction. In its extracted directory run the following on Linux.

~~~sh
sha256sum -c SHA256SUMS
(cd packages && sha256sum -c SHA256SUMS)
openssl req -in controller.csr -noout -verify -subject
sha256sum controller.csr
~~~

Independently compare the role archives with a rebuild from the reviewed Git revision in packages/REVISION. Included hashes detect corruption. They do not authenticate the sender. Each role archive contains its own installation instructions. References to source or historical tests outside the package require the original repository.

## Administrator work

1. Use an independently administered Linux host outside the controller and the two VEs. Review [the broker](RC75.md), [approval protocol](RC75-APPROVALS.md), [provider](RC76.md) and [peer isolation](RC76-PEER.md). Use root-managed Node 24 at /usr/bin/node or validate an adjusted unit. Verify Python 3, systemd isolation, separate accounts, trusted time and durable protected storage. Install only the authority and provider roles here.
2. Before enrollment, independently reconcile the original inventory digest, incident journal digest and ordered scope pair with retained records. Follow [the broker contract](RC65.md#broker-contract). If evidence is missing or disagrees, report that gap and keep the hold. Never reconstruct independent history from the requesting controller, a new snapshot or a test database.
3. Protect separate broker, observer, reviewer, disposition and coordinator signing identities. Keep private keys with their custodians. Establish and test exclusive control of management writes to both VEs, including other operators and automation. Verify loss of control causes denial. Software installation alone cannot establish this lock.
4. Verify the controller request and sign it for TLS client authentication with the approved client CA. The controller has the matching private key. Configure the broker with the independently confirmed SHA-256 of the issued client leaf DER. Use a server certificate with the authority hostname in a DNS SAN.

## Return public material locally

Provide only the following to the controller owner through an authenticated local transfer outside the repository.

* proxy-cert.pem containing the issued client leaf first and necessary intermediates
* proxy-ca.pem containing the approved server CA bundle
* Lowercase authority DNS hostname, TCP port and independently verified server leaf DER SHA-256
* Compact public disposition.json with the original bindings and role public keys, plus its independently confirmed digest

For either leaf certificate calculate its pin with the command below. The request fingerprint is a different value.

~~~sh
openssl x509 -in "$LEAF" -outform DER | sha256sum
~~~

## Controller owner

Confirm the client public key matches the original request. Compare the policy using [the original controller](RC74.md) before installing anything. BINDINGS_MATCH_ONLY still means HOLD. Follow [the relay procedure](RC75-PROXY.md) for site-specific identities and activation. Keep the existing private key on the controller. Verify the authenticated broker preflight and recheck admission separately. Never use this package to sign a decision or clear a lock. Even a valid retirement leaves both historical targets locked.
