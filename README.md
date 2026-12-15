# Insight WAF Policy Studio 0.9.0

Standalone, single-operator lab application for BIG-IP ASM / Advanced WAF. Includes the original Insight Replay Rust 0.7.1 source, a Node.js 24 control service and a browser editor. There is no npm install. This is an independent companion application. No connection to a running F5 Insight instance is required or included.

## Start locally

From this directory on a Docker host using Linux containers, run

```sh
docker compose up --build -d
docker compose logs studio
```

If you have the preassembled Linux x86-64 archive, skip the build. Run the following from the folder containing the archive. This path also works without the source tree.

```sh
docker load -i insight-waf-studio-0.9.0-linux-amd64.tar.gz
docker run -d --name insight-waf -p 127.0.0.1:8080:8080 --cap-drop=ALL --security-opt=no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=32m --ulimit memlock=8388608:8388608 --mount source=insight-waf-data,target=/data insight-waf-studio:0.9.0
docker logs insight-waf
```

Open [localhost on port 8080](http://localhost:8080). The builder and export editor run without a token. Select **Sign in** and paste the Studio operator token shown in the logs. The tab holds a temporary session ID for up to eight hours. Reloading the page retains that session. Sign out to clear it. The demo token changes at restart. Treat access to logs as operator access. A configured operator token file suppresses token logging.

Compose users who already loaded the image can run `docker compose up -d --no-build`. Stop with `docker compose down` or, for the standalone command, `docker stop insight-waf`. Keep the data volume. Each approach uses its own volume by default.

## Connect to BIG-IP from the app

Use the standard Compose service. Device discovery needs no scripts, extra containers or inventory files.

1. Choose **BIG-IP devices** and sign in to Studio. The operator token comes from the current Studio logs, or your existing operator token file for a configured lab.
2. Select **+ Add BIG-IP**. Enter the management DNS name or IPv4 address. Optionally enter a friendly label. The device must be reachable from Docker on TCP 443.
3. For a private CA or self-signed certificate, expand **Private CA or self-signed certificate** and select a trusted PEM file, up to 48 KiB. Verify your trust anchor independently. Never upload a private key. When connecting by IP to a certificate issued to a DNS name, enter the matching name in **Certificate DNS name**.
4. Use a local BIG-IP account with permission to list and export ASM policies, or select **iControl REST token**. Select **Test & connect**. Studio verifies TLS and reads the policy list before saving the device.
5. Filter by policy name or partition, select XML or declarative JSON, then choose **Open in editor**. Studio requests an inline export from BIG-IP. A successful copy opens in **BIG-IP import**. Review edits and download the copy. If your release does not support the inline format, try the alternate format or a local file.
6. **Disconnect** drops this session's device token from Studio. **Reconnect** requests fresh credentials. **Forget** removes the saved profile from Studio for all operators. None of these actions deletes a policy on BIG-IP.

The service stores the name, management address, certificate DNS name and optional public CA bundle in the data volume. Studio does not persist device passwords, device tokens, device policy lists or inline exports. Device tokens stay in server memory and are scoped to a Studio session. Reconnect after device token expiry, Studio sign-out or a server restart. Disconnecting does not revoke an externally issued token on the appliance. Sign out before leaving a shared workstation.

The **BIG-IP devices** workflow only logs in, lists policies and runs export tasks. It never activates or stages a policy. Existing **Distribution** settings are independent. The synthetic **Replay lab** does not use these connections. The swap requirement for the Rust lab does not affect BIG-IP connections.

This single-operator app accepts management destinations from the signed-in operator. Restrict container egress to your management networks, keep the host port on loopback, and never expose the HTTP service to a shared network. DNS connections use a pinned IPv4 address during a device session. Requests verify the certificate and never follow redirects or remote pagination links.

## Open a BIG-IP export

1. In BIG-IP export a readable security policy. Choose declarative JSON or plain XML, UTF-8. For a binary or encrypted backup obtain a readable export from your appliance.
2. In **BIG-IP import**, open the file. For a first try use one of the synthetic fixtures in `samples/`.
3. Edit the name, description, enforcement mode or available flags. Filter the list by violation or signature ID. Review the before and after values, or use **Undo all**.
4. **Download edited copy** checks the edited document again. Preserve the original as a backup. Review and import as a new policy in an isolated BIG-IP lab first.

The file stays in the browser tab. The editor splices only changed values into the original text. Fields it cannot edit stay in the file. An unchanged UTF-8 export retains its exact bytes. The 16 MiB limit applies before decoding. Rejects DTDs, external stylesheets, duplicate JSON keys, malformed files and unsupported layouts. No external references are fetched. Inspect preserved references before using the file on a device.

| Input | Editable scope |
| --- | --- |
| Declarative JSON, wrapped or flat | Existing name when no fullPath is present, description, enforcementMode, blocking-settings violation flags and selected Boolean overrides on signatures, signature sets, URLs, file types, cookies and parameters |
| Readable policy XML | Root name attribute, plain description element, enforcement_mode in the policy or blocking section, and existing learn, alarm and block flags on blocking violations |
| Studio JSON | **Open in builder** also allows template, methods, HTTPS paths, saved revisions and managed distribution |

Compact XML works where those elements are present. Missing settings are never invented. Some BIG-IP versions use different export structures. Embedded references to a renamed policy are not automatically rewritten. The samples exercise the editor and have not been certified for appliance import.

Full custom files stay outside the server revision store and staging API. Use the downloaded copy for manual import. A direct BIG-IP export passes through the Studio server in memory. It is not stored with builder revisions.

## Generate and distribute

1. Start in **Policy builder**. The default is Transparent. Select the template and learn, alarm and block settings, methods and optional literal HTTPS paths. Check inherited settings on your target release. Template defaults and wildcard rules may allow additional paths or methods. The six violation controls do not configure all signature sets or enable missing profiles.
2. Save a revision or download native JSON. Each saved document receives a SHA-256 digest. To return to a previous configuration, open it from **Revisions**, edit a copy and save it. This does not roll back a device.
3. Select a revision and one to ten devices in **Distribution**. The default fleet is simulated. Review the exact staged JSON, target list and digest. Enter the versioned policy name within five minutes and confirm. The approval is single use and bound to the selected revision and inventory. The same operator reviews and stages.
4. The simulation changes local state only. Real staging, when enabled, imports a new versioned /Common policy sequentially. Studio never calls apply-policy, attaches a virtual server or performs ConfigSync. It stops at the first error. Inspect the device before retrying. A timed-out operation may have completed. Earlier imports and uploaded files may remain.

### Optional staging targets

Use isolated lab devices with a compatible TMOS version and WAF license. Review the generated file on that version first. To enable inventory, create a private directory beside the Compose files. Copy `devices.example.json` to `private/devices.json`. Replace placeholders with your own device hostnames, trusted CA files, short-lived X-F5-Auth-Token files and operator token file named `operator.token` (at least 32 random non-whitespace characters). Use restrictive permissions readable by container UID 1000. Keep these files out of Git. Each HA pair must have a consistent group ID. Use one device per sync group. Restrict network egress to approved management hosts.

```sh
docker compose -f compose.yaml -f compose.lab.yaml up -d
```

This starts in review-only mode. For a lab import, set `ALLOW_STAGE=yes` in the Compose environment and recreate the service with the same command. Confirmation is still required. Omit that variable and recreate the service to disable writes. These staging targets and their credentials remain separate from the read-only BIG-IP devices screen.

Staging checks for a collision, uploads the reviewed bytes with Content-Range, requests an ASM import task, polls it, rejects warnings and checks path and enforcement mode on readback. This is not a full semantic comparison. Pagination fails closed. Use exclusive access since the inventory check and import are separate calls. A concurrent writer could cause a collision. Use the device audit trail and the Studio activity log for reconciliation. No automatic cleanup, failover or production rollback is provided.

## Replay

**Replay lab** starts the original Rust executable in demo mode on container loopback. Three synthetic requests exercise real mTLS transport and simulated WAF decisions. An unchanged run should pass. The blocked-upload, missed-block and wrong-backend scenarios should fail. Results do not validate a generated policy. The Rust runtime requires Linux, a readable /proc/swaps with no active swap, and memory locking. A host with swap can still use the other Studio functions. No host settings are changed.

For real capture and a separate licensed VE, use the original [Replay instructions](replay/README.md) and [setup guide](replay/docs/LIVE_SETUP.md). That separate workflow can modify capture objects and sandbox configuration. Review its requirements before connecting any device. Studio can generate a hash-bound **enforcementMode only** proposal from a live Replay snapshot for manual review. Full-document sandbox replay is outside that patch scope.

## Build and verification

The Dockerfile builds the locked Rust project from source, then copies the release executable into a Node 24 image. The offline archive uses the previously compiled Linux x86-64 binary recorded in [BUILD_INFO.txt](replay/BUILD_INFO.txt). When running locally from a Git clone, first compile Replay or set REPLAY_BIN to the absolute executable path.

```sh
(cd replay && cargo build --locked --release)
export REPLAY_BIN="$PWD/replay/target/release/insight-replay"
node --test test/*.test.mjs
sh test/smoke.sh
```

The device connection tests use Node and the OpenSSL command line to run a local HTTPS fixture. The XML unit tests use Python 3 minidom as a test adapter for the browser DOM. The application requires no Python. The smoke test uses an empty temporary data directory on port 8080. Stop any existing service on that port first.

Test coverage includes authenticated in-app connections, TLS rejection, isolated device sessions, policy listing and export, UI event handlers using DOM doubles, JSON/XML round trips and rejection cases, revision integrity, HA selection, mock import tasks, origin and token checks, simulated multi-target staging, replay and purge. The offline archive was unpacked and run in a Linux filesystem namespace with a read-only root and writable data mount. The Docker daemon, Dockerfile rebuild, browser rendering and actual TMOS imports have not been exercised in this release environment.

## Operating limits

Keep the HTTP listener published only on loopback and access it from a trusted workstation. Use an SSH tunnel if necessary. No multi-user identity, roles or external TLS termination are included. The volume stores builder revisions and activity in plaintext. Protect and back it up. Run one instance per volume. History is limited to 500 revisions and the last 500 activity entries. The generator validates its own supported subset, not the full F5 schema.

## Format references

- [F5 declarative WAF schema](https://clouddocs.f5.com/products/waf-declarative-policy/declarative_policy_v16_1.html)
- [F5 security policy maintenance](https://techdocs.f5.com/en-us/bigip-17-5-0/big-ip-asm-implementations/maintaining-security-policies.html)
- [F5 DevCentral import workflow](https://community.f5.com/t/advanced-waf-v16-0-declarative-api/68686)
