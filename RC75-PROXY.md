# Controller relay installation

Run the [relay](scripts/authority-proxy.mjs) on the trusted Linux controller. Keep the independent approval service, incident archive and broker signing key on a separately administered host. The relay has a dedicated client TLS identity. It cannot sign an approval, release a quarantine or change a device.

## Before installation

* Use a verified Node 24 runtime at /usr/bin/node. For another location, use a root-owned absolute executable path in the [unit](deploy/insight-authority-proxy.service). Verify the package, service file and installation paths before running as root.
* Reserve /run/insight-studio exclusively for this socket. systemd removes the directory on stop. Check for other owners or state first. Do not replace an existing listener. Ensure /etc/insight-studio is a real root-owned directory without group or other write access and accessible for controller policy checks.
* Allocate a non-login relay UID and dedicated primary GID, both nonzero. Use a different restricted group for callers. Only trusted controller principals may belong to that group. Socket access carries the relay's network identity. Restrict egress to the approved independent authority and necessary resolver services.
* Independently validate the public disposition policy using [the controller comparison](RC74.md). Install disposition.json as described in [RC.65](RC65.md#broker-contract). The signed broker replies remain mandatory.

## Controller inputs

Install these four individual, root-owned regular files in /etc/insight-studio with mode 0600. Keep credentials out of source control. Stage and rotate them through the site secret manager.

| File | Contents |
| --- | --- |
| proxy-ca.pem | Approved authority TLS CA bundle |
| proxy-cert.pem | Dedicated controller client certificate and required intermediates |
| proxy-key.pem | Matching PEM key accessible only to root at startup |
| proxy.json | Compact JSON object with exactly the six fields below |

| Field | Value |
| --- | --- |
| host | Lowercase DNS hostname in the remote certificate's explicit DNS SAN |
| port | Authority TCP port as a number |
| serverSha256 | Independently verified lowercase SHA-256 of the server leaf certificate DER |
| controllerGroup | Numeric GID authorized to use the socket |
| proxyUser | Numeric UID for the unprivileged relay |
| proxyGroup | Numeric GID for the unprivileged relay |

Give the remote administrator the independently verified client leaf DER digest for clientSha256. Both peers verify chains and pins. Coordinate both ends when replacing certificates. Restart after rotation and recheck preflight.

## Activate and check

On the controller, install from a reviewed release as root after preparing all inputs.

~~~sh
install -d -o root -g root -m 0755 /opt/insight-authority-proxy
install -o root -g root -m 0644 scripts/authority-proxy.mjs /opt/insight-authority-proxy/
install -o root -g root -m 0644 deploy/insight-authority-proxy.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/insight-authority-proxy.service
systemctl daemon-reload
systemctl enable --now insight-authority-proxy.service
systemctl status insight-authority-proxy.service
stat -c '%u %g %a' /run/insight-studio/disposition.sock
~~~

Expect root ownership, the controller group and mode 660. Check the service process UID and GID after startup. The relay drops supplementary groups, GID and UID before accepting traffic. As the original controller account, run `node scripts/disposition-check.mjs`. Require endpointAuthenticated and compare both archives before attempting any attended procedure. An authenticated preflight still reports HOLD. A timeout, invalid reply or lost acknowledgment requires investigating the authority and archive before retrying. Stop the relay with `systemctl disable --now insight-authority-proxy.service` after confirming no in-flight work. Retain the original journal and archive.

The relay allows one RC.65 request per connection. It limits pending clients to 32, transfer sizes to 32 KiB per message plus request LF and elapsed time to 3.2 seconds. No automatic retry occurs. Run `node --test test/rc75-proxy.test.mjs` under Linux. The privileged startup test requires root and uses an isolated temporary directory and child process. Loopback tests cannot establish independent operator custody or production reachability.
