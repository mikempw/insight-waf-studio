# Linux authority peer verification

Install this relay only on the independent authority host. The authority connects through a systemd-managed Unix socket. Membership in its group allows a connection attempt. Linux SO_PEERCRED must also identify the exact insight-authority UID before any request is read. The relay then requires the private backend listener to belong to insight-provider and verifies the connected provider UID. The backend must open its own listener.

## Isolation

Use distinct, dedicated local system users and groups named insight-authority and insight-provider. Reserve the provider UID for its backend and this relay. A different process under that UID could connect directly to the private socket. Keep both services and their source files under administrator control. The relay has no signing role.

The relay unit hides /var and /proc, gives the process private read-only views of /etc, /opt and /run, and exposes only /etc/passwd, the relay script and the provider runtime directory in those views. Keep only internal.sock under /run/insight-provider. Keep state and the archive under /var/lib, and supply credentials to their owning services through systemd. Do not put secrets under shared, readable paths. The unit requires Linux systemd mount namespaces, syscall filters and Python 3. Test these controls on the intended host before authorizing a live ceremony.

## Install

Prepare the backend and verify its inputs first. The following commands assume a reviewed checkout, root access and root-owned parent directories. Reserve /run/insight-approvals exclusively for the public listener. Check that no other service is already managing that path.

~~~sh
install -d -o root -g root -m 0755 /opt/insight-provider/scripts
install -o root -g root -m 0644 scripts/approval-peer.py /opt/insight-provider/scripts/
install -o root -g root -m 0644 deploy/insight-approval-peer.socket deploy/insight-approval-peer.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/insight-approval-peer.socket /etc/systemd/system/insight-approval-peer.service
systemctl daemon-reload
systemctl start insight-provider.service
systemctl enable --now insight-approval-peer.socket
systemctl start insight-approval-peer.service
stat -c '%U %G %a %n' /run/insight-approvals /run/insight-approvals/provider.sock /run/insight-provider /run/insight-provider/internal.sock
~~~

Expect a root-owned public directory without group or other write access, its socket root:insight-authority 0660, the private directory insight-provider 0700 and its socket insight-provider 0600. Confirm both services are active. Use the original controller's signed preflight to check end-to-end operation. A successful preflight still requires independent approval and a current lease.

## Protocol and tests

Each connection carries one compact UTF-8 JSON provider request ending in LF. The reply is compact JSON terminated by closing the connection. Each body is limited to 32 KiB. The relay checks the domain, action, nonce form, policy digest format and integer-only encoding and passes the original bytes unchanged. The backend independently checks the approvals. The relay's 700 ms elapsed budget starts on accept. The upstream 850 ms timeout includes queueing and service startup, so start the service before a ceremony. Treat a lost reply as indeterminate and reconcile provider records before retrying.

Run `python3 -I -S -B test/rc76-peer.py` for isolated Linux socket tests. These tests do not establish host sandbox enforcement or independent operator custody. To stop, finish any outstanding procedure and then disable the socket and stop the relay. Retain the provider records.

~~~sh
systemctl disable --now insight-approval-peer.socket
systemctl stop insight-approval-peer.service
~~~
