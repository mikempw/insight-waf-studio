# RC.91 Studio management reservation

See the [RC.91 sandbox recovery inspection](RC91-SANDBOX-RECOVERY.md) to compare the four encrypted files with both running VEs.

## Result on the original controller

The controller enrolled the original sandbox pair on 24 December 2026. The [two-pass observation](test/rc91-ve-policy-observation.json) ran from 16:15:35 to 16:18:07 UTC on TMOS 17.5.1.6 build 0.0.25. Both the ASM + LTM and APM + LTM scopes matched across the two passes. Both differ from the historical baseline in software update status. This record is a diagnostic, outside the frozen qualification counts.

During an attended check a competing controller check reported BUSY. After the operation, a fresh check acquired and released the reservation. Substituting a target, a pin file or a write operation failed before the callback ran. An exception in the callback released the reservation.

Two quarantines and zero incident decisions remain. The observation made no configuration changes. It cannot establish that the old changes were reversed or that a new change can be restored.

## Local regression results

Build `9a31431` passed 1,208 tests under the controller account. The six privileged skips passed in a separate 16-test Linux run. All 17 integration tests passed. The installer regression passed in an isolated mount namespace. Chrome verified desktop and mobile recovery checks against the connected installation. A competing check through the installed socket returned BUSY, followed by a successful check after release. The original container and volume were retained.

## What Studio enforces

On the original Linux controller, Studio binds a fixed local policy to the journal owner, journal inode, enrolled request, original archive and inventory, ordered scopes, SSH pin set and two prospective plans. The attended MCP transport takes an exclusive lock on the root-owned policy inode and then on the controller directory. It checks the bindings before and after each call. A missing or changed policy on an enrolled controller fails closed. The kernel releases the descriptors on exit.

The reservation serializes participating Studio calls on this controller. It expires when the call ends. It cannot exclude direct SSH, iControl, console access, HA peers or a second controller. It does not authorize device writes, sign incident decisions or release a hold. One enrolled Studio operator can run [checkpoint-bound sandbox qualification](RC91-SANDBOX-RECOVERY.md#requalify-with-one-studio-operator). Organizations using a separate broker can explicitly run `node scripts/rc82-preflight.mjs --enterprise`. Only this optional diagnostic checks for the external trust policy.

## Reproduce the local check

On the existing controller, use Node 24 as the journal owner. Keep all recovery files private. In the connected app open **Release readiness → Check recovery access**. The check compares the drafts to recorded VE dry runs, replays the modeled inverse and tests lock contention and release. It does not contact a VE.

```sh
node scripts/rc91-studio-policy.mjs check
node scripts/rc82-preflight.mjs
node --test test/rc91-studio-policy.test.mjs test/rc91-access-check.test.mjs
```

A successful local check returns `VERIFIED_AND_RELEASED`. Preflight exits 1 for an inspected hold. Never replace the journal, create new identities or delete the policy to clear a hold.

## First installation only

This step is complete on the original controller. A new installation requires the original incident evidence, retained enrollment request and protected drafts. As the journal owner, prepare the candidate outside the checkout in a private directory.

```sh
umask 077
work=$(mktemp -d)
node scripts/rc91-studio-policy.mjs prepare > "$work/candidate"
sha256sum "$work/candidate"
```

Check the enrollment and the controller bindings against the retained records before accepting the digest. Run the following from an administrator-controlled release using the reviewed digest and candidate. The Linux installer requires an existing protected /etc/insight-studio directory. It checks the scope and publishes studio-pair.json without replacing any existing entry. Run the local check as the journal owner afterward.

```sh
sudo python3 -I -B scripts/rc91-install-studio-policy.py "$reviewed_sha256" < "$work/candidate"
node scripts/rc91-studio-policy.mjs check
```

The installer regression uses a private mount namespace and a temporary filesystem for /etc. Run it only on a Linux test host that permits mount namespaces.

```sh
sudo bash test/rc91-install-studio-policy.sh
```

See the [recovery review results](RC91-RECOVERY-REVIEWS.md) for the missing live evidence and [qualification record](RC91-QUALIFICATION.md) for the deployment decision.
