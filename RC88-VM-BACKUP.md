# RC.88 attended VM backup

Studio has a separate host maintenance command for the two original reserved VEs. This operation changes the host's backup job state and temporarily locks each VM for backup. It cannot configure BIG-IP, run a guest agent, restore a machine, remove a backup or release a quarantine. Keep all other operators and automation off the reserved pair. Run only under an approved maintenance window.

## Scope

* Use the original controller, private inventory and three pinned master sessions from [the paired inspection](RC58.md). Keep other VMs outside the operation. Confirm local storage capacity, source storage health and sufficient headroom during backup. The controller checks Linux filesystem space. Also check free space on the physical volume backing WSL.
* The fixed MCP operation bigip_lab_archive_rc88 accepts an empty argument object. It requires both original incidents, an idle controller, a fresh administrator pipe, owner key pipe and the same approved inventory. The journal and Studio directory locks stay in place throughout the operation. Existing appliance write restrictions remain in force.
* Only the original standalone VM layout with a single attached virtio0 system disk, no active guest agent, no guest hook, no custom backup configuration and no inserted media is supported. A changed or unrecognized layout stops the run. A disconnected unused volume is not part of the attached appliance.
* Both VMs stay online. Studio invokes vzdump in snapshot mode for one fixed VM ID at a time. Each job includes the VM configuration and attached disk. An online capture without guest freeze is crash-consistent. The two captures do not represent a simultaneous application checkpoint. Guest RAM, disconnected disks and external systems are outside the archives.
* Proxmox checks the uncompressed VMA stream using vma verify. The controller seals the compressed stream in authenticated frames, reads it back and compares the encrypted and decrypted digests. It repeats the pair observation and publishes the private manifest only after both complete. A transfer interruption can leave partial encrypted files and a host job. Check job state before retrying. Do not treat an unconfirmed directory as a complete backup.

## Controller setup

Use the original Linux or WSL journal owner and Node 24. Protect swap, crash dumps and process access. The complete image can include private keys and device credentials. Never put it in customer Git, logs, browser storage or a support bundle. Retain the manifest, its independent pin and the backup key through approved protected storage. A DPAPI key held only by the current Windows account does not ensure off-host recovery.

The operator supplies the approved inventory digest, pins and sockets. The Linux administrator supplies a separate anonymous pipe on descriptor 4 owned by root containing compact UTF-8 JSON, with no newline. The value is an array of the string rc88-stream-attached-pair, the approved inventory SHA-256 and the current integer Unix time in milliseconds. The request expires after 30 seconds for starting the operation. A protected launcher should create this pipe and drop to the journal owner before launching Studio. Never source a controller-owned script as root. This local authorization is limited to backup. It does not prove management exclusion or carry an incident signature.

Create a dedicated fresh 32-byte key through the [key helper](RC88-REQUALIFY.md). Give only the intended consumer the raw key through an anonymous pipe. Close the key helper's copy of the approval descriptor. With the approved launcher holding descriptor 4, the controller command is

~~~bash
umask 077
set -o pipefail -C
backup_key Open 4<&- | node scripts/rc88-vm-backup.mjs capture \
  "$INVENTORY_SHA256" "$PINS" "$PRIMARY" "$SECONDARY" "$HYPERVISOR" \
  3<&0 </dev/null > "$PRIVATE_RECEIPT"
~~~

Require key helper exit 0, controller exit 1 with a completed HOLD receipt and two verified streams. Exit 2 means unconfirmed. Save the returned id and pin separately. Ensure the master sessions remain authenticated until the paired observation finishes. The existing paired observation allows at most 30 minutes between the start and finish of its samples.

## Verify from protected storage

Use the original key and independently retained receipt. This operation requires the original controller history and inventory. It does not contact either appliance or the hypervisor.

~~~bash
backup_key Open | node scripts/rc88-vm-backup.mjs verify "$ID" "$PIN" 3<&0 </dev/null
~~~

Studio validates the manifest, authenticated frame sequence, terminal frame, complete digests, VM identity, disk mapping, configured capacity, boot signature and every addressable cluster of each disk. It reconstructs blocks in memory and discards them. The supported layout is a narrow subset of the [Proxmox VMA format](https://lists.proxmox.com/pipermail/pve-devel/2012-November/004704.html). Do not use a successful archive check as proof that a VE will boot or serve traffic.

The readback also enforces the capture layout on the archived VM configuration. It rejects ambiguous disk identifiers, duplicate settings, additional attached storage, inserted media, hooks, guest agents, orphaned configuration records and empty trailing extents. The two existing encrypted archives passed this stricter readback against their retained local receipt on 24 December 2026. The regression suite exercises fragmented sparse and dense disk input using synthetic data.

## Isolated disk reconstruction

The Linux-only `inspectRestoreDisk` library function is for separately authorized local recovery exercises. The ordinary verification command still discards all disk data. The library takes an already opened, empty, owner-only file handle. The caller must create it exclusively on a private encrypted temporary filesystem, protect process memory and crash handling, and keep a guest disconnected from host networks. The library checks file ownership and access flags. It cannot prove the filesystem is encrypted or enforce hypervisor isolation.

Cluster writes use their original disk positions. Unallocated regions stay sparse. The boot cluster is written only after frame authentication, full cluster coverage and the terminal checks. The caller must compare the returned stream digests with the original pinned manifest and recheck controller history before attaching anything. Discard all output on failure. A partial file or a file left after interruption is unsafe to attach. Never attach this image to a production guest. Clean up the disposable copy, consoles and encryption mapping after the exercise.

Booting a copy does not prove monitored traffic, committed rollback or eligibility. Follow [the seven-step procedure](RC88-REQUALIFY.md). Studio does not accept archive receipts as approval for any write.

## Attended boot results on 24 December 2026

Two [isolated boot observations](test/rc88-isolated-boot.json) came from temporary QEMU 8.2.2 guests under KVM on WSL. The operator used a temporary local harness outside the application. The permanent CLI verifies archives and cannot launch a VM. Each authenticated disk was booted separately in a private network namespace with disconnected virtual adapters. No guest had access to the originals. Neither guest was reactivated. After the test, both guests stopped, their storage was unmounted and the disposable encryption mapping, images, consoles and tools were removed.

| Configuration | Disk | CPUs | RAM in archive | Test RAM | Disconnected adapters |
| --- | ---: | ---: | ---: | ---: | ---: |
| ASM + LTM | 123 GiB | 6 | 16,384 MiB | 11,264 MiB | 5 |
| APM + LTM | 113 GiB | 2 | 16,000 MiB | 11,264 MiB | 3 |

The initial ASM boot without an emulated display stopped progressing before disk writes. Adding a virtual VGA device enabled startup. During startup some checks were incomplete, including provisioning on the APM copy. Two later serial-console observations per copy reported version 17.5.1.6 build 0.0.25, MCPD running, last configuration load successful, expected provisioning and active standalone status. The probes checked for empty LTM node, pool, virtual server, VLAN and self IP listings. No customer policy or traffic behavior was tested.

Both copies reported an invalid license in the console prompt and the direct license command while the readiness flag returned yes. The [original pair](test/rc88-original-license-signals.json) separately returned active module headings twice without an explicit invalid marker. No license keys or raw console output are in the records. The cause of the license difference is unconfirmed. A supported licensed recovery environment is required before testing service continuity. These historical observations cannot substitute for a fresh signed recovery decision.
