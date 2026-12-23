# RC.61 synthetic controller restore drill

**Result — passed twice on WSL using Node v24.24.0.** Two disposable containers ran in sequence for each trial. The image was `insight-waf-studio:rc60-local` with local image ID `sha256:893c9dd8b4a453932fddce9467a4d3d6cd59bde44a466a0237a51966adc7e7f0`. It supplied the runtime. The drill streamed the current checkout's journal modules and recovery script to both containers, so rerun the test for each candidate revision.

## Reproduce

Use Linux or WSL with Docker, a local Node 24 Studio image and a writable host `/dev/shm`. From the repository root run

```sh
sh test/rc61-dr-container.sh insight-waf-studio:rc60-local
```

The script resolves the image once and disables pulls, networking and health probes. Each container runs as UID 1000 with a read-only root filesystem, dropped capabilities, no host mounts and a private temporary filesystem. Only synthetic fixtures are accepted. The host stages the transfer in a new private directory in shared memory and removes it on exit.

## Checks

1. The source container recorded APPROVED, STARTED and APPLYING for one synthetic target and created an interrupted controller reservation. The backup matched the receipt digest and left the source bytes unchanged. The source container and its temporary filesystem exited before restoration.
2. The destination container started without the source journal. Deleting the controller reservation from a copy of the snapshot produced a structurally valid but altered SQLite file. The restore command rejected it against the original digest and left no output database.
3. The original snapshot restored byte for byte. The restored journal contained three events, the original pending scope and the original controller owner. A second approved request using a case variant of the same target failed to acquire its lock. The pending scope stayed unchanged.

This drill uses one Docker host and a shared transfer path for the digest and snapshot. It demonstrates process and filesystem isolation only. Separate host failure, independent receipt custody, storage loss and appliance recovery still need evidence. The test contacts no BIG-IP and confers no deployment or reentry authority. See [the recovery procedure](RC60-DR.md) before handling operational data.
