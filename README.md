# Insight BIG-IP Studio 1.06

**1.07 development** · [Deploy a fixed configuration](VE-QUALIFICATION-107.md#deploy-a-fixed-configuration-on-an-enrolled-ve) · [Check all 41 forms](VE-STATUS-107.md) · [Review paired rollback evidence](VE-QUALIFICATION-107.md). Twenty-three of the 41 forms offer a fixed change tested on both VEs. The LDAP example creates an unattached server with a temporary test value generated on the VE. It never attempts directory authentication. The two new [WAF configurations](VE-STATUS-107.md#task-tracker) attach a new transparent policy or turn off staging for signature 200104718 in a new detached policy. Neither checks traffic enforcement. The [single UDP listener](UDP-107.md) requires GTM and LTM and one empty VLAN. The [standalone transparent policy](VE-STATUS-107.md) requires only ASM and LTM and a clean inventory. It leaves the WAF editor draft untouched. The [two CGNAT examples](VE-QUALIFICATION-107.md#cgnat-provisioning-and-recovery) require a standalone VE with just CGNAT and LTM nominal. The [detached anti-fraud profile](VE-QUALIFICATION-107.md#fps-profile) requires only FPS and LTM nominal. The [HTTP rule attachment](ATTACHMENT-107.md) requires an existing listener and rule. The [detached GTM link](LC-LAB-107.md) requires only GTM and LTM nominal, LC unprovisioned and no existing data centers or links. GTM saves the change automatically. The [detached APM policy](VE-QUALIFICATION-107.md#detached-per-request-policy) requires only APM and LTM nominal. Its only path leads to Reject. Keep it unattached. Other examples include the detached application template and the two labels for the same return-only iRule. See [the exact configuration files and recovery checks](VE-QUALIFICATION-107.md#detached-file-tests). The installation steps below describe the published 1.06 release.

Plan a BIG-IP change, check dependencies, and see how to undo it before touching a device. Studio can build a service from scratch, compare two local configurations, or help you edit a WAF policy.

**Start offline.** The example runs without a BIG-IP, configuration export, device credentials, Docker, or WSL. Studio checks supported rules in your browser using a model tested against the BIG-IP configuration validator (MCPD) on two Virtual Edition (VE) appliances.

[Run offline](#run-offline) · [Try a change](#try-a-change) · [Choose a task](#choose-a-task) · [Connect a BIG-IP](#connect-a-big-ip) · [Build and verification](#build-and-verification)

## Run offline

**Already have `Studio-Offline-1.06.mjs`?** Open a terminal in its folder, run `node Studio-Offline-1.06.mjs 8081`, and open [Studio Offline](http://127.0.0.1:8081/).

**Starting from GitHub?** Install Git and Node.js 24. The commands below work in PowerShell or a shell on Linux. They select the [1.06 development branch](https://github.com/mikempw/insight-waf-studio/pull/150) and build a single file next to the repository. The offline build needs no `npm install`.

```sh
git clone --depth 1 --branch studio-106-extended-tasks https://github.com/mikempw/insight-waf-studio.git
cd insight-waf-studio
node scripts/rc88-offline-build.mjs ../Studio-Offline-1.06.mjs
node ../Studio-Offline-1.06.mjs 8081
```

Open **[http://127.0.0.1:8081](http://127.0.0.1:8081/)** in your browser. Keep the terminal open while using Studio. Press **Ctrl+C** to stop it. To run it again, repeat only the last command from the repository folder.

- **Port in use?** Replace `8081` with `18081` in the last command and open [the same port in your browser](http://127.0.0.1:18081/).
- **File already exists?** The builder never overwrites an existing file. Start that file directly or choose a new filename in both `node` commands.
- **Taking Studio offline?** Copy the generated file to a workstation with Node.js 24. See the [published checksum](STUDIO-OFFLINE.md#start-the-offline-editor) for the build made with Node.js 24.18.0.

<details>
<summary>Update an existing offline checkout</summary>

Run these commands in a clean checkout of `studio-106-extended-tasks`. Save any open plans and stop the old offline server first. If `git branch --show-current` prints a different branch, use the fresh clone instructions instead.

```sh
git pull --ff-only
node scripts/rc88-offline-build.mjs ../Studio-Offline-updated.mjs
node ../Studio-Offline-updated.mjs 8081
```

Use a fresh filename for each build. Connected installations have [separate upgrade steps](STUDIO-DEPLOYMENT.md#backup-and-upgrade) to preserve controller data and rollback history.

</details>

## Try a change

The sample raises a node’s connection limit from **20 to 50**. You can verify the complete round trip without supplying a `.conf` file.

1. Under **Common tasks**, select **Start guided setup** → **Try a sample change**.
2. Select **Review change**. Look for `sample-bigip.conf` and `connection-limit 50`.
3. Select **Verify offline**. On **Review the verified rollback**, confirm the command restores `connection-limit 20`. You can save the rollback commands and verification report here.
4. Select **Approval** → **Approve simulation** → **Finish**. **Execute changes** stays disabled. The entire exercise stays in the browser.

<details>
<summary>See the expected rollback screen</summary>

![Studio Offline shows the simulated rollback restoring the example node’s connection limit to 20](docs/sample-rollback.png)

</details>

## Choose a task

| I want to… | Start here |
| --- | --- |
| Create a virtual server and pool | **Publish an application** → follow the [service example](APPLICATIONS.md). |
| Inspect a configuration or add a backend | **Import BIG-IP configuration** or **Modify an application** → **Explore sample inventory**. |
| Combine modules or plan Git review | **Advanced configuration** → choose modules, objects, targets, and repository settings. The [wizard](WORKFLOW.md) records Git review preferences without publishing changes. |
| Check an existing TMSH batch or configuration merge | **Verify changes** → select the input type. See [offline checks](STUDIO-OFFLINE.md). |
| Build or edit a WAF policy | Under **WAF policies**, select **Create a policy** or **Open a file**. Review the changes before exporting. |

**When do I need my own configuration?** A file-free check uses assumed starting objects. For a rollback that reflects your existing values, open **Optional configuration file for rollback**, choose the original `bigip.conf`, and verify again. Review warnings and save the report with the inverse commands. Keep exports, credentials, keys, and controller journals out of Git.

## Connect a BIG-IP

Use a connected controller for fresh appliance checks. The offline editor cannot contact a device. Choose **one controller per target** and keep its journal for recovery.

| Edition | How to start | Default address |
| --- | --- | --- |
| Windows x64 controller | Extract the Windows ZIP and open **Launch Studio.cmd**. | [Port 8090](http://127.0.0.1:8090/) |
| Linux x86-64 controller | Extract the operator archive and run `node studio.mjs` from `Studio-Operator-1.06`. | [Port 8090](http://127.0.0.1:8090/) |
| Docker controller on Linux amd64 | Follow the [controller container instructions](STUDIO-DEPLOYMENT.md#start-studio) using the extracted Linux package. | [Port 8090](http://127.0.0.1:8090/) |
| Local evaluation | From the repository root, run `docker compose up --build -d`. Stop with `docker compose down`. This edition is for evaluation only. | [Port 8080](http://127.0.0.1:8080/) |

If you have source code only, follow [Rebuild the packages](STUDIO-DEPLOYMENT.md#rebuild-the-packages). For the connected editions, [sign in and check the bundled worker](STUDIO-DEPLOYMENT.md#start-studio), then [enroll a standalone BIG-IP](STUDIO-DEPLOYMENT.md#enroll-one-standalone-big-ip). Select **Check on enrolled BIG-IP** to review the target, change, and rollback before deciding whether to deploy.

### What a pass means

- **Offline verification** checks modeled behavior against the selected baseline. Recorded lab results describe the tested examples. They cannot establish current device state or application health.
- **Live review** checks an eligible proposal against the enrolled device. A validation-only transaction is discarded. A successful review alone does not demonstrate a committed rollback.
- **Deployment** requires an eligible operation, a fresh review, and a verified inverse. Studio checks readback and service health. If the outcome is uncertain, [inspect the journal and device state](STUDIO-DEPLOYMENT.md#review-deploy-and-recover) before retrying.

The live scope is **standalone TMOS 17.5.1.6 build 0.0.25**. Of 79 wizard tasks, 35 have a live path under specific conditions. A separate pool priority operation brings the total to 36. The remaining tasks include one read-only measurement, [41 VE changes still under review](VE-BACKLOG-106.md), and two hardware-only tasks. WAF publication, HA and fleet execution, arbitrary TMSH, and saving startup configuration are outside this scope.

See [supported tasks and module requirements](TASK-LIMITS-106.md), [paired appliance results](MCP-QUALIFICATION.md), and [MCP tools](MCP.md).

## Build and verification

For a quick check from the repository root with Node.js 24, run

```sh
node --test test/release-version.test.mjs test/survey-review106.test.mjs
```

For a built controller checkout, run `node scripts/release-readiness.mjs`. A ready report applies to the supported operations. Each target still needs its own review.

<details>
<summary>Full Linux regression and native Rust builds</summary>

Use Linux x86-64 or WSL, a full Git history, Rust 1.92.0, cached Cargo dependencies, Node.js 24.18.0, Python 3, and OpenSSL. If you used the shallow clone above, run `git fetch --unshallow` first. The test runner checks both the historical and current native binaries. Keep the historical binary separate from the active verifier.

```sh
npm ci
npm ci --prefix delivery
bash scripts/build-recorded-cli.sh
cargo build --locked --offline --release --manifest-path offline/Cargo.toml --bin bigip-offline
install -Dm755 "${CARGO_TARGET_DIR:-offline/target}/release/bigip-offline" offline/bin/linux-x86_64/bigip-offline
node scripts/rc91-regression.mjs
```

Run timing-sensitive regressions separately from heavy builds. See the [1.06 handoff](HANDOFF-1.06.md) for package checks and browser tests.

</details>

## Optional restricted device connections

For evaluation environments with a management allowlist, see [restricted Compose setup](README-ARCHIVE.md#optional-restricted-device-connections) and [enterprise access](ENTERPRISE.md). The connected controller uses [its own enrollment procedure](STUDIO-DEPLOYMENT.md#enroll-one-standalone-big-ip).

[Earlier releases, replay setup, and format references](README-ARCHIVE.md) are preserved for troubleshooting older installations.
