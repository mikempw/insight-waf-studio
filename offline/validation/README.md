# Studio RC.88 native merge predictions

This Rust crate uses the existing strict Rust merge engine on raw configuration and proposal text. The Linux CLI and browser worker classify forward risks without loading recorded outcomes. Neither can authorize a change. The original strict report remains authoritative for modeled undo and risk. The browser rejects a prediction that disagrees about the input digests, target, strict status or findings.

* `MODELED_PASS` means the strict engine passed. Service behavior and actual deployment are separate.
* `REJECTION_RISK` identifies a blocking finding or a likely rejection relative to the supplied baseline.
* `WARNING_RISK` identifies monitor timing or implicit access logging.
* `ACCEPTANCE_POSSIBLE` explains why a review case may be accepted. A separate synthetic baseline or modified service example can establish plausibility only. The original stays blocked.
* `UNKNOWN` and invalid input provide no positive assurance.

The CLI accepts one JSON object per line with string fields `base`, `change` and `target`. The target must be `17.5.1.6`. The comparison build is `0.0.25`. An invalid request returns null. Use the bundled browser for customer configurations. The offline worker never needs device credentials or a network request to a VE.

## Reproduce the build

From the repository root on Linux x86-64 or WSL, use Rust 1.92.0 with the wasm32-unknown-unknown target, Clang and LLVM 18, and Node 24. Supply cached Cargo dependencies matching the lock. Windows checkouts need the shell scripts executable in WSL. Set CC_wasm32_unknown_unknown and AR_wasm32_unknown_unknown if the versioned compiler binaries are outside PATH.

```sh
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo test --manifest-path offline/validation/Cargo.toml --frozen
bash offline/validation/build.sh
node scripts/rc88-native-evidence.mjs --current --live
node scripts/rc88-native-live.mjs
node --test test/rc88-native*.test.mjs
```

The script uses a fresh intermediate Cargo directory for each release build. It publishes the checked CLI and Wasm to the requested target directory. This prevents reuse of dependencies compiled without the path-remapping wrapper when the strict verifier shares that output directory. If the comparison fails, investigate the compiler versions, locked dependencies and worker sources before publishing.

The builder compares the generated worker with the one in Git. Use the explicit `--write` flag only for a new build. It stages a temporary Cargo workspace to eliminate checkout-specific dependency identifiers. The compiler wrapper remaps build and source paths. Two source roots produced the same CLI and worker bytes. The earlier frozen predictions remained identical after path normalization.

The test commands replay saved observations offline. The controller's attended validation-only MCP sessions are separate. The latest [paired run](../../RC88-NATIVE.md) describes what was checked and what remains unproven.
