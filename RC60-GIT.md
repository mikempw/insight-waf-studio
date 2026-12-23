# RC.60 customer Git receipts

These commands supersede the Git examples in RC28.md. Run from the root of a trusted, fully fetched customer checkout using Node 24. Keep the Studio v2 plan outside that checkout. Use the exact HTTPS origin, a trusted Git configuration, a credential helper or CI identity, and a protected base branch. Disable partial clones and configure noninteractive credentials externally.

## Local workflow

```sh
node "$STUDIO/customer-git.mjs" inspect "$PLAN"
node "$STUDIO/customer-git.mjs" history "$PLAN" "$BASE"
node "$STUDIO/customer-git.mjs" commit "$PLAN" "$BASE"
node "$STUDIO/customer-git.mjs" verify "$PLAN" "$BASE" "$ID"
```

Set BASE to the full tracking commit from inspect. Save ID from the commit response in a trusted review record. Neither value should be derived from a mutable branch when approving a change. The commit step verifies the tracking ref and creates the receipt branch in one local Git transaction. It uses a separate index. The only changed file is a canonical JSON receipt containing schema, plan digest, reviewer-count intent, parent commit and disabled deployment status. Free text, credentials, raw commands and device exports are excluded. Changing any plan bytes changes the digest.

Verify compares the exact local head, base, plan and receipt. History checks up to 20 receipt changes, including the canonical bytes, direct parent and changed path. Deleted, rewritten, mixed-content or missing history may fail verification. Fetch complete history and investigate differences before proceeding. The parent is a Git rollback reference only. Device recovery still requires independently proven restoration through MCP.

## Optional network operations

```sh
node "$STUDIO/customer-git.mjs" publish "$PLAN" "$BASE" "$ID"
node "$STUDIO/customer-git.mjs" review "$PLAN" "$BASE" "$ID"
```

Publish creates a new branch only. Both network commands require the full receipt commit ID as their final argument. Generic Git stops at publication. For supported providers supply STUDIO_REVIEW_API_ORIGIN and a short-lived STUDIO_REVIEW_TOKEN through a secret manager. The CLI strips that token from Git subprocesses. The API response must identify the expected source and target branches and source commit. Both remote refs are checked after the operation. An error after submission can mean the provider accepted the request before drift was detected. Inspect the remote before retrying.

These checks cannot prevent remote changes between requests. Enforce branch protection, required reviewers and stale-approval dismissal on the provider. No command approves, merges or deploys a change. The repository owner remains responsible for Git hooks, configuration, credentials and the sensitivity of existing history. This CLI does not inspect the contents of preexisting customer commits.

## Evidence and limits

Run `node --test test/rc60-git.test.mjs test/rc28.test.mjs test/rc39-authorization.test.mjs`. Local tests use real, disposable Git checkouts. Provider responses are simulated for GitHub, GitHub Enterprise, GitLab, Azure DevOps and Bitbucket Cloud. No external remote publication, provider account, branch protection, merge or device drift qualification was performed. A provider omitting a required field yields an unconfirmed review.

### Loopback HTTPS integration

On Linux or WSL with Node 24, Git, git-http-backend and OpenSSL installed, run `node --test test/rc60-git.integration.mjs`. The fixture creates an ephemeral CA and a bare Git repository under a private temporary directory. It binds HTTPS only to IPv4 loopback, excludes inherited proxy and Git configuration, trusts the fixture CA only in its child processes and removes the fixture on completion.

The test checks a real push and exact remote receipt. It confirms an unrelated staged blob never arrived, rejects a second publication, simulates a concurrent publisher creating the same ref and rejects a changed remote base. An up-to-date Git response cannot certify new branch creation. This transport test does not exercise a hosted provider or authenticate a customer identity.

## Detached review for two reviewers

For a plan exported with **Two reviewers**, the trusted JSON file contains three entries named `author`, `reviewer` and `second_reviewer`. Each has an `id` and an Ed25519 `public_key`. Use distinct case-insensitive names and keys. Each signer controls only their own private signing key. The trust file must be independently distributed. Never put private keys or appliance exports in Git.

Run these separate actions from the Studio checkout with the matching locked verifier. Each signer needs a fresh current export. Keep all private files on a protected system outside the repository.

```sh
node review-plan.mjs submit "$PLAN" "$BASELINE" "$CURRENT" "$TRUST" - "$AUTHOR_KEY" "$SUBMITTED"
node review-plan.mjs approve "$PLAN" "$BASELINE" "$CURRENT" "$TRUST" "$SUBMITTED" "$FIRST_KEY" "$PENDING"
node review-plan.mjs approve "$PLAN" "$BASELINE" "$CURRENT" "$TRUST" "$PENDING" "$SECOND_KEY" "$DECIDED"
node review-plan.mjs verify "$PLAN" "$BASELINE" "$CURRENT" "$TRUST" "$DECIDED"
```

Submission and first approval return exit code 2 for review. Check the returned state before continuing. The second approval can return PASS only after a clean technical preflight. Either reviewer can use `reject` instead. Rejection ends that chain. Store the most recent signed receipt head independently to identify superseded or conflicting branches of an offline review. This local ceremony cannot enforce hosted reviews, prove independent human custody or authorize deployment.
