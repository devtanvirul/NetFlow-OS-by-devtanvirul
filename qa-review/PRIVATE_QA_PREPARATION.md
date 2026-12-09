# Private QA repository and qualification plan — 2026-12-09

Status: DESIGN READY FOR OWNER REVIEW; REPOSITORY NOT PROVISIONED; NO EXECUTION AUTHORIZED.
Source repository devtanvirul/NetFlow-OS-by-devtanvirul confirmed public by repository metadata. Frozen diagnostic source 08e9ff72e190b6d7820820880b8f268d3314f456, tree 153f5e651d3aee20dee369feb8a683982fc4bc6c, targeted run 48301982971/job 148296407917 SUCCESS. The documentation-only checkpoints are not substitute build source SHAs. Do not import the original private repository or production state.

## 1. Proposed owner setup (no code import or build)

- Create a new standalone PRIVATE repository, proposed name NetFlow-OS-Private-QA, under an owner-approved personal or organization account. Do not fork, mirror or change visibility of the public source repository. Initialize with README only, no workflows, no credentials, no template containing automation.
- In Settings > Actions > General disable Actions immediately. Leave it disabled until all reviewed hooks, trust and approvals are ready. Restrict actions/reusable workflow access to this repository; disable cross-repository sharing, PR creation/approval and write tokens. When later enabled, minimum contents: read and pinned allowlisted action revisions only; no pull_request, push, schedule, repository_dispatch, pull_request_target or automatic build trigger. Use ephemeral hosted runner, not production network or shared persistent runner. Restrict repository access to explicitly approved people and least-privilege scoped connectors.
- Set proposed log/artifact retention to 14 days; keep only approved unqualified diagnostic image and digest/manifest/source record, with cleanup at completion or expiration. No release assets, public upload, raw integrated serial, disk, register or key/state/DB/config export. Never commit images to git. Logs also require sanitized output, not only artifact scanning.
- Configure protected branch and environment owner-approved-private-qa with required independent reviewer, prevent self-review, restrict to reviewed workflow revision/branch and disallow admin bypass where supported. GitHub private repositories on Free/Pro/Team do not offer required-reviewer deployment protection (official docs reviewed 2026-12-09). Verify plan/actual effective protection; if unavailable, keep Actions disabled. A separate owner-controlled offline isolated QA execution design may be evaluated and explicitly approved later; it is NOT an approved alternative or authorization here. Do not treat a typed approval string as equivalent to independent approval.
- Owner returns repository URL, confirms visibility, permissions, Actions disabled, retention configuration and actual approval mechanism. Connector can read repository metadata and commit files but does not expose repository creation/admin settings tools; no repository was created or configured this turn. Never request PAT/private key via chat.

## 2. Review of historical template (not approved to copy or run)

Reviewed qa-review/private-candidate.yml.example at c66335b57cc33bf2b7ab0e6680cb2fb5e45e4ec6. It is inert, has pinned checkout/upload, read-only permissions, private visibility condition, environment, first-attempt check, scanner hooks and restricted three-file retention. Gaps requiring a reviewed replacement:

- Default checkout targets the QA repository, not the separate public source. Keep private QA controller checkout pinned and separate from a clean detached checkout of the fixed public source repo+40-hex SHA. Check both commit and expected tree, reject dirty/submodule/unreviewed generated state. Do not import public workflow history into the QA default branch; do not execute public workflows. Record controller revision and source provenance independently.
- User-entered source_sha and BUILD-ONCE string are not authorization, run_attempt == 1 and concurrency do not prevent repeated new runs. Future design requires owner-bound immutable source/target/scope approval and one-use authorization record reserved before execution; reject duplicate dispatch, rerun, wrong SHA, wrong target or expired approval. Review enforcement independently; no implementation claimed.
- Required reviewer gate and actual repository permissions must be verified, not inferred from environment name. Private repo alone does not guarantee restricted access; no bypass on unsupported GitHub plan. Do not enable Actions until this is settled.
- Historical template targets a Cudy BIN. The first proposed diagnostic is instead a single isolated x86/64 integrated image for warm-reboot investigation, not Cudy qualification. Separate target-specific authenticated inputs, artifact type and approvals. No generic candidate.bin naming that confuses an x86 image with target sysupgrade.
- Existing hooks verify-upstream-signatures, build-clean-once, scan-candidate-and-stage, test-scanner are intentionally absent. Require reviewed implementations, fixed commands, strict bounds and scanner positive/negative fixtures before enabling any build. No default secret trust or shell interpolation from untrusted dispatch input. No workflow installation or execution this turn.

## 3. Required qualification sequence (each stage needs separate approval where applicable)

| Stage | Acceptance gate | State |
|---|---|---|
| A: private repository and retention | Owner-approved distinct private destination, Actions disabled, access and plan verified, approved independent review or separately approved alternative | BLOCKED |
| B: controller and provenance review | Pinned controller + public source commit/tree, verified upstream signing fingerprints and signed checksum list for exact target, approved hooks, negative seeded scanner fixtures, safe output, one-use authorization, no production data | NOT IMPLEMENTED |
| C: one x86/64 diagnostic | Separate explicit authorization for exact source and controller, one build, scanner-approved private image and SHA; same image copied to scratch for tests | NOT AUTHORIZED |
| D: integrated native warm reboot | Same live QEMU process, pc/TCG single-thread, 512 MiB, virtio raw, no NIC for primary baseline, absolute 240s readiness, new boot ID, actual procd/fw4/uhttpd/transaction guard/audit, sanitized phase evidence; stop first failure | BLOCKED, previous 48238366636/job 148078998973 failure unresolved |
| E: full native product qualification | Stock DHCP/PPPoE/WISP, IPv6/NDP/odhcpd per zone, DSA/bridge/offload, openNDS actual authentication and recovery, TLS/CGI/admin, UI and SQLite v5, billing/expiry/restore, power-loss and timing; 10 cold + 10 same-process warm per applicable candidate | OPEN |
| F: Cudy target qualification | Separate approved clean target build, signed inputs, standard cudy_wr3000s-v1 profile, exact device revision/partition, isolated spare, verified stock recovery and offline board backups, separate flash approval; 10 cold + 10 warm plus controlled hard-cycle integrity and physical tests | BLOCKED |
| G: release | Exact final SHA/BIN digest, manifests, size/overlay/RAM/CPU/throughput evidence, security/feature/recovery gates and explicit owner release approval | NOT QUALIFIED |

OpenWrt 25.12.6, openNDS 11.2.0; standard Cudy WR3000S V1 mediatek/filogic aarch64_cortex-a53, not ubootmod. Approximate 15 MiB target, no current measured result. No production-router access or activation. Setup remains validation-only, activation_ready=false; firewall-only installed recovery. Preserve agreed features and per-zone fail-closed IPv6 direction.

## 4. References and stop condition

- GitHub environments and plan limits: https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments
- GitHub Actions repository settings: https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository
- GitHub security reference: https://docs.github.com/en/actions/reference/security/secure-use
- Historical qa-review/BOOT_AND_RETENTION.md and qa-review/private-candidate.yml.example at c66335b57cc33bf2b7ab0e6680cb2fb5e45e4ec6.
- Current qa-review/FINAL_QUALIFICATION_PREPARATION.md.

Stop here until owner provides distinct private QA destination and confirms actual protection. No firmware/SDK/ImageBuilder/QEMU execution, CI dispatch, source activation, main merge, publication, private source import or production access. Final BIN NOT QUALIFIED; flash_authorized=false.
