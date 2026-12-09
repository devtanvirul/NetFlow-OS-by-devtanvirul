# Final qualification preparation — 2026-12-09

## Frozen preparation baseline, not build authorization

Source f08f1f7df7b2455a9d0db7d2b8a0b7094b86b1ff, tree 208c5fc1ddfab522601f5e60ac04ec3e0e9bf866, branch setup-native-final-review. Exact CI run 48276407474/job 148207245080 SUCCESS: actual disposable owned journal recovery, terminal guard close and exact snapshot/health before receipt acknowledgement and guard open, failure preserves receipt; staged candidate host compilation and fresh schema OK. Earlier 887853e7fb2052201bc61bd766aa814e4a8d278b run 48275598291/job 148204414894 SUCCESS: sealed readback and bound firewall rollback. Setup capability and staged package subtests on 2d36524b73f27d89d01ae4c2a059e682c56adc9f run 48274794677 passed; that run remains FAILURE overall (owned receipt fixture mismatch), corrected by successor. No new test execution needed for this documentation checkpoint.

This exact source is a candidate for *limited diagnostic qualification*, not release or full feature qualification. Installed recovery remains firewall-only. Setup remains validation-only; packaged native-network-evidence reports activation_ready=false. Full topology coordinator and independent proof providers are not packaged/activated. No approval to build, dispatch workflow, open PR that triggers a build, publish, flash or contact production. A later source change requires a new exact SHA and affected verification.

## Decision and prerequisite checklist

| Prerequisite | Status / acceptance |
|---|---|
| Host source baseline | PASS, exact SHA/tree/job above. |
| Qualification scope | Proposed: one isolated x86 diagnostic candidate to investigate the existing integrated warm reboot failure and test the actual packaged firewall recovery/readback; NOT full setup activation or Cudy qualification. Owner approval required. |
| IPv6 product behavior | OPEN: recommend preserving existing product features and explicitly defining safe per-zone IPv6 policy. No silent disable. For initial diagnostic only, the existing narrow IPv4-only observer rejects unsupported IPv6 and must keep activation blocked. It cannot qualify native stock IPv6 defaults. |
| Full native development | OPEN: bind trusted prior/next profiles to exact snapshots, integrate authenticated setup apply/recovery and native evidence providers for real netifd DHCP/odhcpd, PPPoE session, WISP station, VLAN/DSA/offload, continuous containment, openNDS loaded config/lifecycle, TLS/CGI/authenticated management and end-to-end. Preserve agreed feature scope and UI/SQLite v5. |
| Restricted artifact retention | BLOCKED: owner-provisioned separate private QA repository, least privilege, environment approval, exact-source review and approved scanner/retention workflow. Public source repo artifacts are not private. Original private repository not authorized. |
| Build permission | NOT GRANTED: explicit owner permission for one exact-source isolated build and its qualification scope; no automatic workflow dispatch. |
| Physical device | BLOCKED: owner previously reported no spare standard Cudy WR3000S V1. No production replacement or substitute x86 result. |

## Diagnostic qualification contract (only after approval and prerequisites)

- Preserve pinned OpenWrt 25.12.6 and openNDS 11.2.0, authenticated release checksums/signature, isolated signing trust and negative empty-trust check, existing profile/package/rootfs checks and safe-output allowlist. Review private workflow hooks per PR17 `qa-review/BOOT_AND_RETENTION.md` at c66335b57cc33bf2b7ab0e6680cb2fb5e45e4ec6. Verify scanner negative fixtures before retaining any approved artifact. No public BIN or raw integrated disk/log/register dump, no state/keys/DB/config exports. Private retained exact image SHA with scratch copies verified before use; never use original production keys.
- Use existing pc/TCG single-thread, 512 MiB, virtio raw, no NIC for the mandatory warm boot baseline. Preserve absolute 240s through console/native readiness/new boot ID and same live QEMU process. First test one primary integrated path with actual signed lab packages, native procd, fw4/uhttpd, firewall transaction recovery, guard/receipt/audit and diagnostic checks (actual native diagnostic may fail on stock IPv6 profile; record failure, never modify stock configuration simply to pass). Prior integrated run 48238366636/job 148078998973 failed warm boot; setup-without-pending control failed too; clean/injected-only passed. Root cause unknown. Do not run equivalent controls just to obtain PASS. Stop at first primary failure, preserve sanitized phase evidence. Any new discriminating control requires a specific hypothesis and explicit authorization; no automatic retry, alternative success criterion, forced cold reboot, timeout extension or security removal.
- Existing workflow on public source does not establish private retention. Do not dispatch it as a shortcut. Review exact private workflow, source import, retention and gates first. This document does not provision or execute that workflow.
- Full native qualification requires later integrated actual service/network/management evidence and mandatory ten cold + ten same-process warm tests on exact candidate, not one diagnostic pass. Include actual DHCP/PPPoE/WISP, isolation, guest, portal/auth/revocation, expiry, setup/recovery, billing/persistence, watchdog crash/reboot and SQLite integrity. Do not represent a narrow diagnostic as completed product development.

## Target and final release contract

Standard cudy_wr3000s-v1, cudy,wr3000s-v1, mediatek/filogic, aarch64_cortex-a53, OpenWrt 25.12.6. Not ubootmod. Owner-provisioned isolated spare with exact board/partition/profile verification, stock recovery rehearsal and offline calibration/bootloader backup before separately approved flash. Ten cold plus ten warm tests on same retained BIN digest, controlled power interruption (never during flash), SQLite integrity/foreign-key/ledger recovery, UBI, Wi-Fi/ports/DSA/offload, all modes and native security, resource/overlay/throughput evidence. Actual final clean target build, package/signature/digest/reproducibility and all applicable gates reverified before separate release approval. Approximate 15 MiB target, historical inert 11.11 MiB only, not new measurement. No Final BIN exists for current source.

## Next action / stop

Do not create another equivalent host-only review batch. Owner must settle IPv6 product scope and private QA destination; proceed with real integration work and a separately authorized diagnostic plan only where prerequisites are available. If unavailable, stop at this checkpoint. No firmware, SDK, ImageBuilder, QEMU, production access, main merge or publication this turn. Final BIN NOT QUALIFIED; flash_authorized=false.
