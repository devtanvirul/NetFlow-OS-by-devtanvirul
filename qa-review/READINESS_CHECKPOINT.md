# Review-only readiness and release checkpoint — 2026-12-09

Tested source: `eeb93c66ed4f1d4f21da89050c97b7848a5dfe0f`. This documentation-only checkpoint does not change tested source or create a new PASS. All work is off-router. PR #18 holds individual milestone comments. No new firmware, emulator run, or production activation.

## Exact verified CI evidence

| Component | Tested source (abbreviated) | Run | Evidence scope |
|---|---|---|---|
| Canonical IPv4 policy rules | 1a9ab6a | 48246931988 | Isolated kernel rule/route observation |
| Topology reload order | 2785077 | 48248297303 | Host scope and callback fixture |
| Independent rollback | 7aa79a7 | 48248638663 | Host filesystem journal fixture |
| Quarantine guard | 0ea9d34 | 48250135197 | Isolated IPv4/IPv6/L2 traffic; not continuous or hardware |
| Bounded service executor | bff24f1 | 48250999440 | Fixed-argv re-exec fixture |
| Topology transaction | 0d40ef2 | 48251634070 | Host guarded journal fixture |
| Owned confirmation | f10429e | 48251932378 | Host authorization and rollback fixture |
| Durable audit | e1230db | 48252425716 | File-backed SQLite and journal fixture |
| Web listeners | b7eb12e | 48252905542 | Real isolated sockets, no service identity/TLS |
| Wired addresses | 9eda5de | 48253811735 | Isolated kernel addresses and routes |
| Bridge membership | 2e0b96c | 48254402450 | Isolated bridge membership; no DSA hardware |
| DHCP/DNS bindings | 412b5dc | 48254816251 | Synthetic actual sockets; no protocol or ownership |
| DHCP executable identity | e92c290 | 48255242774 | Actual isolated dnsmasq executable and netns |
| openNDS lifecycle | d60cbea | 48255538766 | Typed sample fixture; not actual daemon |
| Service inventory | 6fd5c4a | 48255925712 | JSON fixtures, no native ubus invocation |
| Guard readback | 6996058 | 48256397843 | Actual isolated nft readback, not exact fw4 policy |
| Native readback | 0b03052 | 48256731924 | Re-exec fixture; native paths compiled only |
| Unified health | eeb93c6 | 48257112341 | Stubbed native probes; all independent proofs mandatory |

Run links use https://github.com/devtanvirul/NetFlow-OS-by-devtanvirul/actions/runs/<run>. Full exact SHA evidence and original failure/correction details are recorded in PR #18 comments. No inference of integrated runtime qualification from isolated component tests.

## Release blockers (not waived)

- Last approved integrated source f9b72b0946a410686dfa251e1633506ad06e4bbd, run 48238366636/job 148078998973 FAILURE. Durable unconfirmed transaction and restart checks passed; mandatory warm reboot timed out. Same-image clean/injected-only controls passed warm reboot, setup control failed; setup/runtime differential is not a proven root cause. No retained image. Subsequent gates skipped, not passed. See PR #18 comment 7542389616.
- Default ImageBuilder-only comparison PR #19 source cb1acb6531c45338981aae1ffe7bda496bc58749 run 48237323791 SUCCESS; not a replacement for integrated firmware qualification.
- Prior inert Cudy size report 11,653,396 bytes and 135 manifest packages is not a retained BIN or current-source size measurement. No final artifact SHA or flash authorization.
- Required native independent evidence providers remain absent. Current wired-only review composition refuses PPPoE/WISP, and cannot authorize production activation. Actual fw4 rules, service ownership, lease/bridge/wireless provenance, DHCP/DNS protocol, openNDS and authenticated management, continuous containment and offload proof remain open.
- Owner has no spare Cudy WR3000S V1. Target boot/power interruption, stock recovery and physical checks cannot be completed on production hardware. Private QA retention repository must be owner-provisioned; explicit exact-source build and flash approvals remain separate.
- Preserve existing release gates including 10 cold + 10 same-process warm boots, mandatory 240s integrated deadline, lifecycle and security regression, target tests, backups/recovery, final clean build and separate release approval. Do not repeat old runs or generate more firmware without approval.

## Next action

Implement exact read-only fw4 policy verification against the approved includes, not just table presence, before attempting native evidence composition. Keep scope review-only. No main push, merge, firmware build, publish, flash, production read or write. If genuinely blocked, report rather than invent evidence or run redundant tests.
