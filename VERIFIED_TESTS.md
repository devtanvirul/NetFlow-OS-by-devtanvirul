## Native recovery release correction — 2026-12-09

- Exact 4b916f66863384e7aa518b2173ef8d5b7c103482 run 48301610571/job 148295083305 FAILURE: host integration binary compiled, fixture aborted at put() fsync(d) because AT_FDCWD is not a real directory FD. Actual durable release integration did not execute; staged diagnostic/watchdog compile skipped. Last verified checkpoint 4090387efd28ff19e680df0e4225c073ac84f549 run 48300208913 remains SUCCESS.
- Corrective batch: (1) open private fixture root with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and pass real FD for release marker creation and directory fsync; preserve all durability assertions; (2) exercise actual nonempty nft heartbeat preventing terminal guard release, then clear and verify exact health; (3) unsafe committed offload settings block marker-free idle release, restore safe fixture bytes and retry; (4) independently verify final failed release leaves both actual nft guard tables present. Only fixture/workflow changes, no production security check relaxation or additional target package dependency.
- Combined targeted host CI pending: corrected real nft/SQLite release integration and staged diagnostic/watchdog compile. Actual stock OpenWrt fw4/UCI/procd, real PPP/WISP, physical power cut, target memory/latency and continuous containment still unqualified. No new PASS until exact CI terminal evidence.
- Next verify exact corrected CI; if verified, stop creating equivalent host-only batches. Remaining native activation/stock qualification requires independent evidence, separate private QA destination/retention plan, exact-source isolated diagnostic authorization, unresolved warm boot investigation and spare Cudy. No firmware/SDK/ImageBuilder/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED; flash_authorized=false.

---

## Native recovery release integration — 2026-12-09

- Previous exact 4090387efd28ff19e680df0e4225c073ac84f549 run 48300208913/job 148290172315 SUCCESS: actual final accounting reads counters only under ready journal lease; busy/release/unsafe/inventory/deny failures preserve buffered SQLite usage; staged runtime host compile.
- New batch: (1) installed recovery-health diagnostic now requires direct committed firewall offload/auto-includes settings before and after effective UCI and exact guarded nft readbacks, sharing runtime bounded nofollow reader; (2) pending/native diagnostic uses same committed+effective validation, wipes effective UCI scratch, corrects clock overflow margin for 20s native sample; (3) combined real isolated nft guard script and native readback with durable journal and SQLite audit, including process exit after ack, ordinary open refusal while release obligation remains, drift/health/open failure and exact retry. Only fixture state paths rebased, actual nft commands and parser used. (4) affected staged diagnostic/watchdog host compile. No new target package dependency, UI/DB schema change or activation.
- Targeted CI pending. Effective UCI is still sampled, not loaded configuration proof. Integrated fixture uses real nft and SQLite, but not actual stock procd/fw4 reload/UCI service or power cut; injected open/health errors remain callbacks. Full bounded ruleset capture may fail closed with large customer inventories; target memory/latency unqualified. No proof of continuous containment or vendor acceleration absence. WISP, real PPP authentication and full setup activation remain blocked.
- Next verify exact CI. Do not create equivalent host-only review batches; if no independent meaningful native integration remains, stop and obtain private QA prerequisites and exact-source authorization before any isolated diagnostic build. Warm reboot failure and spare Cudy remain open. No firmware/SDK/ImageBuilder/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime shutdown accounting and recovery coordination — 2026-12-09

- Previous exact db366aa0ef0fdc478144ddd1658c2534be2c3408 run 48299651821/job 148288225139 SUCCESS: durable release survives process exit after SQLite commit and receipt ack, drift/failed health/open/unsafe marker rejection, exactly one audit; affected rollback/receipt/runtime lease tests and staged runtime/watchdog compile.
- New batch: (1) defer startup fw4/flowtable readback until after acquiring the shared recovery-ready journal lease, retaining deny-first and no DB/layout reset before verification; (2) shutdown final accounting samples actual counters only under the same shared nonblocking journal lease, after reestablishing deny and checking current customer/rate inventory and staged fixed forwarding/L2 guards; (3) skip fresh sample while writer is busy or any recovery/release marker remains, still flush previously validated buffered SQLite usage, fail on unsafe state/failed deny/inventory or readback, invalidate telemetry cache; (4) isolated actual nft layout and final counter read with SQLite checkpoint and bucket assertions, busy/release/unsafe/inventory/deny negative cases and staged runtime host compile. No schema/UI or dependency change, no activation.
- Targeted CI pending. Unsampled traffic can be lost when a final sample is skipped or counters are reset; do not claim complete byte accounting across crashes or transaction recovery. Existing cooperative lock and fail-closed scope unchanged, not proof of actual procd/target timing or hardware. Legacy startup behavior remains otherwise unchanged. No equivalent host-only churn.
- Next verify exact CI; remaining actual stock services, WISP/PPPoE authentication, full setup apply/recovery, IPv6/DSA/offload and warm boot qualification require independent evidence. Private QA retention, explicit exact-source isolated build approval and spare Cudy remain blockers. No firmware/SDK/ImageBuilder/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Durable installed transaction guard release — 2026-12-09

- Previous exact 0b1f59840a0b35e2e977cfd85e2255e04936c70d run 48297880052/job 148281999045 SUCCESS: actual AF_UNIX peer credentials, fixed frames, exact replies, record lock, unsafe paths, saturation and deadline; staged nonfixture host compile.
- New batch: (1) persist and fsync separate live.release obligation before terminal audit acknowledgement, bind to terminal outcome/ID and existing saved prior/next bytes; reject conflicts, unsafe markers, pending coexistence and new transaction overwrite; (2) installed watchdog retries exact snapshot and guarded health even after original receipt disappears; only dedicated release-open path may open with the obligation present, clear after successful verified opening; (3) runtime journal lease blocks any release object; watchdog revokes readiness on errors and retries existing obligation; ordinary guard-open refuses incomplete release; (4) actual temporary SQLite audit and child process exit after commit/ack, exact drift and failed-health/open rejection, retry exactly once, unsafe marker and affected legacy recovery tests. Legacy lab terminal finish remains unchanged. No schema/UI/dependency change, no activation.
- Single targeted combined CI pending. Release binds to saved snapshots under the cooperating exclusive lock; no claim of tamper-proof storage against root, physical power-cut durability beyond fsync contract, actual nft/SQLite/procd integrated operation or continuous containment. Guard callback failure after partial open relies on reclose and empty heartbeat. A failed final unlink/fsync after successful verified open may leave marker present or absent; the verified release has already occurred, and watcher attempts reclose on error. New full topology activation remains prohibited.
- Next verify exact CI. Remaining WISP/PPPoE authentication, actual stock native setup, IPv6/DSA/offload and warm reboot qualification require independent evidence; avoid equivalent host-only churn. Private QA retention, exact-source isolated build approval and spare Cudy remain blockers. No firmware/SDK/ImageBuilder/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime authenticated openNDS socket peer integration — 2026-12-09

- Previous exact b81137c27a9b029bc6afe290f2b329aee9e14977 run 48294975233/job 148271880601 SUCCESS: actual isolated table presence/ambiguity and sampled kernel process generation, synthetic pinned private config and stale/dead/wrong identity rejection; staged nonfixture host compile.
- Source verified from pinned upstream openNDS aff37fd94396f4e918bf745a2d17c93b7c394360 src/{ndsctl.c,ndsctl_thread.c,main.c,conf.h}: default /tmp/ndsctl.sock on OpenWrt, chmod 0600, AF_UNIX stream, CRLF CRLF request frame, exact Yes/No mutation reply, POSIX lockf on ndsctl.lock. Upstream CLI dynamically resolves config/tmpfs and invokes helpers. Managed mode deliberately accepts only fixed default socket, not alternative config; no arbitrary command or path input.
- New batch: (1) direct bounded local socket client, require private root-owned nonlinked socket and same root peer PID on the actual connection before sending; (2) cooperate with upstream POSIX record lock, reject unsafe/changed lock/socket paths and busy lock, no deletion/truncation; (3) exact fixed JSON/auth/deauth frames, canonical MAC, 1s deadline bounded by original tick, complete EOF and exact Yes for mutation, reject NUL/truncated output, clear rejected responses; (4) replace managed NDS CLI snapshot/mutation calls only, retain existing sampled process generation checks before/after actual connection; legacy unmanaged CLI/readiness remains unchanged. No new target package dependency, schema/UI or activation change.
- Combined CI pending: real private AF_UNIX synthetic peer, exact request/reply, wrong peer receives no command, record lock contention, path permission/link rejection, invalid args, saturation, timeout, staged nonfixture compile. Not actual openNDS daemon/procd; no proof of target tmpfs path, same-process daemon integrity, stock latency or end-to-end loaded policy. Partial mutation may have occurred before a timeout/reply failure; fail-closed policy guard remains necessary. Previously published kernel grant is not automatically revoked instantaneously by socket failure. Do not silently widen mode or weaken checks to make tests pass.
- Next verify exact CI. No equivalent host-only churn: remaining real WISP/PPPoE authentication, native setup apply/recovery, stock IPv6/DSA and target service/boot qualification depend on evidence/prerequisites. Private QA retention, exact-source isolated build approval, unresolved warm reboot and spare Cudy remain blockers. No firmware/SDK/ImageBuilder/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime openNDS identity integration — 2026-12-09

- Previous exact 129714b43d65d41ac93ca639cf98e1325eea86b1 run 48294294463/job 148269512073 SUCCESS: committed offload settings and unsafe file rejection, four wired profiles and actual guard binding, real global ip/ip6/inet flowtable rejection and restoration, affected staged compile.
- New batch: (1) recovery-enabled NDS runtime requires exact private provisioned/openNDS active configuration before startup and grant publication; (2) fixed procd inventory sample and live pinned executable/PID start generation checks; (3) bounded actual global table list requiring unique inet nds_filter, rejects missing and alternate-family names; (4) recheck instance generation before control snapshot and each mutation and after mutation loop, compare original sample before boot guard release. No new target package dependency, no UI/DB changes, legacy unmanaged behavior preserved, existing 7s grant/5s mutation budget unchanged, no activation or scope expansion.
- Combined targeted CI pending: synthetic private config and service inventory fixture, actual isolated nft table and kernel process generation checks (fixture-only sleep executable), altered config, table ambiguity, stale/dead/wrong instance negative controls, staged nonfixture compilation. Tests do not execute real procd, actual openNDS or complete grant-to-daemon call chain. Sampled identity does not prove control socket ownership, loaded config, table contents, or continuous containment; added command latency may fail closed on actual target. WISP and stock PPP authentication still open.
- Next verify exact CI. Do not churn equivalent host-only checks; prioritize real native integration where prerequisites permit. Full setup apply/recovery, WISP station authentication, stock native services and IPv6/DSA qualification, private QA retention, exact-source isolated build approval, warm reboot failure and spare Cudy remain blockers. No firmware/SDK/ImageBuilder/QEMU build, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime global flowtable and committed offload integration — 2026-12-09

- Previous exact 69d556b8f992ae430d002748f2ee12f32b03cbb4 run 48293466021/job 148266665941 SUCCESS: four committed wired profiles, actual matching WAN guard layout, wrong WAN/drift/unsafe files/WISP/fake PPP rejection, staged runtime/watchdog host compilation. Real netifd and PPP authentication not yet qualified.
- New batch: (1) staged runtime uses bounded fixed nft -j list flowtables in addition to the existing fw4 prefix sample, requiring an empty global inventory before startup, grant publication and guarded boot release; (2) recovery-enabled runtime reads the committed firewall file directly rather than depending on mutable UCI delta overlays, requires unique anonymous defaults with explicit software/hardware flow offload disabled and auto-includes enabled; (3) reuse secure bounded file reader for network/firewall, root-owned nonwritable directory, regular single-link file, identity/metadata before/after and wiped scratch, network remains 0600, firewall 0600 or 0644; (4) targeted actual isolated grant sink fixture for global ip/ip6/inet flowtables, restoration, malformed inventory, and affected committed firewall/profile negative controls. No new target dependencies, no DB/UI change, no activation or policy relaxation.
- Source reference for global list command and bypass mechanism: https://manpages.debian.org/bookworm/nftables/nftables.8.en.html . Targeted combined CI pending. Strict schema/committed syntax and actual stock target latency/encoding still unqualified. Samples not atomic against noncooperating writers and do not establish absence of vendor/DSA acceleration, hardware bypass or all active flow state. Extra check retains existing grant budget and rejects slow samples. WISP remains blocked; no real PPP channel ownership or full native setup/service qualification.
- Next verify exact CI. Continue meaningful native integration only when prerequisites permit; avoid equivalent host-only churn. Private QA retention, explicit exact-source isolated build authorization, unresolved warm reboot and spare Cudy remain release blockers. No firmware/SDK/ImageBuilder/QEMU build, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime native wired uplink integration — 2026-12-09

- Previous exact 95614519851793aab9c689ddbc79a4bc89b6e01b run 48291720390/job 148260629591 SUCCESS: actual L2/L3 guard encoding, wrong/inverted conntrack state negative controls, bounded heartbeat, missing/modified guard rejection, staged runtime/diagnostic compile. Superseded b133a23fe15b6bec87245c801c5d68055cb298fa remains FAILURE.
- New batch: (1) strict committed network profile reader under cooperating journal lease, root-private regular file, bounded bytes, stable identity/metadata, wipe scratch; (2) staged recovery-enabled runtime selects wan or pppoe-wan from exact committed profile, builds and verifies matching actual firewall layout; (3) before grants and guarded boot release, fixed netifd WAN status, kernel address/default/peer and optional PPP link/session inventory sampled against unchanged profile; startup checks before DB/layout reset. No client-supplied device or automatic mode fallback; WISP rejects in this gated path until station provenance is established. Legacy no-recovery-marker behavior stays fixed NF_WAN. Activation remains disabled; no new target package dependency/schema/UI change.
- Targeted combined CI pending: four committed wired cases with real isolated nft layout/guard matching, wrong device, replacement, unsafe file, WISP and dummy PPP rejection; staged runtime/watchdog host compilation. Does not execute real netifd, PPP authentication or the full runtime uplink path with actual stock services. Strict generated config subset and 0600 mode required, actual stock UCI/latency/resource compatibility not qualified. PPP session inventory does not prove exact pppd/channel ownership. Profile change requires guarded runtime restart; no unapproved configuration changes. Existing 7s grant budget retained and slow samples fail closed.
- Next verify exact CI. Actual native WISP, full setup apply/recovery, dynamic chain/offload/IPv6 and stock service qualification remain open; private QA retention, explicit exact-source isolated build authorization, warm reboot failure and spare Cudy remain blockers. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime guard encoding correction — 2026-12-09

- Exact b133a23fe15b6bec87245c801c5d68055cb298fa run 48291368613/job 148259398744 FAILURE: both host test binaries compiled, initial real isolated guard positive assertion failed; staged compile skipped. No new verified runtime guard milestone. Prior b51858319f24151b9ca3714d5cc84e3d993659ad run 48290740990 remains successful.
- Corrective work: accept narrowly equivalent single-invalid conntrack membership encodings without changing interface/order/drop rules; add separate actual L2/L3 parser checks, synthetic-only diagnostic output on positive rejection and explicit inverted/extra/wrong conntrack state negative controls. Evidence for hypothesis: upstream firewalld uses ct state membership for invalid (https://github.com/firewalld/firewalld/blob/main/src/firewall/core/nftables.py); exact runner rejection cause not yet proven because initial test did not print individual guard samples.
- One affected combined CI pending, including actual isolated runtime sink and staged host compile. Security checks not disabled. No new PPPoE/WISP activation, no firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.
- Next verify exact corrected CI before new integration; if positive still rejects inspect the synthetic sample, not weaken policy. Full native setup, dynamic customer chain integrity, stock encoding/latency, actual offload, IPv6, private QA retention, isolated build approval, warm boot and spare hardware remain blockers. Avoid repetitive host-only work.

---

## Runtime L2/L3 guard readback integration batch — 2026-12-09

- Previous exact b51858319f24151b9ca3714d5cc84e3d993659ad run 48290740990/job 148257242682 terminal SUCCESS: real runtime sink accepts exact fw4 prefix with bounded heartbeat and rejects excessive timeout, wrong interface and preceding accept; staged runtime/diagnostic host compile.
- New batch: (1) exact fixed bridge nf_l2 table and inet nf_guard forward chain parser with strict metadata, rule order, drops, fixed WAN jumps and bounded output; (2) staged runtime checks both guard samples after layout and before grant/heartbeat publication; (3) repeat checks before removing boot guard, retaining existing grant timing budget; (4) affected real isolated nft renderer and runtime sink test with missing L2, inserted accept and flushed L3 negative controls. No new target package dependency, schema or activation changes.
- Single targeted combined CI pending. Existing sink test is affected and extended. These bounded samples do not prove dynamic customer chain/set integrity, input guard integrity, global flowtable absence, actual offload, continuous containment, or atomicity against noncooperating writers. Conntrack JSON encoding and additional command latency on pinned stock target remain unqualified. Actual PPP/WISP runtime support not added (current fixed WAN selection remains). No new PASS until exact CI terminal result verified.
- Next verify exact CI. Do not create equivalent host-only review batches; prioritize remaining actual native setup/service/IPv6 and uplink integration where prerequisites permit. Private QA retention, exact isolated build authorization, integrated warm reboot failure and spare Cudy remain blockers. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime fw4 readback integration batch — 2026-12-09

- Previous exact 89edfae0a104661ece1f392943179006aac4a378 run 48290062093/job 148254868606 terminal SUCCESS: actual executor fixed argv/environment/cwd, high descriptor closure, saturated/NUL output rejection and deadline cleanup; staged runtime compilation.
- New batch: (1) reuse exact ordered fw4 input/forward IPv4/IPv6 prefix and chain checks in staged runtime; accept empty heartbeat or exactly one timed br-subscriber element, max 12s, bounded expiry; strict empty post-reload observer unchanged; (2) replace mere set-existence startup check with bounded actual inet fw4 table readback; (3) verify before grant/heartbeat publication and before opening boot guard, retaining existing grant budget and fail-closed handling; (4) test actual runtime sink against real disposable nft rules, bad timeout/interface/preceding accept, plus staged runtime and diagnostic compilation. No new target dependencies, schema or activation changes.
- Targeted CI pending. Only staged build uses runtime readback macro; historical direct host fixtures retain original compile path. Table-scoped sampled check does not prove global flowtable absence, offload/other tables, stock policy tails, continuous containment or atomic check/publication against noncooperating writers. Actual stock encoding, timing and target resource qualification still open. No earlier unrelated tests repeated.
- Next verify exact CI; do not churn equivalent host-only review batches. Actual full native setup/service/IPv6/PPPoE/WISP integration and private QA retention, exact isolated build authorization, integrated warm reboot failure and spare Cudy remain blockers. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime executor hardening batch — 2026-12-09

- Previous exact de6a9432b13d1774421cc5781dba9fb8cce7f9bb run 48289456322/job 148252777593 SUCCESS: journal lease, pending/receipt pause, actual readiness owner death/unsafe paths, staged runtime/watchdog compilation.
- New batch: (1) runtime command output captured in bounded sealed memfd, reject cap-1 saturation and NUL output; (2) close all inherited descriptors >=3 with close_range, require ordinary stdio, clean cwd/environment and fixed argv; (3) check absolute monotonic deadline before wait/after read, handle child ownership/group failure and kill/reap owned failed child; (4) direct affected executor fixture and staged reconcile/reconcile-nds compile. Existing command budgets, grants, schema, UI and security guard policy unchanged. No new target package dependency.
- Single targeted CI pending; host fixture substitutes synthetic command responses, does not execute actual nft/ip/ndsctl. Kernel syscall availability, actual resource use and integrated runtime/stock service proof remain unqualified; seals prevent post-capture writes but not proof of daemon provenance or absence of descendants. No redundant prior guard/readiness tests.
- Next verify exact CI. Full topology setup apply, actual PPP/WISP runtime policy and complete IPv6 remain unqualified. Private QA retention, explicit exact-source isolated build authorization, integrated warm reboot failure and spare Cudy remain blockers. Avoid further equivalent host-only review batches when integration prerequisites unavailable. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime/watchdog readiness integration batch — 2026-12-09

- Previous exact 338d0e8971bce55c074c42552e55155cff7171b2 run 48288759809/job 148250343017 SUCCESS: actual shared journal lock/marker checks, isolated heartbeat clear preserving both transaction guards, staged runtime/watchdog host compile.
- New batch: (1) root-private empty watch.ready file with ephemeral exclusive kernel flock, never a persistent readiness flag; (2) runtime with tx-recovery-enabled requires live readiness lease and no pending/receipt marker under its journal reader lease; (3) actual non-lab watcher publishes readiness only after successful guarded recovery/health and revokes before releasing journal writer lock on failure; (4) guarded runtime startup waits for ordinary contention/readiness without exhausting procd retry budget, TERM/INT responsive, no database or layout initialization while waiting, unsafe paths fail closed. Legacy nontransactional and lab compile paths preserved. No new runtime dependencies.
- Targeted CI pending: affected actual flock/marker and killed-owner fixture, staged reconcile/reconcile-nds/tx-watchdog host compilation. No repeat of unaffected nft test. Watcher death is observed at next policy gate sample, not immediate continuous revocation; existing heartbeat expiry and deny guards remain necessary. Actual stock boot/service concurrency, root bypass, authenticated setup activation and remaining topology/IPv6 qualification unproved.
- Next verify exact CI; no redundant host-only batches when real integration prerequisites unavailable. Private QA retention, explicit exact-source isolated build authorization, integrated warm reboot failure and spare Cudy remain blockers. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Runtime/recovery coordination batch — 2026-12-09

- Previous exact cc6eed7ce131bc2307bb7452c21322f7fd5d0542 run 48286582287/job 148242810948 terminal SUCCESS: paired snapshot mutation rejection, six wireless intent cases including reported channel/SSID/encryption/isolation, station radio and invalid input, staged diagnostic compile. Prior 48285484890 FAILURE preserved.
- New batch: (1) shared nonblocking private journal reader lease for runtime policy vs recovery writer; (2) pending/terminal markers and lock contention pause policy with boot guard closed, invalidate telemetry, preserve accounting generation/counters; unsafe state fails closed; (3) startup layout and initial counter reset serialized with recovery, release lease before main loop; (4) staged non-lab watchdog verifies closed L2/L3 guard, flushes fixed fw4 heartbeat, then verifies exact empty-heartbeat guard/policy before reload/terminal health completion. No runtime grant refresh under a cooperating writer lock. No new dependencies on target, activation routes or database schema changes.
- Targeted single CI pending: actual disposable flock/marker checks, isolated nft heartbeat flush preserving guards, changed staged reconcile/reconcile-nds/tx-watchdog host compile. No previous unrelated tests rerun. Test does not execute full watchdog/runtime concurrency on stock target. Busy startup may exhaust existing procd retries; legacy no-journal/no-marker mode unchanged; provision journal before enabling both services. Root bypass, continuous containment, loaded stock services and full topology qualification remain open.
- Next verify exact CI. Avoid further equivalent host-only batches if no actual integration prerequisite is available. Private QA retention, exact isolated build authorization, integrated warm reboot failure and spare Cudy remain blockers. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Wireless intent correction and channel binding — 2026-12-09

- Exact 50e8724eb0b1909e43dc2d65887285b237a66268 run 48285484890/job 148238890913 FAILURE: paired snapshot mutation test PASS, subsequent native link compile failed missing json-c/json.h, staged compile skipped. Not a verified wireless-intent release.
- Combined corrective batch: restore explicit host compiler/json-c dependency installation; bind committed radio driver and planner-approved channels (WISP station radio must use auto); match reported runtime channel intent and reject missing/invalid fields; align wireless literal validation with renderer and reject failed final monotonic clock sample. New fixture negative cases. No secrets emitted, no activation, no scope expansion.
- One targeted combined CI pending. Native reported config is not loaded key, regulatory/RF channel, authenticated association or hardware proof. Actual stock schema still needs qualification. Existing firewall-only recovery scope and activation_ready=false preserved. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.
- Verify exact corrected CI first. Avoid equivalent host-only review churn. Full actual native setup/service integration and IPv6 qualification, private QA retention, integrated warm reboot, spare Cudy and explicit build approval remain release blockers.

---

## Snapshot-bound wireless setup intent batch — 2026-12-09

- Previous exact 449bf0020e62c4769de4e3145c06f5770b3eac47 run 48283622855/job 148232389602 SUCCESS: six synthetic wireless mappings, PPPoE inventory parser, real isolated dummy link rejection, staged diagnostic compilation. Original 48283564151/job 148232189079 FAILURE from superseded helper naming conflict.
- Batch: (1) pair selected network/wireless bytes under same owned pending marker/all-file stability and wipe buffers; (2) narrow committed wireless intent parser checks six generated AP/STA combinations, zone/radio/encryption/isolate, matching dual-band SSIDs/keys and rejects unknown options, disabled radios or self-association; only non-secret SSIDs/station radio retained temporarily; (3) repeated native wireless status now matches selected intent (reported SSID/encryption/isolation and station radio) before/after kernel topology evidence; (4) actual packaged snapshot-derived diagnostic uses paired intent, no request-supplied profile or keys. Existing activation and firewall-only scope unchanged.
- One combined targeted CI pending: paired journal mutation checks, six synthetic intent/status cases and negative controls, staged diagnostic compile. Stock status field types, real loaded encryption, association/key and radio/DSA hardware, native services, actual topology activation and full IPv6 policy remain unqualified; unsupported stock radio options fail closed. No new PASS claimed. No repeat unrelated guard, audit or packet tests.
- Next verify exact CI; only meaningful real integration where prerequisites allow. Private QA retention, warm reboot, spare Cudy and exact build approval remain blockers. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Native uplink topology batch — 2026-12-09

- Previous 4bc3da7421b1c5fce7b5e35837b97e918e2bbd8a run 48282488342/job 148228437792 SUCCESS: isolated exact installed L3/L2 guard rules/negative controls, actual SQLite durable ack failure/idempotent retry, staged recovery watchdog and diagnostic compile. Not integrated stock runtime.
- Batch: (1) fixed native wireless status capture and strict generated two-radio AP/STA to logical network mapping; (2) sampled actual kernel radio link identity/type/carrier and PPP link type/flags plus single stable procfs WAN PPPoE session inventory; (3) packaged topology sample combines mapping, bridge membership, netifd/kernel uplink/pool checks for DHCP/PPPoE/WISP with repeated readback; (4) snapshot-derived pending diagnostic now uses this provider instead of guessing WISP or omitting bridge evidence. No activation, no scope expansion. No raw configuration/SSID/session data logged.
- Source references for narrow parser: OpenWrt wireless status fields in https://lists.infradead.org/pipermail/lede-commits/2025-August/026554.html and Linux drivers/net/ppp/pppoe.c procfs format. Pinned actual stock schema and positive radio/PPP hardware evidence remain unqualified. Kernel PPP link and sole WAN session are not an exact PPP channel/pppd binding; sysfs radio link is not authenticated station association. Wireless snapshot SSID, radio mapping, DSA/VLAN, loaded security, full DHCP and IPv6 remain open.
- Combined targeted CI pending: six synthetic wireless maps, PPPoE inventory parser, actual isolated dummy link rejection, changed staged diagnostic compile. No repeat of previous guard/audit tests. Native setup apply/recovery and all remaining release gates, private QA retention, integrated warm reboot, spare Cudy and exact build approval remain blockers. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## Native recovery security batch — 2026-12-09

- Exact 31a0a47d8983c6627fa070c17956ed0e99bef7fd run 48281459836/job 148224847812 terminal SUCCESS: six strict snapshot profiles, unsupported and ambiguous config rejection, observed same-byte active/durable snapshot/marker replacement rejection, staged diagnostic compile and inert CLI.
- New batch (1) exact installed L3/L2 transaction guard readback including rule ordering, priority and variable counters; (2) native same-snapshot guard plus empty-heartbeat fw4 health, with explicit offload config and repeated readback; (3) actual staged non-lab watchdog close/reload/terminal health uses the fixed root-only diagnostic, not mere set existence, no recursive journal lock; (4) durable SQLite terminal audit rechecks exact receipt snapshot and health before acknowledgement, preserving receipt on failure and idempotent retry. Existing lab compile path intentionally unchanged. No new setup apply, no activation marker or scope expansion.
- Combined affected CI: isolated nft actual guard, disposable SQLite acknowledgement failure/retry and staged watchdog/diagnostic compile. Pending; no new PASS. Empty heartbeat requirement intentionally conservative; may remain closed when runtime heartbeat is populated. No proof of live stock fw4 full policy, continuous containment, actual packaged OpenWrt recovery or complete topology/service integration.
- Next verify exact CI; remaining real native provider and topology/setup integration, IPv6 billing/portal, PPPoE/WISP provenance, private QA retention, integrated warm reboot and spare target. No firmware/SDK/QEMU, production access, main merge or publication. Final BIN NOT QUALIFIED.

---

## Native profile and service diagnostic batch — 2026-12-09

- Previous exact f90de316ee019d13faa8a0ba3a3b019ae90adcb9 run 48280501047/job 148221472230 SUCCESS: owned prior/next binding, drift/ownerless/topology rejection and staged diagnostic host compilation.
- Batch: (1) stable owned marker and all 15 prior/next/active file observations across snapshot visitor, rejects observed same-byte replacement; (2) strict committed fresh-install network profile derivation for DHCP/PPPoE/WISP and guest on/off, rejects unsupported config/IPv6 assignments rather than modifying; (3) packaged root-only --pending-native-prior/next native netifd/kernel wired DHCP/PPPoE sample with snapshot-derived intent, no guessed WISP station; (4) packaged sampled dnsmasq ownership and openNDS pinned config/process/control evidence, existing fw4 check, aggregate booleans only, activation_ready=false.
- Focused single host CI for actual disposable journal/profile fixture and changed staged binary compile/invalid CLI. Pending; no new PASS. No claim of full trusted topology profile, actual PPP session, wireless/DSA, loaded configuration, protocol or continuous containment. Scope remains firewall-only. No CGI/init/watchdog activation changes. Full IPv6/billing/portal and native integrated proof remain incomplete.
- Next verify batch CI, then actual native provider/setup/recovery integration where prerequisites allow; no repeat of unaffected IPv6 or recovery tests. Private QA retention, warm reboot, spare standard Cudy and exact build authorization remain blockers. No firmware/SDK/QEMU, production access, main merge or publication. Final BIN NOT QUALIFIED.

---

## Snapshot-bound native diagnostic — 2026-12-09

- Exact 242ffeada6d82947c1cea132adfbdf8a8086f0c9 run 48279826506/job 148219122380 terminal SUCCESS: actual isolated routed IPv6 boundary packets deny subscriber with either heartbeat, guest/admin isolation and unrelated WAN positive controls. Static synthetic neighbors; not native NDP/L2/dual-stack qualification. Prior 48279514581 overall FAILURE preserved; ordered readback subtests PASS.
- New actual packaged root-only diagnostic --pending-prior/--pending-next: fixed paths, nonblocking journal lock, exact owned pending prior/next active byte match before and after actual fw4 empty-heartbeat prefix and offload config observation; only firewall scope; aggregate boolean, activation_ready=false. No file write, receipt ack, guard open or setup apply. Trusted profile derivation, topology scope, actual integrated runtime and continuous containment remain unqualified. New disposable journal binding test and changed staged binary host compile pending.
- Next verify exact new CI, then trusted profile derivation and real native providers. No repeat IPv6 packet test. Full IPv6 billing/portal, RA/DHCPv6/NDP/PD, PPPoE/WISP, warm reboot, private QA retention and spare Cudy remain open. No firmware/SDK/QEMU, production contact, main merge or publication. Final BIN NOT QUALIFIED.

---

## IPv6 isolated packet fixture correction — 2026-12-09

- Exact source 61ef3fb196a8a64a34ee17d014a929343bc8cd6e run 48279514581/job 148218007633 terminal FAILURE. Actual ordered fw4 readback, preceding accept/missing/reordered rule rejection and mandatory IPv6 boundary rules all PASS. Packet test failed on first unfiltered subscriber-to-WAN positive baseline, before nft policy installation; no packet enforcement PASS claimed. Root cause not established.
- New fixture explicitly sets per-link router IPv6 forwarding, uses permanent synthetic neighbors to remove asynchronous NDP, checks positive direct and routed baselines, and emits synthetic-only route/address/neighbor diagnostics on mismatch. Three-second ICMP fixture deadline (not firmware boot deadline); same deny/allow assertions and both heartbeat states. Actual firewall source unchanged. NDP qualification remains open.
- New dedicated branch setup-ipv6-packet-fixture-review runs only affected packet test; pending. Do not repeat already successful readback. After exact CI result, continue trusted snapshot-bound native evidence integration if qualified. No firmware/SDK/QEMU or production access, no main merge/publication. Final BIN NOT QUALIFIED; existing warm reboot/private QA/spare hardware gates preserved.

---

## Owner-approved IPv6 native boundary — 2026-12-09

- Owner approved safe dual-stack direction and native development; firmware build/production access explicitly prohibited. [IPv6 policy and staged boundary](qa-review/IPV6_PRODUCT_POLICY.md).
- Packaged fw4 forward prefix adds subscriber IPv6 default deny independently of heartbeat and guest/admin routed IPv6 isolation; ordered readback updated. New affected-only isolated nft/IPv6 packet CI pending. No new PASS claimed. Prior exact host baseline f08f1f7df7b2455a9d0db7d2b8a0b7094b86b1ff run 48276407474 remains verified.
- Next inspect exact new CI; then implement trusted snapshot-bound native evidence integration. Full IPv6 identity/RA/DHCPv6/NDP/PD, portal/accounting, native L2 and management qualification remain pending. No silent global disable or activation permission.
- Warm reboot, private QA retention, spare target and explicit build approval remain blockers; no firmware/SDK/QEMU, main merge, release or production contact. Final BIN NOT QUALIFIED.

---

## Final qualification preparation — verified host baseline — 2026-12-09

- Latest exact tested source `f08f1f7df7b2455a9d0db7d2b8a0b7094b86b1ff`, tree `208c5fc1ddfab522601f5e60ac04ec3e0e9bf866`, [run 48276407474/job 148207245080](https://github.com/devtanvirul/NetFlow-OS-by-devtanvirul/actions/runs/48276407474/job/148207245080) terminal SUCCESS: affected terminal guard/receipt recovery and staged host compile; not native runtime or activation qualification. Earlier bridge and three-mode DHCP policy review run 48273104192 remains PASS. Earlier firewall-only recovery run 48275598291 remains PASS.
- [Qualification preparation](qa-review/FINAL_QUALIFICATION_PREPARATION.md) at `fc684891542222a92147e93d6b8f7e8d363fd44e` and [latest report](https://github.com/devtanvirul/NetFlow-OS-by-devtanvirul/pull/18#issuecomment-7547427048) supersede the older Go/No-Go checkpoint for current work. Installed recovery remains firewall-only; setup validation-only; native evidence diagnostic reports activation_ready=false.
- Next: owner decision on safe per-zone IPv6 product policy (no silent feature removal), separate restricted private QA destination and approved scanner/retention, and exact-source authorization before any isolated diagnostic build. Full trusted snapshot binding, actual DHCP/PPPoE/WISP and openNDS/native service providers, setup apply/recovery remain incomplete. No equivalent host-only test batches.
- Integrated warm reboot run 48238366636 remains unresolved; spare standard Cudy WR3000S V1 unavailable. Preserve all mandatory native, warm/cold, physical, signature and recovery gates. Final BIN NOT QUALIFIED; flash_authorized=false. No new test/build, production contact, main merge or release in this documentation synchronization.

---

## Consolidated Go/No-Go — 2026-12-09

- Latest exact tested source bea217bcba7751c028409ee3c8ae04a6dc8a57f6, run 48273104192/job 148195772224 terminal SUCCESS: corrected complete review stack link, three-mode DHCP policy and actual isolated bridge contracts. Prior uplink CI failure preserved. Host review PASS only; native activation and Final BIN NO-GO.
- See [complete decision, evidence and remaining work](qa-review/FINAL_GO_NO_GO.md). Next: actual package/setup/recovery and evidence-provider integration, explicit IPv6 policy, then separately approved isolated integrated qualification, spare target tests and final clean build. No equivalent host-only wrappers in place of real evidence.
- Warm reboot 48238366636 unresolved; review stack not packaged, PPPoE/WISP activation blocked, restricted QA retention and spare Cudy unavailable. No build or production access this turn; preserve all gates.
- Previous full document is preserved byte-for-byte at [archived VERIFIED_TESTS.md](qa-review/history/pre-go-no-go/VERIFIED_TESTS.md); older history links remain in repository.

---

