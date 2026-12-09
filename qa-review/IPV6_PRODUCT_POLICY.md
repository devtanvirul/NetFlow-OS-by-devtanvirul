# Approved IPv6 product direction — 2026-12-09

Owner approved preserving IPv4 and IPv6, preventing IPv6 billing/captive-portal bypass, isolating subscriber/guest/admin, and blocking activation until security qualification. Owner explicitly denied firmware build and production router access.

## First actual native integration boundary
The existing packaged fw4 forward include now unconditionally denies routed IPv6 ingress/egress on br-subscriber, even with a populated IPv4 heartbeat, before established/related acceptance. It also denies routed IPv6 between br-guest and br-lan in both directions. The packaged readback checks all six ordered forward rules; existing IPv4 rules and management listener restrictions remain. The new CI checks native nft syntax/readback and isolated routed IPv6 packets with deliberately permissive synthetic tail. No new allow rule, no sysctl or UCI change, no global IPv6 disable, no UI/schema change. This is a staged fail-closed transitional boundary, not completed dual-stack service or stock OpenWrt qualification.

## Required before enabling subscriber IPv6
- Explicit per-zone RA/DHCPv6/PD and NDP policy, prefix changes and spoofing protection, trusted link/bridge/VLAN/DSA binding; verify IPv6 L2 isolation, rogue RA, same-zone peer bypass and management input/output with actual stock native services. No blind global disable.
- Native IPv6 subscriber identity, privacy address/prefix lifecycle, grant expiry/revocation and accounting with existing SQLite v5 compatibility; real portal authentication/openNDS behavior and DNS/redirect policy. If pinned openNDS cannot enforce IPv6, implement a separately reviewed equivalent or retain deny; do not advertise dual-stack subscriber readiness.
- Preserve stock admin/guest/upstream behavior only where exact zone policy and actual native security evidence qualify it. The added guest/admin routed drops are not proof of full L2 or management isolation. Existing narrow IPv4 observer and activation_ready=false remain unchanged.
- Full trusted prior/next snapshot binding and native setup/recovery integration; explicit integrated tests and all previous release gates. Private QA retention and spare Cudy remain unavailable; no firmware build approval. Final BIN NOT QUALIFIED.

Test state: new targeted host/network CI pending when committed. No runtime or release claim.
