# Shared host/SDK build recipe. No installation, service startup or network calls.
SRC ?= src
OUT ?= out
CC ?= cc
CFLAGS ?= -Os
COMMON = $(CPPFLAGS) $(CFLAGS) -std=c99 -I$(SRC)
RUNTIME = runtime nds_adapter usage_buffer billing network neighbor enforce refresh usage supervisor service_loop fw4_policy_review runtime_uplink snapshot_profile netconfig uplink_observation netifd_wan_review native_link_sample nds_config_review service_inventory_review dhcp_identity nds_peer
ADMIN = admin_api billing auth ledger netconfig personal_inventory
PORTAL = portal_api billing network neighbor
EVIDENCE = native_network_evidence snapshot_profile runtime_uplink config_journal uplink_observation netconfig native_readback_review nft_guard_review fw4_policy_review service_inventory_review web_service_review web_listener_observe dhcp_identity nds_absence_review network_policy_review netifd_wan_review dhcp_dns_observe nds_config_review native_link_sample
sources = $(addprefix $(SRC)/,$(addsuffix .c,$(1)))
headers = $(wildcard $(SRC)/*.h)
.PHONY: all
all: $(OUT)/reconcile $(OUT)/reconcile-nds $(OUT)/admin-api $(OUT)/portal-api $(OUT)/bootstrap $(OUT)/db-init $(OUT)/provision $(OUT)/config_journal.o $(OUT)/netconfig.o $(OUT)/setup-watchdog $(OUT)/tx-watchdog $(OUT)/native-network-evidence
$(OUT):
	mkdir -p "$@"
$(OUT)/reconcile: $(call sources,$(RUNTIME)) $(headers) | $(OUT)
	$(CC) $(COMMON) -DNF_RUNTIME_FW4_READBACK -DNF_RUNTIME_WIRED_UPLINK $(call sources,$(RUNTIME)) $(LDFLAGS) -lsqlite3 -ljson-c $(LDLIBS) -o "$@"
$(OUT)/reconcile-nds: $(call sources,$(RUNTIME)) $(headers) | $(OUT)
	$(CC) $(COMMON) -DNF_RUNTIME_FW4_READBACK -DNF_RUNTIME_WIRED_UPLINK -DNF_NDS_ENABLED=1 $(call sources,$(RUNTIME)) $(LDFLAGS) -lsqlite3 -ljson-c $(LDLIBS) -o "$@"
$(OUT)/admin-api: $(call sources,$(ADMIN)) $(headers) | $(OUT)
	$(CC) $(COMMON) $(call sources,$(ADMIN)) $(LDFLAGS) -lsqlite3 -ljson-c -lcrypto $(LDLIBS) -o "$@"
$(OUT)/portal-api: $(call sources,$(PORTAL)) $(headers) | $(OUT)
	$(CC) $(COMMON) $(call sources,$(PORTAL)) $(LDFLAGS) -lsqlite3 $(LDLIBS) -o "$@"
$(OUT)/bootstrap: $(call sources,bootstrap auth) $(headers) | $(OUT)
	$(CC) $(COMMON) $(call sources,bootstrap auth) $(LDFLAGS) -lsqlite3 -lcrypto $(LDLIBS) -o "$@"
$(OUT)/db-init: $(SRC)/db_init.c | $(OUT)
	$(CC) $(COMMON) "$<" $(LDFLAGS) -lsqlite3 $(LDLIBS) -o "$@"
$(OUT)/provision: $(call sources,provision auth) $(headers) | $(OUT)
	$(CC) $(COMMON) $(call sources,provision auth) $(LDFLAGS) -lsqlite3 -lcrypto $(LDLIBS) -o "$@"
$(OUT)/config_journal.o: $(SRC)/config_journal.c $(headers) | $(OUT)
	$(CC) $(COMMON) -c "$<" -o "$@"
$(OUT)/netconfig.o: $(SRC)/netconfig.c $(headers) | $(OUT)
	$(CC) $(COMMON) -c "$<" -o "$@"

$(OUT)/setup-watchdog: $(call sources,setup_watchdog config_journal) $(headers) | $(OUT)
	$(CC) $(COMMON) $(call sources,setup_watchdog config_journal) $(LDFLAGS) $(LDLIBS) -o "$@"

$(OUT)/tx-watchdog: $(call sources,tx_watchdog config_journal) $(headers) | $(OUT)
	$(CC) $(COMMON) $(call sources,tx_watchdog config_journal) $(LDFLAGS) -lsqlite3 $(LDLIBS) -o "$@"

# Diagnostic executable only: never linked into CGI/watchdog or init services.
$(OUT)/native-network-evidence: $(call sources,$(EVIDENCE)) $(headers) | $(OUT)
	$(CC) $(COMMON) -DNF_NATIVE_READBACK_DIAGNOSTIC $(call sources,$(EVIDENCE)) $(LDFLAGS) -ljson-c $(LDLIBS) -o "$@"
