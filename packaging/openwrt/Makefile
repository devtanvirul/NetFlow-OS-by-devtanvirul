include $(TOPDIR)/rules.mk

PKG_NAME:=netflow-core-candidate
PKG_VERSION:=0.33
PKG_RELEASE:=1
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/netflow-core-candidate
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=NetFlow OS inert development core (not for deployment)
  DEPENDS:=+libsqlite3 +libjson-c +libopenssl
endef

define Package/netflow-core-candidate/description
  Cross-compilation candidate only. No init, CGI registration, firewall includes,
  credentials, active database or release marker installed in live paths.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/src
	$(CP) ./src/. $(PKG_BUILD_DIR)/src/
	$(CP) ./native.mk $(PKG_BUILD_DIR)/native.mk
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) -f native.mk \
		CC="$(TARGET_CC)" CPPFLAGS="$(TARGET_CPPFLAGS)" \
		CFLAGS="$(TARGET_CFLAGS) -Wall -Wextra -Werror" LDFLAGS="$(TARGET_LDFLAGS)"
endef

define Package/netflow-core-candidate/install
	$(INSTALL_DIR) $(1)/usr/libexec/netflow-candidate $(1)/usr/share/netflow-candidate/db
	$(foreach bin,reconcile reconcile-nds bootstrap db-init provision setup-watchdog tx-watchdog native-network-evidence,$(INSTALL_BIN) $(PKG_BUILD_DIR)/out/$(bin) $(1)/usr/libexec/netflow-candidate/$(bin);)
	$(INSTALL_DATA) ./db/*.sql $(1)/usr/share/netflow-candidate/db/
	$(CP) ./integration $(1)/usr/share/netflow-candidate/
	sh ./web-roots.sh ./ui $(PKG_BUILD_DIR)/out $(1)/usr/share/netflow-candidate/www
endef

$(eval $(call BuildPackage,netflow-core-candidate))
