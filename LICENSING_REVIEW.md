# Licensing and publication preparation

Status: development only. Owner approved GPL-3.0-or-later for original application code on 2026-12-08. Third-party and final firmware obligations remain separate release gates.

## Proposed license for original NetFlow application code

GPL-3.0-or-later, approved by the owner for original application code; third-party rights and notices remain applicable. This proposal does not relicense third-party components.

## Dependency review

| Component | License information | Reference |
| --- | --- | --- |
| OpenWrt | GPL-2.0-only for OpenWrt itself; individual components may differ | https://git.openwrt.org/openwrt/openwrt/tree/COPYING?h=v25.12.6 |
| openNDS | GPL-2.0-or-later in reviewed upstream source header; retain notices and verify all shipped files | https://github.com/openNDS/openNDS |
| OpenSSL 3.x | Apache-2.0 | https://www.openssl-library.org/source/license/ |
| SQLite core | Public domain | https://sqlite.org/copyright.html |
| json-c | MIT in upstream source; verify shipped version and notices | https://github.com/json-c/json-c |

Apache-2.0 is compatible with GPLv3, but not generally GPLv2-only for a combined work. Separate programs may coexist under their own licenses; confirm actual integration boundaries. See https://www.apache.org/licenses/GPL-compatibility and https://www.gnu.org/licenses/gpl-faq.html.

## Publication gates

- Owner approval obtained for original-code license; verify third-party file provenance and preserve applicable notices.
- Import only a reviewed source snapshot into the new history. Exclude old Git history, live device configuration, secrets, customer data, private logs, and retained build artifacts.
- Verify imported source integrity, retain executable file modes, and run hosted regression tests with synthetic data and least privilege.
- Before firmware distribution, verify exact package versions, full license inventory, corresponding-source obligations, firmware blob permissions, signatures, and target hardware release gates.
- No production router connection, deployment, or flash is authorized by publication or CI success.
