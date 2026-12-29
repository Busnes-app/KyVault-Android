#!/usr/bin/env bash
# trust-authority.sh CA.pem DIR: writes resources to DIR with which a debug build trusts that authority as well:
# -PtestServer=DIR. No other build takes them, and Android heeds them only in an app that can be debugged.
set -euo pipefail
mkdir -p "$2/raw" "$2/xml"
cp "$1" "$2/raw/test_ca.pem"
cat > "$2/xml/network_security_config.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="@raw/test_ca" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
XML
