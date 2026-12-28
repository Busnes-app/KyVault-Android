#!/usr/bin/env bash
# Starts an empty vault server for tests on this machine: https://localhost:8443, https://10.0.2.2:8443 on an emulator.
# Writes into build/test-server:
#   ca.pem   the authority of its certificate, made for this one run
#   res/     resources with which a debug build trusts it: -PtestServer=build/test-server/res
# The server is run and asked, never read: see AGENTS.md.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

server=vaultwarden/server:1.38.0@sha256:56a42f2a8c00a9cdc4ba9e4bcbbe752799d2fa602544b380aa487ca1013ff950
proxy=caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
out=$PWD/build/test-server
rm -rf "$out"
mkdir -p "$out/tls" "$out/res/raw" "$out/res/xml"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=Vault test authority" \
  -addext "basicConstraints=critical,CA:TRUE" -keyout "$out/tls/ca.key" -out "$out/ca.pem" 2> /dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=localhost" \
  -keyout "$out/tls/server.key" -out "$out/tls/server.csr" 2> /dev/null
printf 'subjectAltName=DNS:localhost,IP:10.0.2.2,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$out/tls/server.ext"
openssl x509 -req -in "$out/tls/server.csr" -CA "$out/ca.pem" -CAkey "$out/tls/ca.key" -CAcreateserial -days 2 \
  -extfile "$out/tls/server.ext" -out "$out/tls/server.pem" 2> /dev/null
chmod a+r "$out/tls/server.key"

cp "$out/ca.pem" "$out/res/raw/test_ca.pem"
cat > "$out/res/xml/network_security_config.xml" <<'XML'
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
cat > "$out/tls/Caddyfile" <<'CADDY'
{
	auto_https off
	admin off
}
:8443 {
	tls /tls/server.pem /tls/server.key
	reverse_proxy vault-test-server:80
}
CADDY

docker rm -f vault-test-server vault-test-proxy > /dev/null 2>&1 || true
docker network inspect vault-test > /dev/null 2>&1 || docker network create vault-test > /dev/null
docker run -d --name vault-test-server --network vault-test -e DOMAIN=https://10.0.2.2:8443 \
  -e I_REALLY_WANT_VOLATILE_STORAGE=true "$server" > /dev/null
docker run -d --name vault-test-proxy --network vault-test -p 8443:8443 -v "$out/tls:/tls:ro" "$proxy" \
  caddy run --config /tls/Caddyfile > /dev/null
for _ in $(seq 40); do
  if curl -fsS --max-time 5 --cacert "$out/ca.pem" https://localhost:8443/alive > /dev/null 2>&1; then
    echo "The test server answers."
    exit 0
  fi
  sleep 1
done
echo "The test server does not answer." >&2
docker ps -a --filter name=vault-test >&2
docker logs --tail 40 vault-test-server >&2
docker logs --tail 3 vault-test-proxy >&2
exit 1
