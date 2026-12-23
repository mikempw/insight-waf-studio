#!/bin/bash
set -euo pipefail
[[ $EUID != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
sed "s|/etc/insight-studio/proxy.csr|$dir/test.csr|" scripts/rc88-client-check.sh > "$dir/check"
cd "$dir"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture -keyout key -out test.csr 2>/dev/null
make_leaf(){
  openssl req -new -x509 -key "$1" -subj /CN=fixture -addext "extendedKeyUsage=$2" -addext "basicConstraints=CA:$3" -out "$4"
}
deny(){
  if bash check "$1" >out 2>&1;then exit 1;fi
  grep -F 'HOLD' out >/dev/null
  if grep -F 'clientSha256=' out >/dev/null;then exit 1;fi
}
make_leaf key clientAuth FALSE client
pin=$(openssl x509 -in client -outform DER|sha256sum)
bash check client |grep -F "HOLD. Client leaf matches request. clientSha256=${pin%% *}"
make_leaf key serverAuth FALSE server
deny server
make_leaf key clientAuth TRUE ca
deny ca
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out other
make_leaf other clientAuth FALSE mismatch
deny mismatch
cat client key >mixed
deny mixed
ln -s client link
deny link
deny test.csr
echo 'Passed synthetic client certificate checks'
