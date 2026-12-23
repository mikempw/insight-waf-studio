#!/bin/bash
# Public files only. Run unprivileged on the original controller.
set -euo pipefail
shopt -s inherit_errexit
export PATH=/usr/bin:/bin
check_request() {
  openssl req -in "$1" -verify -noout 2>&1 | grep -Fx "Certificate request self-signature verify OK" >/dev/null
  openssl req -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
}
check_leaf() {
  # Reject any extra PEM type, including a private key, anywhere in the chain.
  LC_ALL=C awk '
    /^-----BEGIN CERTIFICATE-----\r?$/ && !inside {inside=1;next}
    /^-----END CERTIFICATE-----\r?$/ && inside {inside=0;count++;next}
    inside && /^[a-zA-Z0-9+\/=]+\r?$/ {next}
    !inside && /^[[:space:]]*$/ {next}
    {bad=1}
    END {exit (bad || inside || !count)}
  ' "$1"
  openssl crl2pkcs7 -nocrl -certfile "$1" -outform DER >/dev/null
  openssl x509 -in "$1" -checkend 0 -noout >/dev/null
  local start
  start=$(openssl x509 -in "$1" -startdate -noout)
  [[ $(date -u -d "${start#notBefore=}" +%s) -le $(date -u +%s) ]]
  openssl x509 -in "$1" -purpose -noout | grep -Fx 'SSL client : Yes' >/dev/null
  openssl x509 -in "$1" -ext extendedKeyUsage -noout | grep -Fw 'TLS Web Client Authentication' >/dev/null
  openssl x509 -in "$1" -ext basicConstraints -noout | grep -Fw 'CA:FALSE' >/dev/null
  openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  trap 'echo "HOLD. Client material unconfirmed." >&2' EXIT
  [[ $# == 1 && $EUID != 0 && -f $1 && ! -L $1 ]]
  [[ $(stat -c %s -- "$1") -le 131072 ]]
  expected=$(check_request /etc/insight-studio/proxy.csr)
  actual=$(check_leaf "$1")
  [[ $expected == "$actual" ]]
  pin=$(openssl x509 -in "$1" -outform DER | sha256sum)
  echo "HOLD. Client leaf matches request. clientSha256=${pin%% *}"
  echo "Chain trust, server identity, policy and independent authority remain unconfirmed."
  trap - EXIT
fi
