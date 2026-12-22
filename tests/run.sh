#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
dir=$(mktemp -d "${TMPDIR:?}/mq.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
lib=${APOSTOL_SOURCE:-../../../lib/libapostol}
umask 077
fixtures() (
 cd "$dir"
 openssl req -x509 -newkey ed25519 -nodes -subj /CN=issuer -days 1 -keyout ca.key -out ca.crt
 printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' > usage
 for node in hub edge next; do
 openssl req -new -newkey ed25519 -nodes -subj "/CN=$node" -keyout "$node.key" -out "$node.csr"
 openssl x509 -req -in "$node.csr" -CA ca.crt -CAkey ca.key -days 1 -extfile usage -out "$node.crt"
 done
)
fixtures &
keys=$!
"${CXX:-g++}" -std=c++20 -Wall -Wextra -Werror -pthread -I"$lib/include" session.cc "$lib/src/core/base64.cpp" "$@" -lcrypto -lz -o "$dir/test"
wait "$keys"
"$dir/test" &
wire=$!
"$dir/test" "$dir" ${MQ_CONTROLS:+"$MQ_CONTROLS"} &
sessions=$!
rc=0
wait "$wire" || rc=1
wait "$sessions" || rc=1
exit "$rc"
