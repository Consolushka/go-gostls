#!/bin/sh
# Regenerates the certificate fixtures used by keypair_test.go.
#
# Needs OpenSSL 3 with the GOST reference engine (gost-engine). Run it from
# this directory, e.g. in the CI image:
#
#   docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
#       -v "$PWD/..:/work" -w /work/keypair gostls-gost-engine:v3.0.3 sh generate.sh
#
# The parent directory is mounted because the certificates are issued for the
# keys in ../privatekey, so that the encrypted forms of those keys can be
# paired with them too. ../privatekey/generate.sh replaces those keys; run this
# script after it.
#
# The RSA and ECDSA leaves are issued by an intermediate CA under a root CA,
# both ECDSA P-256, and carry the clientAuth extended key usage, so a
# crypto/tls server with RequireAndVerifyClientCert accepts them given ca.crt
# and the chain <leaf>.crt + int.crt. The GOST and Ed25519 leaves are
# self-signed, and so is the Ed448 one, whose key algorithm neither
# crypto/x509 nor x509gost knows; its key is not kept. Every certificate is
# valid for 100 years.
#
# gost2001_a.*, gost2012_256_b.* and gost2012_512_c.* are not generated here:
# they are copied from go-gostcrypto's x509gost/testdata/keys, a key and a
# self-signed certificate per GOST parameter set.
set -eu

KEYS=../privatekey
GOST="-engine gost"
DAYS=36500

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/ext.cnf" <<'EOF'
[ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[int]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[leaf]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

rm -f ca.crt int.crt rsa2048.crt p256.crt p384.crt p256-chain.crt \
    gost256.crt gost512.crt ed25519.key ed25519.crt ed448.crt

# issue <name> <key> <issuer> <issuer key> <extensions> <serial> <subject>
issue() {
    openssl req -new -key "$2" -subj "$7" -out "$work/$1.csr"
    openssl x509 -req -in "$work/$1.csr" -CA "$3" -CAkey "$4" -set_serial "$6" -days $DAYS \
        -extfile "$work/ext.cnf" -extensions "$5" -out "$1.crt"
}

# The CA keys are thrown away: the script issues a new hierarchy every time.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/ca.key"
openssl req -new -x509 -key "$work/ca.key" -subj "/CN=gostls test root CA" -set_serial 1 -days $DAYS \
    -config "$work/ext.cnf" -extensions ca -out ca.crt
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/int.key"
issue int "$work/int.key" ca.crt "$work/ca.key" int 2 "/CN=gostls test intermediate CA"

issue rsa2048 $KEYS/rsa2048.pk8.pem int.crt "$work/int.key" leaf 10 "/CN=rsa2048 client"
issue p256 $KEYS/p256.pk8.pem int.crt "$work/int.key" leaf 11 "/CN=p256 client"
issue p384 $KEYS/p384.pk8.pem int.crt "$work/int.key" leaf 12 "/CN=p384 client"
cat p256.crt int.crt > p256-chain.crt

openssl req $GOST -new -x509 -key $KEYS/gost256.pk8.pem -subj "/CN=gost256 client" -set_serial 20 \
    -days $DAYS -out gost256.crt
openssl req $GOST -new -x509 -key $KEYS/gost512.pk8.pem -subj "/CN=gost512 client" -set_serial 21 \
    -days $DAYS -out gost512.crt

openssl genpkey -algorithm ED25519 -out ed25519.key
openssl req -new -x509 -key ed25519.key -subj "/CN=ed25519 client" -set_serial 30 -days $DAYS \
    -out ed25519.crt
openssl genpkey -algorithm ED448 -out "$work/ed448.key"
openssl req -new -x509 -key "$work/ed448.key" -subj "/CN=ed448 client" -set_serial 31 -days $DAYS \
    -out ed448.crt

# Every leaf must match its key and chain to the root.
openssl verify -CAfile ca.crt -untrusted int.crt rsa2048.crt p256.crt p384.crt
for name in rsa2048 p256 p384 gost256 gost512; do
    openssl x509 $GOST -in "$name.crt" -pubkey -noout > "$work/$name.crt.pub"
    openssl pkey $GOST -in "$KEYS/$name.pk8.pem" -pubout -out "$work/$name.key.pub"
    cmp "$work/$name.crt.pub" "$work/$name.key.pub"
done
