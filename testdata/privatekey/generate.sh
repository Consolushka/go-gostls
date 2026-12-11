#!/bin/sh
# Regenerates the encrypted private key fixtures used by privatekey_test.go.
#
# Needs OpenSSL 3 with the GOST reference engine (gost-engine). Run it from
# this directory, e.g. in the CI image:
#
#   docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
#       -v "$PWD:/work" -w /work gostls-gost-engine:v3.0.3 sh generate.sh
#
# Every encrypted fixture has a plaintext reference: the key it was made from
# (<key>.pk8.pem, <key>.pkcs1.pem, <key>.sec1.pem), or, for keys OpenSSL
# generated already encrypted, <name>.ref.pem written by OpenSSL decrypting it.
# The password is "secret" unless the file name says otherwise.
set -eu

PASS=pass:secret
GOST="-engine gost"

rm -f -- *.pem

# Plaintext keys and their PKCS#8 forms.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2048.pk8.pem
openssl rsa -in rsa2048.pk8.pem -traditional -out rsa2048.pkcs1.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:8192 -out rsa8192.pk8.pem
openssl ecparam -name prime256v1 -genkey -out p256.sec1.pem
openssl pkcs8 -topk8 -nocrypt -in p256.sec1.pem -out p256.pk8.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pk8.pem
openssl ec -in p384.pk8.pem -out p384.sec1.pem
openssl genpkey $GOST -algorithm gost2012_256 -pkeyopt paramset:A -out gost256.pk8.pem
openssl genpkey $GOST -algorithm gost2012_512 -pkeyopt paramset:A -out gost512.pk8.pem

# PKCS#8 PBES2 the way OpenSSL 3 writes it by default: PBKDF2 with
# HMAC-SHA256, 2048 iterations, AES-256-CBC.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -aes256 -pass $PASS \
    -out rsa2048-genpkey-aes256.pem
openssl pkey -in rsa2048-genpkey-aes256.pem -passin $PASS -out rsa2048-genpkey-aes256.ref.pem
openssl pkcs8 -topk8 -v2 aes256 -in rsa2048.pk8.pem -passout $PASS -out rsa2048-pbes2-aes256-sha256.pem

# PBES2 with every HMAC-SHA PRF and every AES key size.
openssl pkcs8 -topk8 -v2 aes128 -v2prf hmacWithSHA1 -in p256.pk8.pem -passout $PASS \
    -out p256-pbes2-aes128-sha1.pem
openssl pkcs8 -topk8 -v2 aes192 -v2prf hmacWithSHA224 -in p384.pk8.pem -passout $PASS \
    -out p384-pbes2-aes192-sha224.pem
openssl pkcs8 -topk8 -v2 aes256 -v2prf hmacWithSHA384 -in rsa2048.pk8.pem -passout $PASS \
    -out rsa2048-pbes2-aes256-sha384.pem
openssl pkcs8 -topk8 -v2 aes128 -v2prf hmacWithSHA512 -iter 100000 -in p256.pk8.pem -passout $PASS \
    -out p256-pbes2-aes128-sha512-iter100000.pem
openssl pkcs8 -topk8 -v2 des3 -in rsa2048.pk8.pem -passout $PASS -out rsa2048-pbes2-des3-sha256.pem
openssl pkcs8 -topk8 -v2 aes256 -in p384.pk8.pem -passout 'pass:пароль' -out p384-pbes2-aes256-sha256-utf8pass.pem

# PBES2 with scrypt (RFC 7914) instead of PBKDF2. The defaults are N = 2^14,
# r = 8, p = 1 with AES-256-CBC; OpenSSL 3 refuses anything needing more than
# 32 MiB, so the non-default sets lower N and raise p.
openssl pkcs8 -topk8 -scrypt -in p256.pk8.pem -passout $PASS -out p256-pbes2-scrypt-aes256.pem
openssl pkcs8 -topk8 -scrypt -in rsa2048.pk8.pem -passout $PASS -out rsa2048-pbes2-scrypt-aes256.pem
openssl pkcs8 -topk8 -scrypt -scrypt_N 4096 -scrypt_r 8 -scrypt_p 4 -v2 aes128 -in p384.pk8.pem \
    -passout $PASS -out p384-pbes2-scrypt-n4096-r8-p4-aes128.pem
openssl pkcs8 $GOST -topk8 -scrypt -scrypt_N 1024 -scrypt_r 1 -scrypt_p 16 -in gost256.pk8.pem \
    -passout $PASS -out gost256-pbes2-scrypt-n1024-r1-p16-aes256.pem
openssl pkcs8 $GOST -topk8 -scrypt -v2 kuznyechik-ctr-acpkm -in gost512.pk8.pem -passout $PASS \
    -out gost512-pbes2-scrypt-kuznyechik-ctr-acpkm.pem

# Schemes the loader rejects as unsupported.
openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES -in p256.pk8.pem -passout $PASS -out p256-pbes1-sha1-3des.pem

# PBES2 with GOST ciphers, as gost-engine writes it. GOST 28147-89 (CFB with
# CryptoPro key meshing) picks HMAC-Streebog-512 unless GOST_PBE_HMAC says
# otherwise, and the TC26 Z parameter set unless CRYPT_PARAMS says otherwise.
openssl pkcs8 $GOST -topk8 -v2 gost89 -in gost256.pk8.pem -passout $PASS -out gost256-pbes2-gost89.pem
GOST_PBE_HMAC=md_gost12_256 openssl pkcs8 $GOST -topk8 -v2 gost89 -in gost512.pk8.pem -passout $PASS \
    -out gost512-pbes2-gost89-streebog256.pem
GOST_PBE_HMAC=md_gost94 openssl pkcs8 $GOST -topk8 -v2 gost89 -in gost256.pk8.pem -passout $PASS \
    -out gost256-pbes2-gost89-gostr341194.pem
CRYPT_PARAMS=id-Gost28147-89-CryptoPro-A-ParamSet openssl pkcs8 $GOST -topk8 -v2 gost89 \
    -in gost256.pk8.pem -passout $PASS -out gost256-pbes2-gost89-cryptopro-a.pem
CRYPT_PARAMS=id-Gost28147-89-CryptoPro-B-ParamSet openssl pkcs8 $GOST -topk8 -v2 gost89 \
    -in gost256.pk8.pem -passout $PASS -out gost256-pbes2-gost89-cryptopro-b.pem
openssl genpkey $GOST -algorithm gost2012_256 -pkeyopt paramset:A -gost89 -pass $PASS \
    -out gost256-genpkey-gost89.pem
openssl pkey $GOST -in gost256-genpkey-gost89.pem -passin $PASS -out gost256-genpkey-gost89.ref.pem
openssl pkcs8 $GOST -topk8 -v2 kuznyechik-ctr-acpkm -in gost256.pk8.pem -passout $PASS \
    -out gost256-pbes2-kuznyechik-ctr-acpkm.pem
openssl pkcs8 $GOST -topk8 -v2 magma-ctr-acpkm -in gost512.pk8.pem -passout $PASS \
    -out gost512-pbes2-magma-ctr-acpkm.pem

# Long plaintexts that cross the key-meshing boundaries: 1 KiB for
# GOST 28147-89 and Magma, 4 KiB for Kuznyechik.
openssl pkcs8 $GOST -topk8 -v2 gost89 -in rsa2048.pk8.pem -passout $PASS -out rsa2048-pbes2-gost89.pem
openssl pkcs8 $GOST -topk8 -v2 magma-ctr-acpkm -in rsa2048.pk8.pem -passout $PASS \
    -out rsa2048-pbes2-magma-ctr-acpkm.pem
openssl pkcs8 $GOST -topk8 -v2 kuznyechik-ctr-acpkm -in rsa8192.pk8.pem -passout $PASS \
    -out rsa8192-pbes2-kuznyechik-ctr-acpkm.pem

# Legacy PEM encryption (Proc-Type: 4,ENCRYPTED).
openssl rsa -in rsa2048.pk8.pem -traditional -aes128 -passout $PASS -out rsa2048-legacy-aes128.pem
openssl ec -in p256.sec1.pem -des3 -passout $PASS -out p256-legacy-des3.pem
