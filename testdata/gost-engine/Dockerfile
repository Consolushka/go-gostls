# An image with Go, OpenSSL 3 and the GOST reference engine (gost-engine), for
# running the gostengine interop test and regenerating the fixtures that are
# made by OpenSSL. It builds the engine the way
# .github/actions/setup-gost-engine does in CI.
#
#   docker build -t gostls-gost-engine:v3.0.3 testdata/gost-engine
#
# Run containers as the host user, so that files written into a mounted
# directory or Go module cache are not owned by root:
#
#   docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
#     -v "$PWD":/src -v "$(go env GOMODCACHE)":/go/pkg/mod -w /src \
#     gostls-gost-engine:v3.0.3 \
#     go test -tags gostengine -run TestGOSTEngineInterop -count=1 .
#
# The image is a local build tool and is not published. It downloads and
# builds gost-engine (Apache-2.0) and uses the distribution's OpenSSL
# (Apache-2.0); nothing from it ends up in the module.

# Keep the Go version in line with go.mod.
FROM golang:1.25-bookworm

ARG GOST_ENGINE_REF=v3.0.3

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      cmake build-essential libssl-dev pkg-config git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# The libprov submodule asks for CMake older than 3.5, which CMake 4 no longer
# configures without a minimum policy version.
RUN git clone --branch "${GOST_ENGINE_REF}" --depth 1 --recurse-submodules \
      https://github.com/gost-engine/engine.git /usr/src/gost-engine \
 && cmake -S /usr/src/gost-engine -B /usr/src/gost-engine/build \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
 && cmake --build /usr/src/gost-engine/build -j"$(nproc)" \
 && cmake --install /usr/src/gost-engine/build

# The interop test finds gost.so in the distribution's engines directory by
# itself, on amd64 and arm64 alike.
ENV OPENSSL_BIN=/usr/bin/openssl \
    CGO_ENABLED=0 \
    GOFLAGS=-buildvcs=false \
    GOCACHE=/tmp/gocache

# Fail the build if the engine does not load or its TLS suites are missing.
# OpenSSL 3 has no -engine flag for `ciphers`, so the engine is loaded
# through a configuration file, as the interop test does.
RUN enginesdir="$(openssl version -e | sed -E 's/^ENGINESDIR: "?([^"]*)"?$/\1/')" \
 && test -f "${enginesdir}/gost.so" \
 && openssl engine -t gost \
 && printf '%s\n' \
      'openssl_conf = openssl_def' \
      '[openssl_def]' 'engines = engine_section' \
      '[engine_section]' 'gost = gost_section' \
      '[gost_section]' "dynamic_path = ${enginesdir}/gost.so" 'default_algorithms = ALL' \
      > /usr/src/gost-engine/check.cnf \
 && OPENSSL_CONF=/usr/src/gost-engine/check.cnf \
      openssl ciphers -V GOST2012-KUZNYECHIK-KUZNYECHIKOMAC | grep -q 0xC1,0x00
