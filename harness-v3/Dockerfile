# libmodsecurity v3 + a driver that feeds it transactions directly.
# Same base image as harness-v2, so both engines use the same PCRE2, libxml2
# and YAJL; httpd itself is not used here.

ARG BASE_IMAGE=httpd:2.4.69@sha256:d3accb516506c05ae0068bb54ba6798a10b249b64db91268fca692326cb02b4b

FROM ${BASE_IMAGE} AS build

ARG MODSEC_REF=v3.0.17
ARG MODSEC_COMMIT=1925753989ccce977cdaae417b55c9726c7cf02c
ARG JOBS=4

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git build-essential autoconf automake libtool pkg-config \
        libpcre2-dev libxml2-dev libyajl-dev flex bison \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --recursive --branch ${MODSEC_REF} --depth 1 --shallow-submodules \
        https://github.com/owasp-modsecurity/ModSecurity.git /src/modsecurity \
    && cd /src/modsecurity \
    && test "$(git rev-parse HEAD)" = "${MODSEC_COMMIT}"

COPY patches/ /src/patches/
RUN cd /src/modsecurity \
    && for p in /src/patches/*.patch; do [ -e "$p" ] || continue; git apply -v "$p"; done

RUN cd /src/modsecurity \
    && ./build.sh \
    && ./configure \
        --with-pcre2 --with-libxml --with-yajl \
        --without-lua --without-curl --without-ssdeep --without-lmdb --without-maxmind --without-geoip \
        --disable-examples --disable-doxygen-doc \
    && make -j"${JOBS}" \
    && make install

COPY driver.cc /src/driver.cc
RUN g++ -std=c++17 -O2 -o /usr/local/bin/modsec-driver /src/driver.cc \
        -I/usr/local/modsecurity/include -L/usr/local/modsecurity/lib -lmodsecurity \
        -Wl,-rpath,/usr/local/modsecurity/lib

FROM ${BASE_IMAGE}

RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcre2-8-0 libxml2 libyajl2 libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/modsecurity/lib/ /usr/local/modsecurity/lib/
COPY --from=build /usr/local/bin/modsec-driver /usr/local/bin/modsec-driver
COPY entrypoint.sh /entrypoint.sh

# /policy : read-only mount with the policy (*.conf)
RUN mkdir -p /policy && chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
