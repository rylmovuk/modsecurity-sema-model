# Apache httpd + ModSecurity v2 (mod_security2) + replay backend.
# Everything is pinned so that traces are reproducible.

ARG HTTPD_IMAGE=httpd:2.4.69@sha256:d3accb516506c05ae0068bb54ba6798a10b249b64db91268fca692326cb02b4b

FROM ${HTTPD_IMAGE} AS build

ARG MODSEC_REF=v2.9.15
ARG MODSEC_COMMIT=151074aca78a416764b12ba1221e61a17a6c714d

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git build-essential autoconf automake libtool pkg-config \
        libapr1-dev libaprutil1-dev libpcre2-dev libxml2-dev libyajl-dev \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --recursive --branch ${MODSEC_REF} --depth 1 \
        https://github.com/owasp-modsecurity/ModSecurity.git /src/modsecurity \
    && cd /src/modsecurity \
    && test "$(git rev-parse HEAD)" = "${MODSEC_COMMIT}"

# Trace patches (milestone 5) are applied here; none yet.
COPY patches/ /src/patches/
RUN cd /src/modsecurity \
    && for p in /src/patches/*.patch; do [ -e "$p" ] || continue; git apply -v "$p"; done

RUN cd /src/modsecurity \
    && ./autogen.sh \
    && ./configure \
        --with-apxs=/usr/local/apache2/bin/apxs \
        --with-pcre2 \
        --with-libxml \
        --with-yajl \
        --without-lua --without-curl --without-ssdeep --without-lmdb \
    && make -j"$(nproc)" \
    && make install \
    && ls -l /usr/local/apache2/modules/mod_security2.so

FROM ${HTTPD_IMAGE}

RUN apt-get update && apt-get install -y --no-install-recommends \
        libapr1 libaprutil1 libpcre2-8-0 libxml2 libyajl2 python3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/apache2/modules/mod_security2.so /usr/local/apache2/modules/
COPY conf/ /usr/local/apache2/conf/
COPY backend/replay_backend.py /opt/replay/replay_backend.py
COPY entrypoint.sh /entrypoint.sh

# /policy : read-only mount with the policy (*.conf), included after the base config
# /logs   : debug log + audit log, read by the client on the host
RUN mkdir -p /policy /logs && chmod +x /entrypoint.sh

EXPOSE 8079 8080 8082
ENTRYPOINT ["/entrypoint.sh"]
