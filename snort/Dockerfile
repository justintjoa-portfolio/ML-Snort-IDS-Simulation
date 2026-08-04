FROM ciscotalos/snort3:latest

USER root

ARG COMMUNITY_RULES_URL=https://www.snort.org/downloads/community/snort3-community-rules.tar.gz

RUN set -eux; \
    mkdir -p /usr/local/etc/snort/rules; \
    tmp_dir="$(mktemp -d)"; \
    curl --fail --location --retry 3 \
        "$COMMUNITY_RULES_URL" \
        --output "$tmp_dir/community-rules.tar.gz"; \
    tar -xzf "$tmp_dir/community-rules.tar.gz" -C "$tmp_dir"; \
    community_file="$(find "$tmp_dir" \
        -type f \
        -name 'snort3-community.rules' \
        -print \
        -quit)"; \
    test -n "$community_file"; \
    install -m 0644 \
        "$community_file" \
        /usr/local/etc/snort/rules/snort3-community.rules; \
    rm -rf "$tmp_dir"

COPY snort.lua /usr/local/etc/snort/snort.lua
COPY local.rules /usr/local/etc/snort/rules/local.rules

# Disable generic ICMP ping signatures because ping is a benign baseline
# in this experiment.
RUN sed -i -E \
    -e '/sid:366;/s/^([[:space:]]*)alert /\1# alert /' \
    -e '/sid:384;/s/^([[:space:]]*)alert /\1# alert /' \
    -e '/sid:895;/s/^([[:space:]]*)alert /\1# alert /' \
    /usr/local/etc/snort/rules/snort3-community.rules

RUN chmod 0644 \
    /usr/local/etc/snort/snort.lua \
    /usr/local/etc/snort/rules/snort3-community.rules \
    /usr/local/etc/snort/rules/local.rules