FROM openresty/openresty:noble

RUN apt update
RUN apt install -y supervisor certbot

# download additional Lua modules (http in particular)
RUN opm get ledgetech/lua-resty-http

RUN mkdir -p /var/mtls-gateway/
RUN mkdir -p /etc/mtls-gateway/
RUN mkdir /opt/identity.plus
WORKDIR /opt/identity.plus

# Everything above (openresty, packages, Lua modules) is cached between builds. Everything below
# is redone when GATEWAY_BUILD changes: pass the current time to always fetch the gateway again,
# without --no-cache (which would also download openresty and the packages again).
#   docker build --build-arg GATEWAY_BUILD=$(date +%s) ...
# GATEWAY_VERSION is the branch or tag to install: main (the default) or a release tag (v...).
ARG GATEWAY_VERSION=main
ARG GATEWAY_BUILD=0
RUN echo "installing the mTLS Gateway ${GATEWAY_VERSION} (build ${GATEWAY_BUILD})" && \
    rm -rf mtls-gateway mtls-gateway.zip && \
    curl -fsSL "https://github.com/IdentityPlus/mtls-gateway/archive/${GATEWAY_VERSION}.zip" -o mtls-gateway.zip && \
    unzip -q mtls-gateway.zip && \
    mv mtls-gateway-* mtls-gateway && \
    rm mtls-gateway.zip

RUN echo "[supervisord]" >> /etc/supervisord.conf && \
    echo "nodaemon=true" >> /etc/supervisord.conf && \
    echo "" >> /etc/supervisord.conf && \
    echo "[program:mtls-gateway]" >> /etc/supervisord.conf && \
    echo "directory=/opt/identity.plus/mtls-gateway" >> /etc/supervisord.conf && \
    echo "stdout_logfile=/dev/stdout" >> /etc/supervisord.conf && \
    echo "stdout_logfile_maxbytes=0" >> /etc/supervisord.conf && \
    echo "stderr_logfile=/dev/stderr" >> /etc/supervisord.conf && \
    echo "stderr_logfile_maxbytes=0" >> /etc/supervisord.conf && \
    echo "autorestart=true" >> /etc/supervisord.conf && \
    echo "startretries=10" >> /etc/supervisord.conf && \
    echo "exitcodes=0, 2" >> /etc/supervisord.conf && \
    echo "stopsignal=TERM" >> /etc/supervisord.conf && \
    echo "stopwaitsecs=10" >> /etc/supervisord.conf && \
    echo "command=/opt/identity.plus/mtls-gateway/bin/x86_64/linux/mtls-gw" >> /etc/supervisord.conf

CMD ["/usr/bin/supervisord"]

