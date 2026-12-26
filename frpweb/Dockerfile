# frpweb — key-gated edge in front of DeepTutor.
#
# Two processes, one container: nginx terminates every client connection and
# only lets a request through to DeepTutor once the loopback gate service has
# accepted the session cookie. See README.md for the frp wiring.
FROM nginx:1.27-alpine

# python3 runs the gate; gettext supplies envsubst for config rendering.
RUN apk add --no-cache python3 gettext

COPY nginx/nginx.conf.template /etc/nginx/nginx.conf.template
COPY nginx/login.html          /usr/share/nginx/gate/index.html
COPY gate/server.py            /opt/gate/server.py
COPY entrypoint.sh             /entrypoint.sh
RUN chmod +x /entrypoint.sh \
    && rm -f /etc/nginx/conf.d/default.conf

# Rendered at startup from the template (and only then: the template is not
# valid nginx config on its own).
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null "http://127.0.0.1:${FRPWEB_PORT}/__gate/healthz" || exit 1

ENTRYPOINT ["/entrypoint.sh"]
