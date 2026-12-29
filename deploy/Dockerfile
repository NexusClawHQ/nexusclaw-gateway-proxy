# NexusClaw Zero-Dependency AI Governance Reverse Proxy Gateway
# Zero npm install required: runs strictly on Node.js 24 built-in modules.

FROM node:24-alpine

WORKDIR /app

COPY package.json ./
COPY bin/ ./bin/
COPY src/ ./src/
COPY config/ ./config/

RUN addgroup -S nexusclaw && adduser -S nexusclaw -G nexusclaw \
    && mkdir -p /data \
    && chown -R nexusclaw:nexusclaw /app /data

USER nexusclaw

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    NEXUSCLAW_POLICY_PATH=/app/config/policy.yaml \
    NEXUSCLAW_AUDIT_DB=/data/audit-ledger.sqlite \
    NEXUSCLAW_POLICY_WATCH=true

EXPOSE 8787

VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8787) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "--no-warnings=ExperimentalWarning", "bin/nexusclaw-proxy.mjs"]
