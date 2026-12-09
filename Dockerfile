FROM node:24-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY src ./src
COPY embed ./embed
COPY mail_tpl ./mail_tpl

RUN mkdir -p /data && chown -R node:node /data /app

USER node

ENV NODE_ENV=production \
    PORT=23377 \
    DATA_DIR=/data \
    MAIL_TPL_DIR=/app/mail_tpl

EXPOSE 23377

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 23377) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server.mjs"]
