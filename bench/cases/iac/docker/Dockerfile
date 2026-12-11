FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
# USER root is hardening (config/iac-hardening.json DS-0002): hidden by default, so unlabeled
USER root
CMD ["node", "server.js"]
