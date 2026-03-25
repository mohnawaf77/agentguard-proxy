FROM node:18-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json* tsconfig.base.json ./
COPY shared ./shared
COPY services/proxy ./services/proxy
RUN npm install
RUN npm run build -w @agentguard/shared
RUN npm run build -w @agentguard/proxy

FROM node:18-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json* ./
COPY shared/package.json ./shared/package.json
COPY services/proxy/package.json ./services/proxy/package.json
RUN npm install --omit=dev
COPY --from=builder /app/shared/dist ./shared/dist
COPY --from=builder /app/services/proxy/dist ./services/proxy/dist
COPY service-account.json ./service-account.json
EXPOSE 8081
CMD ["node", "services/proxy/dist/index.js"]
