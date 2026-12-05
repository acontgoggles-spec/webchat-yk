# Portable build — the same app runs on Render (Docker runtime), Fly.io, Railway, a VPS, ...
# (On Render you don't need this: the Node runtime in render.yaml is simpler.)
FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .
ENV NODE_ENV=production
EXPOSE 3000
CMD ["node", "server.js"]
