# syntax=docker/dockerfile:1
FROM node:20-alpine AS deps

WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install

FROM node:20-alpine AS runtime

RUN addgroup -S app && adduser -S app -G app

WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json vite.config.ts tsconfig.json tsconfig.node.json tailwind.config.js postcss.config.js index.html ./
COPY src ./src

RUN chown -R app:app /app
USER app

EXPOSE 3000

CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "3000"]
