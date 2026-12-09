# Build context is the frontend/ folder itself (Render: rootDir: frontend).
# Multi-stage: build the static Vite bundle with Node, then serve it with
# a tiny Nginx image. VITE_API_BASE is baked in at build time, which is
# why it's declared as a build ARG here — Render forwards its service
# env vars as Docker build args automatically (confirmed in Render's docs).

FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG VITE_API_BASE
ENV VITE_API_BASE=$VITE_API_BASE
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/dist /usr/share/nginx/html
# A template, not a static file: nginx's official entrypoint runs envsubst
# over every file in /etc/nginx/templates/*.template at container start,
# substituting ${PORT} with the real value the host assigns, and writes
# the result to /etc/nginx/conf.d/ before nginx starts.
COPY docker/default.conf.template /etc/nginx/templates/default.conf.template
ENV PORT=80
EXPOSE 80
