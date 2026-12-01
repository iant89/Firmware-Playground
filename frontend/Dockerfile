# Firmware Playground web UI: static build served by nginx, which also proxies the API.
# Requires frontend/.vendor/enterprise-ui-react-*.tgz, created by scripts/vendor-enterprise-ui.sh
# on the host before building (the tarball is not in git).
FROM node:22-alpine AS build
WORKDIR /app

COPY package.json package-lock.json ./
COPY .vendor ./.vendor
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
