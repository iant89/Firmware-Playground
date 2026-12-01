# Firmware Playground web UI: static build served by nginx, which also proxies the API.
#
# ENTERPRISE-UI is cloned at a pinned commit and packed inside this build, so nothing
# needs to be prepared on the host. Keep ENTERPRISE_UI_REF in step with
# scripts/vendor-enterprise-ui.sh.

FROM node:22-alpine AS enterprise-ui
ARG ENTERPRISE_UI_REPO=https://github.com/iant89/ENTERPRISE-UI.git
ARG ENTERPRISE_UI_REF=ee4e12fb1e376436453dc05f37953f5989929ec5
RUN apk add --no-cache git
WORKDIR /src
RUN git clone --quiet "$ENTERPRISE_UI_REPO" . \
    && git checkout --quiet --detach "$ENTERPRISE_UI_REF" \
    && npm ci --no-audit --no-fund \
    && npm run build:lib \
    && mkdir -p /out \
    && npm pack --pack-destination /out --quiet

FROM node:22-alpine AS build
WORKDIR /app

COPY package.json package-lock.json ./
COPY --from=enterprise-ui /out/enterprise-ui-react-0.1.0.tgz ./.vendor/enterprise-ui-react-0.1.0.tgz
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
