FROM node:24-bookworm@sha256:14078204b6bb268c107ceff6d3c43f45a888105e5c2b18b14c32b3409d93a1b0 AS build
WORKDIR /src
COPY element-v1.12.20.tar.gz /tmp/element.tar.gz
RUN echo "1099c880840c7dcb1cf9719ee3c5f51fc9eee97b52613621fdd3d9a3419745e5  /tmp/element.tar.gz" | sha256sum -c - && tar -xzf /tmp/element.tar.gz --strip-components=1 -C /src
COPY overlay/ /src/
RUN corepack enable && pnpm install --frozen-lockfile
RUN NX_DAEMON=false VERSION=1.12.20-aegis-client-boundaries pnpm --filter element-web build
RUN cp node_modules/pdfjs-dist/build/pdf.worker.min.mjs apps/web/webapp/aegis-pdf.worker.mjs
RUN cd apps/web && pnpm exec tsc --noEmit && pnpm exec jest --runInBand test/unit-tests/customisations/Media-test.ts test/unit-tests/AegisWebShell-test.tsx test/viewmodels/message-body/FileBodyViewModel-test.tsx test/unit-tests/AegisAttachments-test.ts test/unit-tests/AegisUploadEntryPoints-test.tsx test/unit-tests/components/views/dialogs/UploadConfirmDialog-test.tsx
FROM nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de AS runtime
COPY --from=build /src/apps/web/webapp/ /usr/share/nginx/html/
COPY element-config.json /usr/share/nginx/html/config.json
FROM runtime AS browser
COPY browser-nginx.conf /etc/nginx/conf.d/default.conf
COPY aegis-runtime-web.js /usr/share/nginx/html/aegis-runtime.js
FROM runtime AS desktop
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY aegis-runtime-desktop.js /usr/share/nginx/html/aegis-runtime.js
