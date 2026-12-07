FROM nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de
COPY webapp/ /usr/share/nginx/html/
COPY element-config.json /usr/share/nginx/html/config.json
COPY nginx.conf /etc/nginx/conf.d/default.conf

COPY aegis-runtime-desktop.js /usr/share/nginx/html/aegis-runtime.js
