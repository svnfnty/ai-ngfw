FROM node:22-alpine AS build
WORKDIR /app
ARG VITE_PROTECTED_APP_NAME
ARG VITE_PROTECTED_APP_URL
ARG VITE_PROTECTED_APP_ORIGIN
ENV VITE_PROTECTED_APP_NAME=$VITE_PROTECTED_APP_NAME \
    VITE_PROTECTED_APP_URL=$VITE_PROTECTED_APP_URL \
    VITE_PROTECTED_APP_ORIGIN=$VITE_PROTECTED_APP_ORIGIN
COPY frontend/react/package*.json ./
RUN npm ci --legacy-peer-deps
COPY frontend/react ./
RUN npm run build

FROM nginx:1.27-alpine
COPY frontend/react/nginx.conf.template /etc/nginx/templates/default.conf.template
ENV API_WAF_HOST=api-waf NGINX_ENVSUBST_FILTER=^API_WAF_HOST$
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80

