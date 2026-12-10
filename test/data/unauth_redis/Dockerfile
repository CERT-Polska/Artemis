FROM redis:7-alpine
RUN apk add --no-cache nginx
CMD ["sh", "-c", "redis-server --protected-mode no --daemonize yes && exec nginx -g 'daemon off;'"]
