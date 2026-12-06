# Served at /repo.git (dumb HTTP): the fetchable counterpart of the unreachable remotes in the
# exposed .git/.svn fixtures - the positive-path egress check clones it through the sandbox.
FROM alpine:3 AS repo
RUN apk add --no-cache git && \
    git clone --bare https://github.com/github-samples/.github /repo.git && \
    git -C /repo.git update-server-info

FROM nginx:latest
COPY --from=repo /repo.git/ /usr/share/nginx/html/repo.git/
