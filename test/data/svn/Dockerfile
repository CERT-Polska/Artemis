# wc.db is a SQLite database, so it is generated at build time instead of being committed.
FROM python:3-slim AS wcdb
COPY svn/generate_wc_db.py /gen/generate_wc_db.py
RUN python3 /gen/generate_wc_db.py

# Served at /repo.git (dumb HTTP): the fetchable counterpart of the unreachable remotes in the
# exposed .git/.svn fixtures - the positive-path egress check clones it through the sandbox.
FROM alpine:3 AS repo
RUN apk add --no-cache git && \
    git clone --bare https://github.com/github-samples/.github /repo.git && \
    git -C /repo.git update-server-info

FROM nginx:latest
COPY git/git/ /usr/share/nginx/html/.git/
COPY --from=wcdb /gen/.svn/wc.db /usr/share/nginx/html/.svn/wc.db
COPY --from=repo /repo.git/ /usr/share/nginx/html/repo.git/
