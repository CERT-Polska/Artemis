# wc.db is a SQLite database, so it is generated at build time instead of being committed.
FROM python:3-slim
COPY svn/generate_wc_db.py /gen/generate_wc_db.py
RUN python3 /gen/generate_wc_db.py

FROM nginx:latest
COPY git/git/ /usr/share/nginx/html/.git/
COPY --from=0 /gen/.svn/wc.db /usr/share/nginx/html/.svn/wc.db
