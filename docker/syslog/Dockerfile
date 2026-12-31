FROM lscr.io/linuxserver/syslog-ng:latest

RUN apk add logrotate cronie

COPY logrotate.conf /etc/logrotate.conf
COPY logrotate-syslog.conf /etc/logrotate.d/syslog-ng
RUN chmod 600 /etc/logrotate.conf /etc/logrotate.d/syslog-ng

COPY --chmod=755 logrotate-cron /etc/periodic/hourly/logrotate
RUN rm -f /etc/periodic/daily/logrotate

ENTRYPOINT ["bash", "-c", "crond && /init"]
