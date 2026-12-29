FROM lscr.io/linuxserver/syslog-ng:latest

RUN apk add logrotate cronie

COPY logrotate.conf /etc/logrotate.conf
COPY logrotate-syslog.conf /etc/logrotate.d/syslog-ng
RUN chmod 600 /etc/logrotate.conf /etc/logrotate.d/syslog-ng

COPY logrotate-cron /etc/periodic/daily/logrotate
RUN chmod a+x /etc/periodic/daily/logrotate

ENTRYPOINT ["bash", "-c", "crond && /init"]
