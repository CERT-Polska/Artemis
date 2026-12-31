FROM alpine:3.24

# The scanner doesn't verify FTPS certificates, so a self-signed one is enough.
RUN apk add --no-cache vsftpd openssl && \
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=test-vsftpd-with-forced-ssl" \
        -keyout /etc/vsftpd/cert.pem -out /etc/vsftpd/cert.pem && \
    adduser -D admin && \
    echo "admin:12345" | chpasswd

COPY vsftpd.conf /etc/vsftpd/vsftpd.conf
COPY pam-ftp /etc/pam.d/ftp

EXPOSE 21

CMD ["vsftpd", "/etc/vsftpd/vsftpd.conf"]
