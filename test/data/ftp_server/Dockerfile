FROM python:3.14-slim

WORKDIR /app

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r /app/requirements.txt

# The scanner doesn't verify FTPS certificates, so a self-signed one is enough.
RUN openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=test-ftp-server" \
    -keyout /app/cert.pem -out /app/cert.pem

COPY server.py /app/

EXPOSE 21

ENTRYPOINT ["python", "server.py"]
