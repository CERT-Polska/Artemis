FROM python:3.12-slim
RUN pip install --no-cache-dir pyftpdlib==2.0.1
COPY server.py /server.py
CMD ["python", "/server.py"]
