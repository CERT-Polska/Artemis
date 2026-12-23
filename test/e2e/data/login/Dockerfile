FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir Django==5.2.9 && \
    django-admin startproject fixture . && \
    echo "ALLOWED_HOSTS = ['*']" >> fixture/settings.py
CMD python manage.py migrate --noinput && \
    python manage.py createsuperuser --noinput --username admin --email admin@example.org && \
    exec python manage.py runserver 0.0.0.0:8000 --noreload
