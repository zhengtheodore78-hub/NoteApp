FROM python:3.11-slim

WORKDIR /app

# iputils-ping so the admin "test the server" tool can actually ping a host.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# Class 12 fix: no secrets baked into the image (removed /app/config.env with
# DB_PASSWORD/JWT_SECRET and /app/backups/users_backup.sql with admin:admin123),
# no world-writable files, and run as a non-root user.
RUN useradd -m notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp
USER notesapp

EXPOSE 5000

CMD ["python", "app.py"]
