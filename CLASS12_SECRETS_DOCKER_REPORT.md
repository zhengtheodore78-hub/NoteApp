# Class 12 Lab — Secrets, permissions & Docker hardening

**Student Name:** Zheng Yuxiang
**Student ID:** 2023903113
**Date:** December 1, 2026
**Course:** Computer Security — EPITA
**Target:** leaked/hard-coded secrets, over-broad file permissions, running as root

---

## Step 1 — What Git remembers
Deleting a secret from the current code does not remove it from history. The DB
password `notesapp_pg_pw_2024` is still in many past commits
(`9f1e9fe`, `7010de7`, `11ef180`, `aac1eb6`, …), and the image itself baked
secrets in via the Dockerfile:
- `/app/config.env` → `DB_PASSWORD=notesapp_pg_pw_2024`, `JWT_SECRET=s3cr3t`, `chmod 0666` (world-writable)
- `/app/backups/users_backup.sql` → `admin:admin123` in clear, `chmod 0777`

Lesson: a leaked secret must be **rotated**, not just deleted — the old value is
out there forever.

## Step 2 — Rotate the keys (new secret in .env)
- New DB password: `openssl rand -hex 16`, stored in `.env` (gitignored) as
  `POSTGRES_PASSWORD`; also moved `SECRET_KEY` out of the compose file into `.env`.
- `docker-compose.yml` now reads them: `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}`
  (both db and web) and `SECRET_KEY: ${SECRET_KEY}`.
- `web/app.py` no longer carries the plaintext password as a fallback default.
- The database itself was rotated: `docker compose down -v` wiped the old volume
  so Postgres re-initialised with the new password. The old password is now dead.

## Step 3 — Take the keys back
- **No root:** the Dockerfile already created and switched to a `notesapp` user
  (`useradd -m notesapp` + `USER notesapp`); kept and verified.
- **No public files:** removed the baked `/app/config.env` and
  `/app/backups/users_backup.sql`, and the `chmod 0666`/`0777`. The log dir is
  now `chmod 0750`, owned by `notesapp`. `.env` is owner-only.
- **No docker.sock:** the dangerous `/var/run/docker.sock` mount was already
  removed from `docker-compose.yml` (mounting it = root on the host); kept.

## Step 4 — Proof (and the app still works)
| Check | Command | Result |
|-------|---------|--------|
| not root | `docker compose exec web id` | `uid=1000(notesapp)` ✅ |
| old key dead | `docker compose exec -e PGPASSWORD=notesapp_pg_pw_2024 db psql -h db -U notesapp ...` | `password authentication failed` ✅ |
| app works | `curl -d "username=alice&password=alicepw" .../login` | HTTP 302 ✅ |

Note on the test: Postgres trusts loopback (`local`, `127.0.0.1`, `::1`) in the
official image's pg_hba, so password auth only shows on a real network
connection — test via host `db`, not `127.0.0.1`.

## The deeper lesson
Secrets belong in the environment (.env, gitignored), never in source, the image
or world-readable files — and once leaked they must be rotated, because history
and images keep old copies. Run as the least privilege needed (non-root), keep
files owner-only, and never hand a container the host's Docker socket. (The old
password still sits in Git history; fully erasing it would need a history
rewrite with git-filter-repo/BFG — rotation is what actually makes it harmless.)
