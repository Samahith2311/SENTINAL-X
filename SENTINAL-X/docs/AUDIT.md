# AUDIT.md - M0 Inspection Report

**Date:** 2026-10-02
**Auditor:** Sentinel-X build agent
**Repository:** c:\Anit (git, 2 commits)

## 1. Prior Sentinel-X code

**None.** The SENTINAL-X directory existed but was empty. This is a greenfield build.

## 2. Existing codebase (LearnHub) - not carried forward

| Item | Detail |
|---|---|
| Language | Node.js 22, Express 5, Mongoose, MongoDB |
| Entry point | server.js |
| Auth | JWT, bcrypt, email/password |
| API | REST, Swagger |
| Frontend | Vanilla HTML/JS/CSS |
| Tests | None |

These files are untouched.

## 3. Technology decisions for Sentinel-X

Python 3.13.2 + FastAPI + SQLite (SQLAlchemy ORM, Alembic migrations).
Pre-installed: fastapi 0.141.1, uvicorn 0.51.0.
Just installed: sqlalchemy 2.1.2, argon2-cffi 25.1.0, alembic 1.20.0, pytest 9.1.1,
pytest-asyncio 1.4.0, aiosqlite 0.22.1, passlib 1.7.4, python-jose 3.5.0, sse-starlette 3.5.0.

## 4. Generated / cache files to .gitignore

- *.pyc, __pycache__/
- *.db, *.db-shm, *.db-wal (SQLite live DB - never commit)
- .env (secrets)
- data/attack/attack_enterprise.json (generated from STIX feed)
- node_modules/

## 5. Working vs broken features (pre-build baseline)

| Feature | Status | Notes |
|---|---|---|
| LearnHub Node server | Working | Not touched |
| Sentinel-X Defense Center | Not built | Greenfield |
| REDLAB | Not built | Greenfield |

## 6. Known constraints

- No LAN phone access can be verified in this build environment.
  Manual verification steps are in MOBILE-LAB-SETUP.md.
- No real phone available for the screenshot step; screenshots will be
  captured from localhost and labelled accordingly.

## 7. Build plan

Starting M1 immediately after this audit.
Defense Center: port 8000 (0.0.0.0).
REDLAB: port 9000 (0.0.0.0).
