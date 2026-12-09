# TrustVault — Operations Guide

This runbook covers routine operational procedures for maintaining a **single-instance** TrustVault deployment (SQLite database + local private filesystem storage).

---

## 1. Database Backup

Because SQLite stores all users, sessions, document metadata, permissions, SHA-256 checksums, and the hash-chained `AuditLog`, use SQLite's online backup API rather than copying the file with `cp` while the server is running.

### Recommended Online Backup Procedure

```bash
BACKUP_DIR="/var/backups/trustvault/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

# Safe, transactionally consistent SQLite snapshot
sqlite3 /var/lib/trustvault/db/trustvault.db ".backup '${BACKUP_DIR}/trustvault.db'"
chmod 600 "${BACKUP_DIR}/trustvault.db"

# Verify backup integrity immediately
sqlite3 "${BACKUP_DIR}/trustvault.db" "PRAGMA integrity_check;"
```

- Always back up the SQLite database **in the same maintenance window** as `STORAGE_DIR` (Section 3) so document rows and UUID files stay synchronized.
- Encrypt backups before shipping them to off-host backup storage.

---

## 2. Database Restoration

Never overwrite the SQLite file while TrustVault is running.

1. **Stop the TrustVault service** (single backend instance):
   ```bash
   sudo systemctl stop trustvault
   ```
2. **Preserve the existing database before replacing it**:
   ```bash
   cp -a /var/lib/trustvault/db/trustvault.db /var/lib/trustvault/db/trustvault.db.pre-restore
   ```
3. **Remove stale SQLite companion files** (`-wal`, `-shm`, `-journal`) if present so they do not replay over the restored snapshot:
   ```bash
   rm -f /var/lib/trustvault/db/trustvault.db-wal \
         /var/lib/trustvault/db/trustvault.db-shm \
         /var/lib/trustvault/db/trustvault.db-journal
   ```
4. **Restore the verified database backup and permissions**:
   ```bash
   cp "${BACKUP_DIR}/trustvault.db" /var/lib/trustvault/db/trustvault.db
   chown trustvault:trustvault /var/lib/trustvault/db/trustvault.db
   chmod 600 /var/lib/trustvault/db/trustvault.db
   ```
5. **Verify SQLite integrity, triggers, and constraints**:
   ```bash
   sqlite3 /var/lib/trustvault/db/trustvault.db "PRAGMA integrity_check;"
   sqlite3 /var/lib/trustvault/db/trustvault.db "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name;"
   ```
   Expected triggers: `AuditLog_prevent_delete` and `AuditLog_prevent_update`.
6. **Restore matching `STORAGE_DIR` files** if restoring to an earlier point in time (Section 3), then start the service:
   ```bash
   sudo systemctl start trustvault
   ```
7. **Run post-restore audit verification** (Section 5).

---

## 3. Storage Backup

`STORAGE_DIR` (default `./backend/storage`, e.g., `/var/lib/trustvault/storage` in production) holds private `<uuid>.<ext>` files.

```bash
# Create an archive preserving restrictive permissions (0700 dir / 0600 files)
tar --numeric-owner -czf "${BACKUP_DIR}/storage.tar.gz" -C /var/lib/trustvault storage
chmod 600 "${BACKUP_DIR}/storage.tar.gz"

# Record archive checksums for off-host verification
sha256sum "${BACKUP_DIR}/trustvault.db" "${BACKUP_DIR}/storage.tar.gz" > "${BACKUP_DIR}/SHA256SUMS"
chmod 600 "${BACKUP_DIR}/SHA256SUMS"
```

> **Synchronization Note:** Back up the database first, then `STORAGE_DIR` (or briefly pause writes during maintenance). If a document is uploaded between the DB backup and storage backup, the extra file is harmlessly orphaned; conversely, if a document is recorded in the DB backup after being deleted from storage, reads will fail closed with `FILE_INTEGRITY_FAILURE`.

---

## 4. Storage Integrity Considerations

- **Runtime Enforcement**: Every `GET /api/documents/:id/view` and `GET /api/documents/:id/download` call executes `readAndVerifyPrivateFile()` (`backend/src/config/storage.ts`), verifying path confinement and constant-time SHA-256 checksum matching against `Document.sha256Checksum`.
- **Failure Behavior**: Missing files (`STORAGE_FILE_MISSING`), unreadable files (`STORAGE_FILE_UNREADABLE`), or tampered/corrupted bytes (`CHECKSUM_MISMATCH`) fail closed (no unverified bytes are returned) and append a `FILE_INTEGRITY_FAILURE` record to `AuditLog`.
- **Periodic Offline Integrity Check**: Operators can spot-check stored files on disk against `Document.sha256Checksum` during maintenance windows using read-only SQLite queries and `sha256sum`.
- **Symlink Hygiene**: Do not place symlinks inside `STORAGE_DIR`. Note that Phase 3C identified an optional future hardening improvement (`L2`): adding an explicit `lstat` / `O_NOFOLLOW` check inside `readAndVerifyPrivateFile()` (currently mitigated by `0700` directory ownership and mandatory SHA-256 verification).

---

## 5. Audit-Chain Verification

TrustVault maintains a sequential SHA-256 hash chain over `AuditLog` starting from `GENESIS`.

### Via Authenticated API

1. Sign in via the TrustVault UI → **Audit Logs** → **Verify Integrity**, or call `GET /api/audit-logs/verify` with a valid session cookie.
2. Expected healthy response:
   ```json
   {
     "verification": {
       "valid": true,
       "status": "VERIFIED",
       "checkedAt": "...",
       "message": "Cryptographic audit chain verified successfully."
     }
   }
   ```
3. Note: `GET /api/audit-logs/verify` is rate-limited to **20 requests per 15 minutes** per IP (`auditVerifyRateLimiter`) and iterates in 500-row cursor batches.

### Via Read-Only Server CLI Check

To inspect detailed verification metadata (including `totalEvents`, `latestHash`, or `firstInvalidSequence` during incident response) directly on the host without exposing details over HTTP:

```bash
DATABASE_URL="file:/var/lib/trustvault/db/trustvault.db" npx tsx -e "
(async () => {
  const { verifyAuditChain } = await import('./backend/src/services/audit.service.ts');
  const { prisma } = await import('./backend/src/config/prisma.ts');
  console.log(JSON.stringify(await verifyAuditChain(), null, 2));
  await prisma.\$disconnect();
})();
"
```

If `valid` is `false`, treat it as a high-priority security or storage-corruption incident: preserve forensic copies of the database and logs before taking remediation steps.

---

## 6. Log Monitoring

- **Process Logs**: Monitor stdout/stderr via your service manager (e.g., `journalctl -u trustvault -f`).
  - Watch for startup failures (`[TrustVault] Server startup failed:`), invalid environment config crashes, or unexpected `[TrustVault Error]` 500 entries.
  - Restrict log file permissions to administrators only: Phase 3C noted an optional future improvement (`L6`) to emit structured sanitized fields instead of logging raw `err` objects in `backend/src/middleware/error.middleware.ts`.
- **Security Audit Monitoring**: Periodically review `AuditLog` for spikes in:
  - `LOGIN_FAILURE` (credential stuffing / brute-force attempts)
  - `UNAUTHORIZED_ACCESS` (attempted horizontal privilege escalation or revoked-user access attempts)
  - `FILE_INTEGRITY_FAILURE` (disk corruption, missing storage file, or out-of-band storage tampering)
- **Reverse-Proxy Access Logs**: Monitor HTTP `429` (`RATE_LIMIT_EXCEEDED`), `403` (`INVALID_CSRF_TOKEN` / `INVALID_ORIGIN` / `DOWNLOAD_FORBIDDEN`), and `413` (`FILE_TOO_LARGE`) rates.

---

## 7. Expired Session & Idempotency-Record Retention Limitations

> **Known Operational Limitation:** TrustVault does **not** currently include a background cron/scheduler to automatically purge expired/revoked `Session` rows or old `IdempotencyRecord` rows from SQLite.

- Expired or revoked sessions cannot authenticate (`validateSessionToken()` rejects `revokedAt IS NOT NULL` and `expiresAt <= now`), and `AuditLog` is intentionally append-only (never purge `AuditLog` rows).
- Over long uptime periods, operators can monitor table growth:
  ```bash
  sqlite3 /var/lib/trustvault/db/trustvault.db \
    "SELECT 'Session', COUNT(*) FROM Session UNION ALL SELECT 'IdempotencyRecord', COUNT(*) FROM IdempotencyRecord UNION ALL SELECT 'AuditLog', COUNT(*) FROM AuditLog;"
  ```
- During a scheduled maintenance window (after taking a verified backup), expired/revoked `Session` rows older than your retention window and stale `IdempotencyRecord` rows may be pruned via SQLite `DELETE` statements on those two tables only (**never** modify or delete `AuditLog` rows, which are protected by immutability triggers and hash-chain verification).

---

## 8. Filesystem Permission Checks

Verify restrictive POSIX permissions periodically and after any backup restoration or OS user change:

```bash
# Storage directory must be 700; DB file (and any -wal/-shm/-journal) must be 600
stat -c "%a %U:%G %n" /var/lib/trustvault/storage /var/lib/trustvault/db/trustvault.db

# Check for any stored document file whose mode is not 600
find /var/lib/trustvault/storage -maxdepth 1 -type f ! -perm 600 -ls

# Verify no unexpected symlinks exist inside private storage
find /var/lib/trustvault/storage -type l -ls
```

Restarting TrustVault automatically re-applies `0700` to `STORAGE_DIR`, `0600` to UUID storage files, and `0600` to the SQLite database file and companion WAL/SHM/journal files on POSIX systems.

---

## 9. Dependency Auditing

Run dependency audits on a regular cadence and before every deployment:

```bash
# Audit production runtime dependencies (must remain 0 vulnerabilities)
bun audit --prod

# Full audit including development/CLI tooling
bun audit
```

### Current Verified Baseline (Phase 3C)

- **`bun audit --prod`**: **0 vulnerabilities** across 132 production packages.
- **`bun audit` (all dependencies)**: **2 high-severity dev-only transitive advisories** confined to the Prisma CLI (`prisma@6.19.3 > @prisma/config > deepmerge-ts@7.1.5` and `effect@3.21.0`). Neither package is executed by the production server or bundled in `dist/`. Resolving these requires planning a major-version migration to Prisma 7.x.

---

## 10. Recovery Considerations

- **Single-Node Recovery Point Objective (RPO)**: Determined by your coordinated SQLite + `STORAGE_DIR` backup cadence.
- **Process Crash Recovery**:
  - Use a process supervisor (`systemd` with `Restart=on-failure`) configured to run **at most one** TrustVault instance (`NODE_ENV=production npm start`).
  - Note that in-memory rate-limit counters (`express-rate-limit`) reset on process restart; `Session` records and `AuditLog` entries persist safely in SQLite.
- **Database Corruption or Tamper Detection**:
  1. Immediately stop TrustVault to prevent additional writes.
  2. Preserve the affected database, WAL/SHM files, storage directory, and logs in an isolated forensic directory.
  3. Restore the most recent verified coordinated database + storage backup (Sections 2–3).
  4. Verify `PRAGMA integrity_check`, SQLite `AuditLog` triggers, filesystem permissions, and `verifyAuditChain()` before reopening traffic.
- **Scaling Beyond One Node (Future Architecture Change)**:
  - Do **not** add a second TrustVault instance against SQLite/local storage. Multi-instance deployments require replacing SQLite with a client-server database (e.g., PostgreSQL with row/advisory locking for audit sequence serialization), moving `STORAGE_DIR` to shared/object storage, and replacing in-memory `express-rate-limit` stores with a shared backend (e.g., Redis).

---

## 11. Railway Persistent-Volume Operations

When TrustVault runs on Railway with a persistent volume mounted at `/data` (`DATABASE_URL="file:/data/trustvault.db"` and `STORAGE_DIR="/data/storage"`):

### 11.1 Persistent-Volume Backups & Coverage

- **Enable Railway Volume Backups**: Turn on scheduled Railway Volume Backups (and take manual snapshots before major changes) on the `/data` volume.
- **Combined Database + Storage Coverage**: Because both `/data/trustvault.db` and `/data/storage/` reside on the same `/data` volume, a volume snapshot captures both SQLite metadata/checksums (`Document.storageName`, `Document.sha256Checksum`, `AuditLog`) and the private `<uuid>.<ext>` document files together.
- **Consistent SQLite Snapshots**: For guaranteed transactional consistency during active traffic, take a brief maintenance pause or run an online SQLite backup inside the container (e.g., via `railway ssh`) before archiving off-platform:
  ```bash
  sqlite3 /data/trustvault.db ".backup '/tmp/trustvault-backup.db'"
  sqlite3 /tmp/trustvault-backup.db "PRAGMA integrity_check;"
  ```
  Remove any temporary `/tmp` backup files immediately after exporting them securely.

### 11.2 Safe Restoration on Railway

1. **Stop or pause active writes first**: Never overwrite `/data/trustvault.db` while TrustVault is actively serving traffic. When using Railway's Volume Backup Restore feature, allow Railway to stop the service, restore the `/data` volume snapshot, and redeploy cleanly with `RAILWAY_DEPLOYMENT_OVERLAP_SECONDS=0`.
2. **Manual file restore (if restoring an exported backup)**:
   - Stop the running TrustVault process/service before replacing files.
   - Remove stale companion files (`/data/trustvault.db-wal`, `/data/trustvault.db-shm`, `/data/trustvault.db-journal`) before placing the restored `/data/trustvault.db` and matching `/data/storage` files.
   - Verify permissions (`0600` on `/data/trustvault.db` and stored UUID files; `0700` on `/data/storage`), `PRAGMA integrity_check;`, and presence of both triggers (`AuditLog_prevent_update`, `AuditLog_prevent_delete`).
3. **Post-restore verification**: Restart the service and confirm `GET /api/audit-logs/verify` returns `VERIFIED` and previously uploaded documents open/download without `FILE_INTEGRITY_FAILURE`.

### 11.3 Restart & Redeployment Persistence Checks

After initial deployment and after any Railway restart, volume change, or redeploy:

1. **Account Persistence**: Sign in with a previously registered account (confirm existing `User` rows survived restart).
2. **Document & Checksum Persistence**: View and download a previously uploaded document to confirm `/data/storage/<uuid>.<ext>` survived restart and passes SHA-256 verification.
3. **Audit Integrity**: Run **Audit Logs → Verify Integrity** (`GET /api/audit-logs/verify`) and confirm `status: "VERIFIED"` with prior audit entries intact.
4. **HTTPS & Proxy Headers**: Confirm `Set-Cookie` on login includes `HttpOnly; Path=/; Secure; SameSite=Lax` and responses include `Strict-Transport-Security`.

### 11.4 Railway Deployment-Log Inspection

- Inspect **Railway → Service → Deployments → Build Logs** to confirm `bun install --frozen-lockfile`, `npm run db:generate`, and `npm run build` succeeded without errors.
- Inspect **Deploy / Runtime Logs** on every startup and periodically during operations for:
  - Successful Prisma migration output (`prisma migrate deploy` reporting applied migrations or `No pending migrations to apply`)
  - Startup confirmation: `[TrustVault] Full-stack server running on http://localhost:<PORT>`
  - Startup validation errors (e.g., invalid `TRUST_PROXY`, `CORS_ORIGIN`, or `DATABASE_URL`)
  - Unexpected `[TrustVault Error]` `500` entries or spikes in HTTP `403` (`INVALID_CSRF_TOKEN` / `INVALID_ORIGIN`) and `429` (`RATE_LIMIT_EXCEEDED`) responses
- Restrict Railway project access to authorized operators only, since unhandled `500` logs may include diagnostic error details.

