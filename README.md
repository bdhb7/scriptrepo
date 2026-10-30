# ScriptRepo

Kho lưu trữ script tự host cho đội IT/sysadmin. Tài liệu đầy đủ (cài đặt production, SMTP,
HTTPS, nâng cấp, backup) sẽ hoàn thiện ở giai đoạn (f).

## Phát triển (chỉ cần Docker)

```bash
# DB + Mailpit
docker compose -f docker-compose.dev.yml up -d db mailpit
# API (http://localhost:8000), worker gửi email, SPA (http://localhost:5173)
docker compose -f docker-compose.dev.yml up app worker frontend

# Tạo admin đầu tiên
docker compose -f docker-compose.dev.yml exec app python -m app.cli create-admin --email admin@example.com

# Test backend (PostgreSQL thật, role ít quyền giống production)
docker compose -f docker-compose.dev.yml run --rm backend-test
# Test frontend
docker compose -f docker-compose.dev.yml run --rm frontend sh -c "corepack enable && pnpm test"
```

Mailpit (xem email dev): http://localhost:8025

## Database roles

| Role | Quyền |
|---|---|
| `sr_migrator` | Chủ schema, chỉ dùng để chạy Alembic |
| `sr_app` | DML, không DDL; `audit_log` chỉ INSERT/SELECT |
| `sr_raw` | Raw endpoint: chỉ đọc + bộ đếm (giai đoạn d) |

Không role nào là superuser. Xem `deploy/postgres/init/01-roles.sh`.
