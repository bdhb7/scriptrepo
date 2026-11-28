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

### Truy cập stack dev từ máy khác

Tạo file `.env` ở thư mục gốc (đã gitignore), ví dụ dùng HTTP qua Tailscale:

```bash
DEV_BIND=100.64.0.10                         # IP mà cổng 5173 lắng nghe
DEV_PUBLIC_BASE_URL=http://100.64.0.10:5173  # đúng URL gõ trên trình duyệt (dùng cho kiểm tra CSRF Origin)
DEV_COOKIE_SECURE=false                        # trình duyệt bỏ cookie Secure khi dùng HTTP không phải localhost
DEV_RAW_BASE_URL=http://100.64.0.10:8001     # raw endpoint mà curl/irm sẽ gọi
```

Rồi chạy `docker compose -f docker-compose.dev.yml up -d --force-recreate app worker frontend raw`.
Khi đó chỉ truy cập được qua đúng URL này, kể cả từ chính máy chủ. HTTP thường gửi cookie phiên
không mã hóa; passkey cần HTTPS và tên miền. Mailpit vẫn chỉ mở trên localhost.

## Database roles

| Role | Quyền |
|---|---|
| `sr_migrator` | Chủ schema, chỉ dùng để chạy Alembic |
| `sr_app` | DML, không DDL; `audit_log` chỉ INSERT/SELECT |
| `sr_raw` | Raw endpoint (service `raw`, cổng 8001): chỉ đọc đúng các cột cần (không đọc được hash mật khẩu, secret TOTP), cập nhật bộ đếm, ghi hàng đợi cảnh báo |

Không role nào là superuser. Xem `deploy/postgres/init/01-roles.sh`.
