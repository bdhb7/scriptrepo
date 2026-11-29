# Đối chiếu OWASP ASVS Level 2

> Phiên bản chuẩn: **OWASP ASVS 4.0.3** (mã yêu cầu `Vx.y.z`). Phạm vi: mã nguồn ở commit giai
> đoạn (f) và cấu hình triển khai mặc định (`docker-compose.yml`, `deploy/caddy/Caddyfile`).
> Cập nhật: 2026-11-29.
>
> Đây là bản **tự đánh giá** của nhóm phát triển, dựa trên đọc mã, test tự động và quét
> (Bandit, Semgrep, pip-audit, pnpm audit, gitleaks, Trivy, ZAP baseline). Chưa có kiểm thử
> xâm nhập độc lập.

Ký hiệu: ✅ đáp ứng · ⚠️ đáp ứng một phần / có đánh đổi đã ghi nhận · ❌ chưa đáp ứng ·
➖ không áp dụng. Bảng chỉ liệt kê các yêu cầu L1/L2 liên quan; mục không có trong bảng là ➖.

## Tóm tắt

| Chương | ✅ | ⚠️ | ❌ |
|---|---|---|---|
| V1 Kiến trúc | 9 | 3 | 0 |
| V2 Xác thực | 35 | 3 | 2 |
| V3 Phiên | 15 | 0 | 0 |
| V4 Phân quyền | 8 | 0 | 0 |
| V5 Validation/Encoding | 13 | 0 | 0 |
| V6 Mật mã | 6 | 1 | 1 |
| V7 Lỗi và log | 10 | 2 | 0 |
| V8 Bảo vệ dữ liệu | 7 | 3 | 0 |
| V9 Truyền thông | 4 | 1 | 0 |
| V10 Mã độc | 3 | 0 | 0 |
| V11 Nghiệp vụ | 5 | 0 | 0 |
| V12 File và tài nguyên | 6 | 0 | 0 |
| V13 API | 6 | 1 | 0 |
| V14 Cấu hình | 17 | 2 | 1 |
| **Tổng** | **144** | **16** | **4** |

**Chưa đáp ứng (❌):** đồng hồ đo độ mạnh mật khẩu (2.1.8), nút hiện mật khẩu (2.1.12),
xoay vòng `SECRET_KEY` không gián đoạn (6.4.2), SBOM (14.2.5). Xem
[Việc còn lại](#việc-còn-lại).

## V1 Kiến trúc, thiết kế và mô hình mối đe dọa

| ID | Yêu cầu (rút gọn) | TT | Bằng chứng / ghi chú |
|---|---|---|---|
| 1.1.1 | SDLC an toàn | ✅ | Làm theo giai đoạn, mỗi giai đoạn có test; CI chạy SAST/DAST/SCA (`.github/workflows/ci.yml`). |
| 1.1.2 | Mô hình mối đe dọa | ⚠️ | Rủi ro chính ghi trong `docs/PDR.md` §6 và `SECURITY.md` (phạm vi); chưa có threat model STRIDE đầy đủ. |
| 1.1.3 | Yêu cầu bảo mật trong user story | ✅ | Spec gốc mục 10, PDR. |
| 1.1.4 | Tài liệu ranh giới tin cậy | ✅ | README › Kiến trúc: hai origin, network `db` internal, role DB riêng. |
| 1.1.5 | Phân tích thành phần cấp cao | ✅ | README › Kiến trúc. |
| 1.1.6 | Kiểm soát bảo mật tập trung | ✅ | `app/api/deps.py` (xác thực, sudo, scope token), `app/services/scripts.py:access()` (phân quyền script), `CSRFMiddleware`. |
| 1.1.7 | Checklist cho lập trình viên | ⚠️ | Tài liệu này + quy tắc ruff `S` (bandit). Chưa có hướng dẫn secure coding riêng. |
| 1.2.1 | Tài khoản hệ điều hành riêng, ít quyền | ✅ | Mỗi container một uid non-root (10001 app, 10002 caddy, 70 db), `cap_drop: ALL`. |
| 1.2.2 | Xác thực giữa các thành phần | ✅ | Mỗi service một role DB với mật khẩu riêng (`sr_app`, `sr_raw`, `sr_migrator`). |
| 1.2.3 | Một cơ chế xác thực đã kiểm chứng | ✅ | Phiên server-side + 2FA; API token cho máy. |
| 1.4.1 | Điểm thực thi phân quyền tin cậy | ✅ | Toàn bộ ở backend; frontend chỉ ẩn/hiện. |
| 1.14.x | Cấu hình triển khai tách biệt, tự động, có kiểm tra | ⚠️ | Compose + Dockerfile ghim phiên bản, Trivy config; chưa có ký image/kiểm tra toàn vẹn cấu hình (14.1.5). |

## V2 Xác thực

| ID | Yêu cầu | TT | Bằng chứng / ghi chú |
|---|---|---|---|
| 2.1.1 | Mật khẩu ≥ 12 ký tự | ✅ | `PASSWORD_MIN_LENGTH=12` (không cho đặt thấp hơn), `security/passwords.py:policy_errors`. |
| 2.1.2 | Cho phép ≥ 64, ≤ 128 ký tự | ✅ | Tối đa 128. |
| 2.1.3 | Không cắt ngắn mật khẩu | ✅ | Argon2id băm toàn bộ chuỗi. |
| 2.1.4 | Cho phép mọi ký tự Unicode | ✅ | Không lọc ký tự. |
| 2.1.5 | Người dùng đổi được mật khẩu | ✅ | `POST /api/account/password`. |
| 2.1.6 | Đổi mật khẩu cần mật khẩu hiện tại | ✅ | Cần sudo mode (nhập lại mật khẩu/2FA). |
| 2.1.7 | Chặn mật khẩu đã lộ | ⚠️ | Danh sách mật khẩu phổ biến tích hợp + HIBP k-anonymity **tùy chọn** (`HIBP_ENABLED`, tắt khi offline). |
| 2.1.8 | Đồng hồ đo độ mạnh | ❌ | Chưa có. |
| 2.1.9 | Không có quy tắc thành phần | ✅ | Chỉ kiểm tra độ dài, độ phổ biến, trùng email. |
| 2.1.10 | Không bắt đổi định kỳ | ✅ | |
| 2.1.11 | Cho phép dán, password manager | ✅ | `autocomplete` đúng, không chặn paste. |
| 2.1.12 | Xem mật khẩu đang gõ | ❌ | Chưa có nút hiện mật khẩu. |
| 2.2.1 | Chống tự động hóa | ✅ | Khóa tài khoản 5 lần/15 phút, giới hạn 30 lần/IP, giới hạn quên mật khẩu/OTP/raw; fail2ban/CrowdSec mẫu. Test: `test_auth.py`, `test_raw.py`. |
| 2.2.2 | Hạn chế authenticator yếu | ✅ | OTP email cho phép với user nhưng **cấm với admin**; admin bắt buộc TOTP/passkey. |
| 2.2.3 | Thông báo khi đổi thông tin xác thực | ✅ | Email khi đổi mật khẩu/email, tắt 2FA, tạo token, đăng nhập thiết bị mới (`services/alerts.py`). |
| 2.3.1 | Mật khẩu/mã ban đầu ngẫu nhiên, hết hạn | ✅ | Không có mật khẩu ban đầu: link mời 48 giờ, dùng một lần, lưu hash. |
| 2.3.2 | Đăng ký nhiều authenticator | ✅ | TOTP + nhiều passkey + recovery code. |
| 2.4.1 | Lưu mật khẩu bằng hàm chậm có salt | ✅ | Argon2id (argon2-cffi, tham số mặc định RFC 9106 low-memory), tự rehash khi tham số đổi. |
| 2.4.5 | Thêm pepper/key derivation | ➖ | Argon2id đủ cho L2. |
| 2.5.1 | Không gửi secret khởi tạo dạng rõ có thể dùng lại | ✅ | Token reset/mời chỉ dùng một lần, lưu sha256. |
| 2.5.2 | Không có câu hỏi gợi ý | ✅ | |
| 2.5.3 | Không lộ mật khẩu hiện tại | ✅ | |
| 2.5.4 | Không có tài khoản mặc định | ✅ | Admin đầu tiên tạo bằng CLI. |
| 2.5.5 | Thông báo khi thay đổi/khôi phục | ✅ | Email `password_changed`, `password_reset`. |
| 2.5.6 | Quên mật khẩu an toàn | ✅ | Token 30 phút, dùng một lần, luôn cùng một phản hồi (chống dò email), hủy mọi phiên sau reset. Token nằm trong fragment `#token=` (không gửi lên server/log). Test: `test_password_reset.py`. |
| 2.5.7 | Mất 2FA có quy trình khôi phục | ✅ | Recovery code; admin reset 2FA (có sudo, audit, giữ bất biến "còn ≥ 1 admin có 2FA"). |
| 2.7.1 | OOB không qua PSTN/SMS | ✅ | Chỉ email; không SMS. |
| 2.7.2 | OOB hết hạn sau 10 phút | ✅ | OTP email 5 phút. |
| 2.7.3 | OOB dùng một lần | ✅ | |
| 2.7.4 | Kênh OOB bảo mật | ✅ | Gửi qua SMTP TLS (STARTTLS/SSL). |
| 2.7.6 | Mã OOB ≥ 20 bit entropy, CSPRNG | ✅ | 6 chữ số (~20 bit) + giới hạn 5 lần thử. |
| 2.8.1 | OTP theo thời gian có hạn | ✅ | TOTP 30 s, cửa sổ ±1 bước. |
| 2.8.3 | Thuật toán đã duyệt | ✅ | RFC 6238 HMAC-SHA1 (tương thích ứng dụng), secret 160 bit. |
| 2.8.4 | OTP dùng một lần | ✅ | Chống replay bằng `totp_last_step` (cập nhật nguyên tử). Test: `test_totp.py`, `test_mfa.py`. |
| 2.8.5 | Ghi log khi OTP bị dùng lại | ⚠️ | Replay bị từ chối và tính là lần xác thực thất bại (audit + giới hạn), nhưng chưa có loại sự kiện "replay" riêng. |
| 2.8.6 | Thu hồi thiết bị OTP | ✅ | Tắt/đăng ký lại TOTP, xóa passkey, admin reset. |
| 2.9.1 | Khóa của authenticator mật mã được bảo vệ | ✅ | WebAuthn: khóa riêng nằm trên thiết bị. |
| 2.9.2 | Challenge ≥ 64 bit | ✅ | py_webauthn, challenge ngẫu nhiên, gắn với phiên. |
| 2.10.1 | Không có secret cố định trong mã | ✅ | Mọi secret từ `.env`; gitleaks trên toàn bộ lịch sử. |
| 2.10.2 | Tài khoản dịch vụ không dùng mật khẩu mặc định | ✅ | Compose bắt buộc điền mật khẩu DB (`:?`). |
| 2.10.4 | Secret lưu ngoài mã nguồn | ⚠️ | `.env` quyền 600; chưa tích hợp vault/Docker secrets. |

## V3 Quản lý phiên

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 3.1.1 | Không để session token trong URL | ✅ | Chỉ cookie. |
| 3.2.1 | Token mới khi đăng nhập | ✅ | Session ID mới sau bước 2FA; đổi lại khi đổi vai trò. |
| 3.2.2 | ≥ 64 bit entropy | ✅ | 256 bit (`secrets.token_urlsafe(32)`), DB lưu sha256. |
| 3.2.3 | Lưu token an toàn trên trình duyệt | ✅ | Cookie HttpOnly. |
| 3.2.4 | Tạo token bằng CSPRNG | ✅ | `secrets`. |
| 3.3.1 | Đăng xuất hủy phiên ở server | ✅ | |
| 3.3.2 | Timeout (L2: 30 phút không hoạt động, 12 giờ tuyệt đối) | ✅ | `SESSION_IDLE_MINUTES=30`, `SESSION_ABSOLUTE_HOURS=12`. |
| 3.3.3 | Tùy chọn hủy phiên khác sau đổi mật khẩu | ✅ | Đổi mật khẩu hủy các phiên khác; reset hủy tất cả. |
| 3.3.4 | Xem và đăng xuất phiên đang hoạt động | ✅ | Trang Bảo mật › Phiên đăng nhập. |
| 3.4.1 | Cookie `Secure` | ✅ | |
| 3.4.2 | Cookie `HttpOnly` | ✅ | Cookie phiên. Cookie CSRF cố ý đọc được (double-submit). |
| 3.4.3 | Cookie `SameSite` | ✅ | `Lax`. |
| 3.4.4 | Tiền tố `__Host-` | ✅ | `__Host-sr_session`, `__Host-sr_csrf`. |
| 3.4.5 | Path phù hợp | ✅ | `Path=/`, không `Domain` → không gửi tới raw domain. Test: `test_raw.py`. |
| 3.7.1 | Xác thực lại trước thao tác nhạy cảm | ✅ | Sudo mode 10 phút cho đổi email/mật khẩu, tắt 2FA, tạo token, public, mọi thao tác admin. |

(3.5.x token không trạng thái: API token là chuỗi ngẫu nhiên lưu hash, có scope, hạn tối đa 1 năm,
thu hồi được; không dùng JWT.)

## V4 Phân quyền

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 4.1.1 | Thực thi ở phía server tin cậy | ✅ | |
| 4.1.2 | Thuộc tính phân quyền không sửa được bởi người dùng | ✅ | Vai trò/quyền lấy từ DB theo phiên. |
| 4.1.3 | Đặc quyền tối thiểu | ✅ | Bốn mức manage > edit > view > public; scope token `scripts:read`/`scripts:write`; role DB tách biệt. |
| 4.1.5 | Lỗi thì từ chối | ✅ | Script không có quyền trả 404 (không lộ sự tồn tại). |
| 4.2.1 | Chống IDOR | ✅ | Mọi truy vấn script qua `visible_filter`/`access()`. Test: `test_sharing.py`, `test_scripts.py`. |
| 4.2.2 | Chống CSRF | ✅ | Double-submit có ký gắn phiên + kiểm tra `Origin` + SameSite. |
| 4.3.1 | Giao diện quản trị dùng MFA | ✅ | Admin bắt buộc TOTP/passkey; `ADMIN_ALLOWED_CIDRS` tùy chọn. |
| 4.3.2 | Tắt liệt kê thư mục | ✅ | Caddy `file_server` không bật `browse`. |

## V5 Validation, sanitize, encoding

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 5.1.1 | Chống HTTP parameter pollution | ✅ | FastAPI/pydantic định kiểu từng tham số. |
| 5.1.2 | Chống mass assignment | ✅ | Schema `Strict` (`extra=forbid`) trong `app/schemas.py`. |
| 5.1.3 | Validate theo allowlist | ✅ | Enum ngôn ngữ/visibility/scope, regex slug, giới hạn độ dài. |
| 5.1.4 | Dữ liệu có cấu trúc được kiểm tra kiểu | ✅ | Pydantic; email qua `email-validator`. |
| 5.1.5 | Redirect chỉ tới đích được phép | ✅ | Sau đăng nhập chỉ chuyển tới đường dẫn nội bộ (`LoginPage`). |
| 5.2.1 | Sanitize HTML từ WYSIWYG | ✅ | Mô tả Markdown render bằng react-markdown **không** cho HTML thô, chặn ảnh. |
| 5.2.4 | Không dùng eval | ✅ | Semgrep sạch. |
| 5.2.6 | Chống SSRF | ✅ | Chỉ gọi URL cố định (HIBP) hoặc webhook do admin cấu hình trong `.env` (chỉ https). |
| 5.3.1 | Encode theo ngữ cảnh | ✅ | React escape mặc định; không dùng `dangerouslySetInnerHTML`. |
| 5.3.3 | Chống XSS phản xạ/lưu trữ/DOM | ✅ | + CSP `script-src 'self'`. Script luôn trả `text/plain` + `nosniff` + `sandbox`. |
| 5.3.4 | Truy vấn tham số hóa | ✅ | SQLAlchemy; không ghép chuỗi SQL. |
| 5.3.8 | Chống OS command injection | ✅ | Không gọi shell từ backend. |
| 5.3.x | CSV injection khi xuất audit | ✅ | `_csv_cell` thêm `'` trước ô bắt đầu bằng `= + - @`. |

## V6 Mật mã lưu trữ

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 6.1.1 | Mã hóa dữ liệu nhạy cảm khi lưu | ✅ | Secret TOTP: AES-256-GCM, AAD = user id. |
| 6.2.1 | Module mật mã lỗi thì an toàn | ✅ | `cryptography` (AESGCM) ném lỗi khi sai tag. |
| 6.2.2 | Dùng thư viện đã kiểm chứng | ✅ | `cryptography`, `argon2-cffi`, `hmac`/`secrets`. |
| 6.2.3 | Nonce/IV đúng cách | ✅ | Nonce 96 bit ngẫu nhiên mỗi lần mã hóa. |
| 6.3.1 | Số ngẫu nhiên từ CSPRNG | ✅ | `secrets`. |
| 6.4.1 | Quản lý khóa | ⚠️ | Một khóa gốc `SECRET_KEY`, dẫn xuất khóa theo mục đích bằng HKDF; chưa có KMS/HSM. |
| 6.4.2 | Thay khóa không mất dữ liệu | ❌ | Đổi `SECRET_KEY` làm mất TOTP/recovery code (README › SECRET_KEY có quy trình thủ công). |
| 6.2.5 | Không dùng thuật toán yếu | ✅ | SHA-1 chỉ dùng cho TOTP (RFC 6238) và prefix HIBP, không dùng làm chữ ký. |

## V7 Xử lý lỗi và log

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 7.1.1 | Không log thông tin xác thực | ✅ | `app/logging.py:redact` + che giá trị dạng token; test `test_logging.py`. Kiểm tra thủ công log Caddy/app sau smoke test: không có token/`?t=`. |
| 7.1.2 | Không log dữ liệu nhạy cảm khác | ✅ | Email gửi đi chỉ log loại lỗi; webhook không log URL. |
| 7.1.3 | Log sự kiện bảo mật | ✅ | Audit: đăng nhập (thành công/thất bại), 2FA, mật khẩu, token, script, visibility, share link, quản trị. |
| 7.1.4 | Đủ thông tin điều tra | ✅ | Thời gian UTC, người thực hiện, IP, user agent, kết quả, đối tượng. |
| 7.2.1 | Log mọi quyết định xác thực | ✅ | |
| 7.2.2 | Log lỗi phân quyền | ⚠️ | Raw endpoint đếm và cảnh báo lỗi; 403/404 ở API không ghi audit (có trong access log). |
| 7.3.1 | Chống log injection | ✅ | Log JSON (escape). |
| 7.3.3 | Bảo vệ log khỏi sửa đổi | ✅ | Audit append-only (role `sr_app` chỉ INSERT/SELECT) + chuỗi hash, `verify-audit`. |
| 7.3.4 | Đồng bộ thời gian | ⚠️ | Container dùng đồng hồ máy chủ; cần NTP trên máy chủ (ghi trong checklist triển khai). |
| 7.4.1 | Thông báo lỗi chung | ✅ | `internal_error`, không trả stack trace; lỗi validation không lặp lại giá trị gửi lên. |
| 7.4.2 | Xử lý ngoại lệ nhất quán | ✅ | Handler toàn cục. |
| 7.4.3 | Handler cuối cùng | ✅ | |
| 7.x | Cảnh báo bất thường | ✅ | Email/webhook cho admin: nhiều lần đăng nhập sai, admin mới, tắt 2FA, script public đổi, raw bị gọi bất thường. |

## V8 Bảo vệ dữ liệu

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 8.1.1 | Không cache dữ liệu nhạy cảm ở server | ✅ | Không có cache tầng proxy cho `/api` và `/r`. |
| 8.2.1 | Header chống cache | ✅ | `Cache-Control: no-store` cho `/api` và raw. |
| 8.2.2 | Không lưu dữ liệu nhạy cảm ở browser storage | ✅ | `localStorage` chỉ giữ theme, ngôn ngữ, kiểu hiển thị. |
| 8.2.3 | Xóa dữ liệu phía client khi đăng xuất | ✅ | Xóa toàn bộ cache TanStack Query. |
| 8.3.1 | Dữ liệu nhạy cảm trong body/header, không trong URL | ⚠️ | Share link mang token trong query (`?t=`) theo yêu cầu spec để chạy được bằng `curl` không cần header; giảm thiểu: token ≥ 256 bit, lưu hash, bắt buộc hết hạn, thu hồi được, xóa khỏi mọi log, raw domain `Referrer-Policy: no-referrer`. API token đi qua header `Authorization`. |
| 8.3.2 | Người dùng xóa/xuất dữ liệu của mình | ⚠️ | Xóa script, thu hồi token/phiên/passkey; xóa tài khoản do admin thực hiện. Chưa có xuất dữ liệu cá nhân. |
| 8.3.4 | Phân loại dữ liệu nhạy cảm | ⚠️ | Có trong thiết kế (secret, hash, audit) nhưng chưa có tài liệu phân loại riêng. |
| 8.3.5 | Audit truy cập dữ liệu nhạy cảm | ✅ | Xuất CSV audit cần sudo và được ghi audit. |
| 8.3.6 | Xóa dữ liệu nhạy cảm khỏi bộ nhớ | ➖ | Ngôn ngữ có GC; không áp dụng thực tế. |
| 8.3.7 | Mã hóa thông tin nhạy cảm | ✅ | TOTP mã hóa; token/mã lưu hash; backup mã hóa age/GPG. |
| 8.3.8 | Chính sách lưu giữ | ✅ | Outbox email xóa nội dung sau khi gửi; phiên, token hết hạn được dọn; version cũ chưa từng public được dọn theo `version_retention`. Audit giữ vĩnh viễn (có chủ đích). |

## V9 Truyền thông

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 9.1.1 | TLS cho mọi kết nối client | ✅ | Caddy, HTTP chỉ để chuyển hướng 308; HSTS 1 năm. |
| 9.1.2 | Bộ mã hóa mạnh | ✅ | Mặc định Caddy: TLS 1.2+, AEAD, ưu tiên TLS 1.3. |
| 9.1.3 | Chỉ TLS 1.2/1.3 | ✅ | |
| 9.2.1 | Kết nối ra ngoài dùng TLS được xác thực | ✅ | SMTP STARTTLS/SSL kiểm tra chứng chỉ; webhook và HIBP chỉ https. |
| 9.2.2 | Kết nối nội bộ được mã hóa | ⚠️ | App ↔ PostgreSQL đi qua network Docker internal riêng, không TLS. Chấp nhận được khi DB cùng máy; cần bật TLS nếu tách DB sang máy khác. |

## V10 Mã độc

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 10.2.1 | Không có kết nối/telemetry ẩn | ✅ | Chỉ SMTP, webhook đã cấu hình, HIBP (tùy chọn). |
| 10.3.2 | Toàn vẹn thành phần tải về | ✅ | Lock file có hash (`uv.lock`, `pnpm-lock.yaml`), tag image cụ thể; không tải script từ CDN. |
| 10.3.3 | Chống chiếm subdomain | ✅ | Không phụ thuộc domain bên ngoài. |

(Toàn vẹn script phân phối: version bất biến bằng trigger DB, one-liner ghim version mặc định,
lệnh tải-kiểm-SHA-256-rồi-chạy, duyệt chéo bởi admin khác trước khi public.)

## V11 Logic nghiệp vụ

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 11.1.1 | Luồng theo đúng thứ tự | ✅ | Trạng thái phiên pending_mfa → mfa_setup → active; duyệt public. |
| 11.1.2 | Giới hạn tốc độ thao tác | ✅ | Rate limit đăng nhập, OTP, quên mật khẩu, raw. |
| 11.1.3 | Giới hạn nghiệp vụ | ✅ | Hạn share link tối đa 90 ngày, token 1 năm, script 1 MiB. |
| 11.1.4 | Chống lạm dụng tự động | ✅ | Như 2.2.1; cảnh báo raw bất thường. |
| 11.1.6 | Chống race condition | ✅ | `SELECT … FOR UPDATE`, kiểm tra `base_version` khi sửa, anti-replay TOTP nguyên tử, unique index cho yêu cầu duyệt đang chờ. |

## V12 File và tài nguyên

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 12.1.1 | Giới hạn kích thước | ✅ | Nội dung ≤ 1 MiB; Caddy giới hạn body 4 MB. |
| 12.3.1 | Tên file người dùng không dùng làm đường dẫn | ✅ | Không lưu file trên đĩa; tên file tải về sinh từ slug đã validate. |
| 12.4.1 | File không thực thi được ở server | ✅ | Script chỉ lưu trong DB, không bao giờ chạy ở server. |
| 12.5.1 | Chỉ phục vụ loại file mong muốn | ✅ | Caddy chỉ phục vụ `/srv` (bản build SPA). |
| 12.5.2 | Không phục vụ nội dung người dùng như HTML | ✅ | Raw: `text/plain`, `nosniff`, `CSP: default-src 'none'; sandbox`, domain riêng. |
| 12.6.1 | Chống SSRF qua URL | ✅ | Không nhận URL từ người dùng. |

## V13 API

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 13.1.1 | Cùng encoding cho mọi thành phần | ✅ | UTF-8. |
| 13.1.3 | URL API không lộ thông tin nhạy cảm | ⚠️ | Như 8.3.1 (share token). |
| 13.1.4 | Phân quyền ở URI và tài nguyên | ✅ | |
| 13.2.1 | Chỉ cho phép phương thức HTTP cần thiết | ✅ | Router FastAPI theo phương thức. |
| 13.2.2 | Validate JSON schema | ✅ | Pydantic. |
| 13.2.3 | Chống CSRF cho API dùng cookie | ✅ | Request dùng Bearer token không có cookie phiên thì được miễn CSRF (không thể bị CSRF). |
| 13.2.5 | Kiểm tra Content-Type | ✅ | Body JSON được parse theo schema; raw chỉ GET. |

## V14 Cấu hình

| ID | Yêu cầu | TT | Bằng chứng |
|---|---|---|---|
| 14.1.1 | Build/deploy an toàn, lặp lại được | ✅ | Dockerfile multi-stage, lock file, CI. |
| 14.1.2 | Cờ biên dịch an toàn | ➖ | |
| 14.1.3 | Cấu hình server được harden | ✅ | Non-root, read-only, `cap_drop: ALL`, `no-new-privileges`, pids limit, network internal. |
| 14.1.4 | Triển khai lại tự động được | ✅ | `docker compose up -d --build`. |
| 14.1.5 | Kiểm tra toàn vẹn cấu hình | ⚠️ | Chưa ký image / chưa kiểm tra drift. |
| 14.2.1 | Thành phần được cập nhật | ✅ | Dependabot hằng tuần; CI quét lại hằng tuần. pip-audit, pnpm audit, Trivy sạch ở commit này. |
| 14.2.2 | Gỡ tính năng không cần | ✅ | Tắt OpenAPI/docs ở prod; tắt admin API của Caddy; gỡ `gosu` khỏi image DB; image backend không còn `uv`. |
| 14.2.3 | SRI cho tài nguyên bên ngoài | ➖ | Không dùng CDN. |
| 14.2.4 | Nguồn thành phần tin cậy | ✅ | PyPI, npm, image chính thức. |
| 14.2.5 | SBOM | ❌ | Chưa xuất SBOM (có thể dùng `trivy image --format cyclonedx`). |
| 14.3.2 | Tắt chế độ debug | ✅ | `ENV=prod`, không `--reload`. |
| 14.3.3 | Header không lộ phiên bản | ✅ | Xóa `Server`, `Via`; uvicorn `--no-server-header`; `/healthz` chỉ trả `ok`. |
| 14.4.1 | Content-Type kèm charset | ✅ | |
| 14.4.2 | API trả file có `Content-Disposition` | ✅ | Tải script dạng attachment; raw dạng inline text. |
| 14.4.3 | CSP | ⚠️ | `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` nhưng `style-src 'unsafe-inline'` (CodeMirror và React gắn style inline). |
| 14.4.4 | `X-Content-Type-Options: nosniff` | ✅ | |
| 14.4.5 | HSTS | ✅ | `max-age=31536000`. |
| 14.4.6 | Referrer-Policy | ✅ | `same-origin` (SPA), `no-referrer` (raw). |
| 14.4.7 | Chống nhúng frame | ✅ | `frame-ancestors 'none'` + `X-Frame-Options: DENY`. |
| 14.5.1 | Chỉ chấp nhận phương thức cần thiết | ✅ | |
| 14.5.2 | Không dùng `Origin` làm cơ chế xác thực duy nhất | ✅ | `Origin` chỉ bổ sung cho CSRF token. |
| 14.5.3 | CORS không dùng wildcard | ✅ | Không bật CORS (same-origin). |

## Kiểm chứng tự động

| Công cụ | Kết quả ở commit giai đoạn (f) |
|---|---|
| pytest backend | 267+ test, gồm chống replay TOTP, rate limit, sudo mode, chặn raw chưa duyệt, token hết hạn/thu hồi, không gửi cookie tới raw domain |
| Vitest frontend | 29 test |
| Bandit | 0 lỗi mức Medium/High (3 cảnh báo đã xem xét, đánh dấu `nosec` có lý do) |
| Semgrep | 0 (1 cảnh báo SHA-1 cho HIBP đã xem xét) |
| pip-audit / pnpm audit | 0 lỗ hổng (sau khi nâng dnspython, react-router, vite, vitest, i18next) |
| gitleaks | 0 (test của bộ quét secret được allowlist) |
| Trivy image | 0 HIGH/CRITICAL có bản vá (1 CVE trong Caddy được ghi trong `.trivyignore`) |
| Trivy config | 0 |
| ZAP baseline | 0 FAIL cho cả hai domain; cảnh báo còn lại: `style-src 'unsafe-inline'`, cache static, comment trong bundle |

## Việc còn lại

1. Nút hiện mật khẩu và đồng hồ đo độ mạnh trên các form mật khẩu (2.1.8, 2.1.12).
2. Xoay vòng `SECRET_KEY`: hỗ trợ `SECRET_KEY_PREVIOUS` để giải mã/kiểm tra bằng khóa cũ và
   lệnh mã hóa lại TOTP (6.4.2).
3. Xuất SBOM và ký image trong CI (14.2.5, 14.1.5).
4. Thay `style-src 'unsafe-inline'` bằng nonce (`EditorView.cspNonce`) khi khả thi (14.4.3).
5. Ghi audit cho lỗi phân quyền ở API và sự kiện TOTP replay riêng (7.2.2, 2.8.5).
6. Threat model đầy đủ và kiểm thử xâm nhập độc lập (1.1.2).
