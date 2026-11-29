# ScriptRepo — Product Design & Requirements (PDR)

> Trạng thái: bản nháp · Cập nhật: 2026-11-29 · Nhánh: `main` (sau giai đoạn f)

## 1. Tổng quan

**ScriptRepo** là kho lưu trữ script **tự host** dành cho đội IT/sysadmin: nơi tập trung,
quản lý phiên bản và phân phối các script vận hành (bash, PowerShell, Python…) với mức bảo mật
cao, có thể tải trực tiếp (`curl … | sh`) qua một raw endpoint tách biệt.

### 1.1 Mục tiêu
- Một nguồn sự thật duy nhất cho script nội bộ thay vì rải rác trên wiki, máy cá nhân, chat.
- Bảo mật mặc định: xác thực mạnh (2FA bắt buộc cho admin), phân quyền tối thiểu ở tầng DB,
  audit log không thể sửa.
- Triển khai đơn giản bằng Docker, phù hợp mạng nội bộ / on-prem.

### 1.2 Người dùng
| Vai trò | Mô tả |
|---|---|
| `admin` | Quản lý người dùng, cấu hình hệ thống, xem/xuất audit log. Bắt buộc 2FA mạnh (TOTP/passkey). |
| `user` | Tạo và dùng script (từ giai đoạn c). |
| Máy/CI (gián tiếp) | Tải script qua raw endpoint bằng API token (giai đoạn d). |

### 1.3 Kiến trúc
- **Backend:** Python, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16 (psycopg 3).
- **Worker:** tiến trình riêng gửi email từ bảng outbox.
- **Frontend:** React + TypeScript (Vite, pnpm), i18n vi/en, dark mode.
- **Hạ tầng:** Docker Compose (Caddy làm reverse proxy + HTTPS, container non-root/read-only);
  Mailpit cho môi trường dev.
- **Hai origin:** `PUBLIC_BASE_URL` (SPA + API) và `RAW_BASE_URL` (phục vụ nội dung script thô,
  tách origin để cô lập cookie/phiên).
- **Role DB tối thiểu quyền** (không role nào là superuser):
  - `sr_migrator`: chủ schema, chỉ chạy migration.
  - `sr_app`: chỉ DML; `audit_log` chỉ INSERT/SELECT.
  - `sr_raw`: chỉ đọc + bộ đếm, dùng cho raw endpoint.

## 2. Lộ trình theo giai đoạn

| Giai đoạn | Nội dung | Trạng thái |
|---|---|---|
| (a) | Lõi xác thực, quản lý người dùng, audit log | ✅ Hoàn thành (`aa5fa08`) |
| (b) | 2FA, đặt lại mật khẩu, đổi email, cảnh báo bảo mật | ✅ Hoàn thành (`5dcac46`) |
| (c) | Quản lý script: CRUD, phiên bản bất biến, diff, rollback, tìm kiếm, quét secret | ✅ Hoàn thành |
| (d) | Visibility/chia sẻ, share link, raw endpoint, one-liner, API token, bộ đếm, duyệt public | ✅ Hoàn thành |
| (e) | Hoàn thiện UI + dark mode (theo spec gốc) | ✅ Hoàn thành (`fb3cae1`) |
| (f) | Production: `docker-compose.yml`, tài liệu cài đặt, SMTP, HTTPS, nâng cấp, backup, CI bảo mật | ✅ Hoàn thành |

Nội dung (c), (d), (f) lấy từ các ghi chú trong code và README:
- `backend/app/api/admin.py:261`: chuyển quyền sở hữu script khi xóa user (c).
- `backend/app/services/users.py:144`: thu hồi API token khi vô hiệu hóa user (d).
- `README.md`, `deploy/postgres/init/01-roles.sh`: role `sr_raw` và bộ đếm (d).
- `docker-compose.dev.yml`, `README.md`: compose production và tài liệu vận hành (f).

## 3. Đã hoàn thành

### 3.1 Giai đoạn (a): Lõi xác thực, quản trị người dùng, audit log
- **Phiên đăng nhập phía server:** cookie `__Host-`; có timeout khi không hoạt động (30 phút) và
  timeout tuyệt đối (12 giờ); đổi session ID khi đăng nhập.
- **CSRF:** double-submit có ký, gắn với phiên, kèm kiểm tra `Origin`.
- **Mật khẩu:** Argon2id, tối thiểu 12 ký tự, không được trùng 5 mật khẩu gần nhất.
- **Chống brute-force:** giới hạn số lần đăng nhập theo IP, khóa tài khoản theo email.
- **Sudo mode:** mọi thao tác admin phải xác thực lại (hiệu lực 10 phút).
- **Mời người dùng:** token dùng 1 lần, hạn 48 giờ, đặt trong URL fragment.
- **Admin:** mời, vô hiệu/kích hoạt, đổi role, mở khóa, xóa user; luôn giữ ít nhất 1 admin;
  giới hạn IP truy cập trang admin (`ADMIN_ALLOWED_CIDRS`), xử lý XFF từ proxy tin cậy.
- **Audit log:** chỉ ghi thêm, mỗi bản ghi chứa hash của bản ghi trước (grant + trigger);
  xuất CSV; CLI `verify-audit` để kiểm tra chuỗi hash.
- **Log:** định dạng JSON, che dữ liệu nhạy cảm, không ghi query string.
- **Email:** bảng outbox + worker gửi.
- **CLI:** `create-admin`, `verify-audit`.
- **SPA:** trang đăng nhập, nhận lời mời, quản lý user, hộp thoại xác thực lại.

### 3.2 Giai đoạn (b): 2FA và quản lý tài khoản
- **TOTP:** theo RFC 6238, cho lệch ±1 bước, chặn dùng lại mã. Secret mã hóa AES-256-GCM bằng
  khóa dẫn xuất từ `SECRET_KEY` và gắn với user id.
- **WebAuthn/passkey:** dùng py_webauthn, phát hiện khóa bị sao chép qua sign count.
- **Email OTP:** 6 số, hạn 5 phút, tối đa 5 lần thử; admin không được dùng cách này.
- **Mã khôi phục:** 10 mã dùng 1 lần, lưu dạng hash HMAC.
- **Đăng nhập 2 bước:** phiên tạm `pending_mfa` / `mfa_setup`, cấp session ID mới sau bước 2.
- **2FA bắt buộc:** cho admin, theo từng user, hoặc toàn hệ thống (`enforce_mfa_all`). Luôn còn
  ít nhất 1 admin đang hoạt động có TOTP hoặc passkey.
- **Quên mật khẩu:** link hạn 30 phút; phản hồi giống nhau dù email có tồn tại hay không; đặt lại
  xong thì thu hồi mọi phiên. Có tùy chọn kiểm tra mật khẩu với HIBP (bỏ qua nếu không kết nối được).
- **Đổi email:** cần xác nhận ở địa chỉ mới; gửi link khóa khẩn cấp về địa chỉ cũ.
- **Cảnh báo qua email:** đăng nhập từ thiết bị/IP mới, đổi mật khẩu, gỡ 2FA, dùng mã khôi phục.
  Admin nhận cảnh báo khi có admin mới, gỡ 2FA, tài khoản bị khóa, khóa khẩn cấp.
- **Phiên:** xem danh sách và thu hồi phiên; admin có thể reset 2FA của user.
- **SPA:** bước 2FA khi đăng nhập, trang cài 2FA bắt buộc, trang bảo mật, các trang
  reset/xác nhận/khóa, xác thực lại bằng TOTP/passkey.

### 3.3 Giai đoạn (c): Quản lý script
- **Dữ liệu:** `scripts` (owner `ON DELETE RESTRICT`, xóa mềm), `script_versions` bất biến
  (trigger chặn UPDATE, kể cả role chủ schema), `script_slugs` lưu mọi slug từng dùng: slug cũ vẫn
  trỏ về script và không bao giờ bị script khác chiếm (chống tráo one-liner đã dán).
- **Nội dung:** bash/sh/python → LF, powershell/batch → CRLF, other giữ nguyên; UTF-8, BOM chỉ cho
  PowerShell; SHA-256 tính trên đúng byte phục vụ; tối đa 1 MiB; từ chối ký tự nhị phân.
- **Phiên bản:** sửa nội dung/ngôn ngữ/BOM tạo version mới, metadata thì không; `base_version` chống
  ghi đè; diff unified; rollback = version mới; tải file đúng đuôi kèm `X-Script-SHA256`.
- **Tìm kiếm:** full-text (`simple`, bỏ dấu tiếng Việt phía app) trên tên/slug/tag/mô tả/nội dung +
  trigram cho gõ sai; lọc ngôn ngữ, tag, owner, visibility; sắp xếp liên quan/mới/tên.
- **Quyền:** riêng tư (owner + admin); admin sửa script người khác cần sudo; xóa và chuyển owner
  luôn cần sudo; xóa user còn script phải chỉ định người nhận.
- **Quét secret:** 17 rule kiểu gitleaks, chỉ lưu tên rule + số dòng; cảnh báo khi riêng tư, chặn
  khi public (đã có sẵn cho giai đoạn d).
- **SPA:** danh sách + tìm kiếm/lọc (trạng thái trong URL), chi tiết (SHA-256, CodeMirror chỉ đọc có
  số dòng, Markdown an toàn), editor CodeMirror 6, lịch sử/diff/rollback, chuyển owner.

### 3.4 Giai đoạn (d): Chia sẻ, công khai, raw endpoint, API token
- **Quyền:** manage (owner/admin) > edit (chia sẻ sửa) > view (chia sẻ xem, có lịch sử) > public
  (chỉ thấy phiên bản đã duyệt, không có lịch sử). Người được chia sẻ quyền sửa không đổi được slug,
  không xóa, chuyển owner, chia sẻ lại hay xin công khai.
- **Share link:** token 32 byte, chỉ lưu hash, hết hạn bắt buộc (mặc định 7, tối đa 90 ngày), thu hồi
  được, đếm lượt; trang xem `/l/<slug>#t=` (token ở fragment, gửi trong body).
- **Duyệt công khai:** xin công khai hoặc sửa script đang công khai tạo yêu cầu cho đúng một phiên bản;
  người duyệt là admin khác người yêu cầu và người viết phiên bản (`ALLOW_SELF_APPROVAL`); trong lúc
  chờ, raw vẫn phục vụ bản đã duyệt trước; phiên bản có secret không bao giờ được công khai; chuyển
  về riêng tư không cần duyệt; công tắc `public_scripts_enabled` tắt mọi truy cập công khai.
- **Raw endpoint** (`app.raw`, service riêng, role `sr_raw`): `/r/<slug>`, `@<version>`, `?t=`,
  `Authorization: Bearer`; header theo 10.3; 410 cho script đã xóa/phiên bản đã dọn; rate limit theo IP;
  quá ngưỡng lỗi 401/404/410 thì báo admin và chặn tạm; bộ đếm theo script/phiên bản/ngày.
- **API token:** `sr_` + 32 byte, hash, scope `scripts:read`/`scripts:write`, hạn ≤ 1 năm, dùng cho
  raw và `/api/scripts` (không CSRF khi không có cookie, không bao giờ có sudo), thu hồi khi khóa user
  hoặc khóa khẩn cấp, email cảnh báo khi tạo.
- **One-liner:** ghim phiên bản mặc định, tùy chọn latest kèm cảnh báo; chạy ngay, kiểm SHA-256 rồi
  chạy, tải về rồi chạy, truyền tham số; bash/sh(wget)/python/PowerShell/batch; biến thể Bearer
  dùng `$SR_TOKEN`.
- **Thông báo:** email admin + webhook Slack/Teams/Telegram (URL chỉ từ `.env`, không ghi log) khi có
  yêu cầu duyệt, script công khai thay đổi, truy cập raw bất thường và các cảnh báo cũ.
- **Giữ phiên bản:** cài đặt `version_retention` (mặc định 100); worker dọn phiên bản chưa từng công
  khai, giữ phiên bản hiện tại và phiên bản đang chờ duyệt.
- **SPA:** one-liner đầu trang chi tiết, panel chia sẻ/link/công khai, trang công khai `/public`,
  `/p/<slug>`, trang share link, hàng đợi duyệt có diff, cài đặt hệ thống, quản lý API token.
- **Chưa làm (tùy chọn trong spec):** chữ ký minisign `/r/<slug>@<v>.sig`.

### 3.5 Giai đoạn (e): Hoàn thiện giao diện
- **Audit log** cho admin: lọc theo hành động (cả theo tiền tố như `auth.*`), người thực hiện, kết
  quả, khoảng ngày; phân trang; xem chi tiết metadata; xuất CSV (cần sudo).
- **Phản hồi:** toast "Đã copy"/"Đã lưu" dùng chung; hộp thoại xác nhận riêng thay `confirm()`/`prompt()`
  (xóa user còn script: chọn người nhận ngay trong hộp thoại).
- **Danh sách script:** dạng thẻ hoặc bảng (nhớ lựa chọn), thanh tìm kiếm + bộ lọc dính trên cùng,
  phím `/` để tìm, Enter mở khi chỉ có 1 kết quả, skeleton khi tải, nút xóa bộ lọc.
- **Responsive:** header dính, menu thu gọn trên điện thoại, bảng người dùng thành thẻ, hộp thoại
  dạng bottom sheet trên màn hình nhỏ.
- **Dark mode:** nút xoay vòng Sáng/Tối/Hệ thống (nhớ lựa chọn, áp dụng trước khi vẽ trang).
- **Khác:** trang 404, error boundary, tiêu đề tab theo trang, skip link, favicon, quay lại đúng
  trang sau khi đăng nhập (chỉ đường dẫn nội bộ), nút có viền focus cho bàn phím.

### 3.6 Giai đoạn (f): Production
- **`docker-compose.yml`:** Caddy (HTTPS tự động: ACME / CA nội bộ / chứng chỉ riêng; HSTS, CSP,
  giới hạn body, SPA tĩnh, `security.txt`), `app`, `raw`, `worker`, `migrate` (chạy một lần bằng
  role chủ schema), `db` (image tự build, đã vá, bỏ `gosu`), `backup` (profile `tools`).
- **Harden:** mọi container non-root, `read_only`, `cap_drop: ALL`, `no-new-privileges`, pids
  limit, log xoay vòng; network `db` internal; mỗi service chỉ nhận secret cần thiết; compose từ
  chối khởi động nếu thiếu secret.
- **Log:** access log Caddy dạng JSON, thay query string bằng `?[REDACTED]`, xóa `Referer`,
  `Cookie`, `Authorization`, `Set-Cookie`; uvicorn tắt access log (app tự log đường dẫn).
- **Backup:** `pg_dump` mã hóa trong pipe bằng age/GPG, file `.sha256`, xoay vòng ngày/tuần/tháng;
  `restore.sh` khôi phục vào DB tạm (mặc định) hoặc thay production (`--replace`), rồi `verify-audit`.
- **Chống dò quét:** filter fail2ban (đã thử bằng `fail2ban-regex` trên log thật) + compose
  sidecar; ví dụ CrowdSec.
- **CI (GitHub Actions):** pytest + ruff, Vitest + build, Bandit, Semgrep, pip-audit, pnpm audit,
  gitleaks (toàn bộ lịch sử), Trivy (image + config), ZAP baseline trên stack production thật.
  Dependabot cho uv, npm, Docker, compose, Actions.
- **Tài liệu:** README (cài đặt, HTTPS, SMTP Gmail/M365/Zimbra, SPF/DKIM/DMARC, nâng cấp,
  backup/restore, SECRET_KEY, HIBP offline, fail2ban/CrowdSec), `.env.example` có chú thích,
  `SECURITY.md`, `docs/ASVS-L2.md`.
- **Sửa trong lúc làm:** nâng dnspython, react-router, vite, vitest, i18next (lỗ hổng đã công bố);
  nâng base image; sửa cú pháp SQLAlchemy 2.1 đã lỗi thời (`ARRAY.any()`, toán tử tùy chỉnh)
  trong tìm kiếm; stack dev đổi tên project thành `scriptrepo-dev`.

### 3.7 Chất lượng
- **Test backend:** 267 test pytest (raw endpoint chạy bằng đúng role `sr_raw`) chạy trên PostgreSQL thật, dùng role ít quyền giống
  production (auth, mfa, webauthn, audit, invite, reset…).
- **Test frontend:** 29 test Vitest, gồm test component bằng Testing Library (toast copy, hộp xác nhận, one-liner, theme, danh sách script).
- **Smoke test production:** stack `docker-compose.yml` thật với TLS nội bộ: đăng nhập + TOTP,
  raw qua Bearer/share link, header raw, giới hạn body (413), log không chứa token, backup →
  restore → `verify-audit` OK.
- **Quét bảo mật:** Bandit, Semgrep, pip-audit, pnpm audit, gitleaks, Trivy: sạch; ZAP: 0 FAIL.
- **Migration:** `0001_auth_core` … `0004_sharing_raw`.

## 4. Yêu cầu cho các giai đoạn đã lên lịch

### 4.1 Giai đoạn (c): Quản lý script (đã xong, xem 3.3)
**Yêu cầu chức năng ban đầu:**
- CRUD script: tên, slug, mô tả, ngôn ngữ/shell, tag, nội dung.
- **Phiên bản bất biến:** mỗi lần sửa tạo version mới; xem diff giữa các version; khôi phục version cũ.
- **Sở hữu và chia sẻ:** mỗi script có owner. Khi xóa user, admin bắt buộc phải chuyển script
  cho người khác (đã có chỗ chờ sẵn trong `admin.py`). Phạm vi hiển thị: riêng tư / nội bộ.
- **Tìm kiếm:** full-text và fuzzy theo tên, tag, nội dung (extension `pg_trgm` đã được bật).
- **Hiển thị:** tô màu cú pháp; hiển thị checksum SHA-256 của từng version.
- **Audit:** ghi lại mọi thao tác tạo, sửa, xóa, đổi owner.

**Yêu cầu phi chức năng:** giới hạn kích thước script; chỉ nhận text UTF-8; không bao giờ chạy
script trên server.

### 4.2 Giai đoạn (d): Raw endpoint và API token
- Phục vụ nội dung thô tại `RAW_BASE_URL`, tách origin, kết nối DB bằng role `sr_raw` (chỉ đọc +
  bộ đếm).
- URL ổn định theo version (`/s/<slug>/v/<n>`) và theo `latest`.
- **API token** cá nhân: có scope, hạn dùng, chỉ lưu hash; thu hồi khi vô hiệu hóa user (đã có
  chỗ chờ sẵn trong `users.py`).
- Bộ đếm lượt tải theo script/version; có thể kèm rate limit riêng cho raw.
- Header an toàn: `Content-Type: text/plain`, `X-Content-Type-Options: nosniff`,
  `Content-Disposition`, CSP chặn mọi thứ.

### 4.3 Giai đoạn (e): Hoàn thiện UI + dark mode
Theo spec gốc: giao diện đơn giản, responsive; Light/Dark/System nhớ lựa chọn; bảng/thẻ có thanh
tìm kiếm; badge ngôn ngữ/visibility; trang chi tiết với one-liner ở trên cùng; vi/en (mặc định vi).
Các ý ở mục 5 là ứng viên cho sau (f).

### 4.4 Giai đoạn (f): Production (đã xong, xem 3.6)
- Thêm `docker-compose.yml` production: image backend multi-stage, frontend build tĩnh,
  reverse proxy.
- Viết tài liệu cài đặt, cấu hình SMTP, HTTPS (TLS, HSTS), quy trình nâng cấp (migration).
- Hướng dẫn backup/restore DB, kèm cách kiểm tra audit chain sau khi khôi phục.

## 5. Gợi ý hướng phát triển

### 5.1 Ứng viên cho giai đoạn (e)
1. **Ký số và xác minh script:** ký bằng minisign/Sigstore hoặc SSH key; tạo sẵn đoạn lệnh
   `curl | verify | sh` để người dùng tin được nội dung tải về.
2. **Quy trình review/phê duyệt:** version mới phải được reviewer duyệt trước khi trở thành
   `latest`; có thể yêu cầu 2 người duyệt cho script nhạy cảm.
3. **Nhóm/team và RBAC chi tiết:** quyền đọc/ghi/duyệt theo nhóm, thay cho mô hình chỉ có
   admin/user.
4. **SSO:** OIDC/SAML (Keycloak, Entra ID, Google Workspace) và đồng bộ nhóm; LDAP cho môi trường
   on-prem.

### 5.2 Bảo mật nội dung
- Quét secret trong script (mẫu kiểu gitleaks) khi lưu; cảnh báo hoặc chặn.
- Lint tĩnh: ShellCheck, PSScriptAnalyzer, ruff; hiển thị kết quả cạnh từng version.
- Gắn nhãn mức rủi ro (cần root, có thao tác xóa, gọi mạng…).

### 5.3 Trải nghiệm người dùng
- Template/biến tham số cho script, form điền tham số trên giao diện.
- Ghi chú dạng Markdown, ví dụ sử dụng, link liên quan.
- Đánh dấu yêu thích, bộ sưu tập, script "đã ghim" cho team.
- Trình soạn thảo có tô màu cú pháp (CodeMirror/Monaco).

### 5.4 Tích hợp
- CLI client (`sr get`, `sr push`, `sr search`) dùng API token.
- Webhook hoặc thông báo Slack/Teams khi script được cập nhật/duyệt.
- Đồng bộ hai chiều với Git repo (import/export, mirror).
- Thống kê sử dụng: script hay dùng, script lâu không ai tải (gợi ý dọn dẹp).

### 5.5 Vận hành
- Endpoint metrics Prometheus và health/readiness.
- Xuất audit log ra SIEM (syslog/webhook).
- Chính sách lưu trữ: giữ audit log bao lâu, dọn outbox/rate limit cũ.
- Tự động hóa backup kèm kiểm tra khôi phục định kỳ.

## 6. Rủi ro và câu hỏi mở
- **Nhóm/RBAC** (mục 5.1) chưa nằm trong lộ trình; nếu cần, nên quyết trước giai đoạn (d) vì ảnh
  hưởng tới model chia sẻ script.
- **Raw endpoint và thực thi qua pipe:** `curl | sh` có rủi ro chuỗi cung ứng. Nên ưu tiên ký số
  hoặc checksum.
- **`SECRET_KEY`:** khóa này dẫn xuất ra khóa mã hóa TOTP, nên đổi khóa sẽ làm hỏng TOTP và
  recovery code đã đăng ký. README có quy trình thủ công (dựa vào passkey + reset 2FA); xoay khóa
  không gián đoạn (`SECRET_KEY_PREVIOUS`) vẫn chưa làm.
- **HIBP:** mặc định tắt và bỏ qua nếu không kết nối được; đã ghi trong README cho môi trường
  không có internet.
- **ASVS L2:** các mục chưa đạt và một phần được liệt kê trong `docs/ASVS-L2.md` (nút hiện mật
  khẩu, đồng hồ đo độ mạnh, SBOM, `style-src 'unsafe-inline'`…).
- **Ký script (minisign, `.sig`)**: tùy chọn trong spec, chưa làm.
