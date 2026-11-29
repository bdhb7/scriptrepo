# ScriptRepo

Kho lưu trữ script tự host cho đội IT/sysadmin: quản lý Bash, PowerShell, Python… có phiên bản
bất biến, quyền truy cập, quy trình duyệt public, và lệnh one-liner chạy ngay
(`curl -fsSL … | bash`, `irm … | iex`) kèm kiểm tra SHA-256.

- [Hướng dẫn sử dụng](#hướng-dẫn-sử-dụng) (đăng nhập, 2FA, script, one-liner, chia sẻ, admin)
- [Kiến trúc](#kiến-trúc)
- [Cài đặt production](#cài-đặt-production)
- [Tên miền và HTTPS](#tên-miền-và-https)
- [Cấu hình SMTP](#cấu-hình-smtp) · [SPF/DKIM/DMARC](#email-không-vào-spam-spf-dkim-dmarc)
- [Nâng cấp phiên bản](#nâng-cấp-phiên-bản)
- [Backup và restore](#backup-và-restore)
- [Bảo mật vận hành](#bảo-mật-vận-hành) (SECRET_KEY, HIBP offline, fail2ban/CrowdSec, log)
- [Phát triển](#phát-triển) · [CI](#ci)

Báo lỗ hổng bảo mật: xem [SECURITY.md](SECURITY.md). Đối chiếu OWASP ASVS L2:
[docs/ASVS-L2.md](docs/ASVS-L2.md).

## Kiến trúc

```
                Internet / LAN
                      │ 80, 443 (TCP + UDP/HTTP3)
               ┌──────┴──────┐
               │    caddy    │  HTTPS tự động, HSTS, CSP, giới hạn body, SPA tĩnh,
               │ (non-root)  │  access log JSON (đã xóa query string)
               └──┬───────┬──┘
   SR_DOMAIN      │       │      SR_RAW_DOMAIN
   /api, /healthz │       │      /r/<slug>[@version]
            ┌─────┴──┐ ┌──┴─────┐
            │  app   │ │  raw   │  raw: domain riêng, không đọc/không đặt cookie,
            │ sr_app │ │ sr_raw │  role DB chỉ đọc đúng các cột cần
            └───┬────┘ └───┬────┘
   network `db` │  (internal: không ra Internet, không mở cổng)
     ┌──────────┼──────────┬──────────────┐
 ┌───┴────┐ ┌───┴────┐ ┌───┴─────┐  ┌─────┴─────┐
 │   db   │ │ worker │ │ migrate │  │  backup   │
 │ PG 16  │ │ email, │ │ Alembic │  │ pg_dump + │
 │ uid 70 │ │webhook │ │(1 lần)  │  │ age/GPG   │
 └────────┘ └────────┘ └─────────┘  └───────────┘
```

- Mọi container chạy **non-root**, `read_only: true`, `cap_drop: [ALL]`,
  `no-new-privileges`, giới hạn số tiến trình, log Docker xoay vòng.
- PostgreSQL chỉ nằm trong network `db` (internal). Chỉ Caddy mở cổng ra ngoài.
- Mỗi service chỉ nhận đúng secret nó cần: mật khẩu `sr_migrator` chỉ có ở `migrate` và
  `backup`; `raw` không có mật khẩu SMTP; Caddy không có secret nào.

## Cài đặt production

Hướng dẫn dưới đây dành cho máy chủ có **IP public và tên miền**, chứng chỉ Let's Encrypt
tự động (`SR_TLS_MODE=acme`). Máy chỉ có IP private: xem bảng các chế độ ở mục
[Tên miền và HTTPS](#tên-miền-và-https) (`internal` hoặc `files`); các bước khác giống hệt.

### 1. Chuẩn bị máy chủ

- Linux có Docker Engine 24+ và Docker Compose v2.24+ (không cần cài Python/Node).
- Cổng **80 và 443 trống**, không có nginx/Apache/Harbor… chiếm:
  `sudo ss -ltnp | grep -E ':(80|443)\b'` phải không in gì.
- Mở firewall (security group của nhà cung cấp cloud **và** firewall trên máy): TCP 80
  (Let's Encrypt xác thực qua cổng này, và chuyển http → https), TCP 443, UDP 443 (HTTP/3,
  tùy chọn).
- Lưu ý: cổng do Docker publish **đi vòng qua ufw** (`ufw deny` không chặn được). Muốn giới
  hạn nguồn truy cập, dùng firewall của cloud hoặc chain `DOCKER-USER`.
- Một tài khoản SMTP. Hầu hết nhà cung cấp cloud chặn cổng 25 đi ra: dùng 587 (starttls)
  hoặc 465 (ssl).

### 2. DNS

Tạo bản ghi A (và AAAA nếu có IPv6) cho **hai** tên miền, cùng trỏ về IP public của máy:

```
scripts.example.com       A   203.0.113.10
raw.scripts.example.com   A   203.0.113.10
```

Kiểm tra trước khi chạy (phải ra đúng IP):

```bash
dig +short scripts.example.com
dig +short raw.scripts.example.com
```

Dùng Cloudflare: để **DNS only** (mây xám). Bật proxy (mây cam) thì Caddy không lấy được
chứng chỉ theo cách này và không thấy IP thật của client. Nếu tên miền có bản ghi CAA, nó phải
cho phép `letsencrypt.org`.

### 3. Cài đặt

```bash
git clone <repo> scriptrepo && cd scriptrepo
cp .env.example .env && chmod 600 .env

# 5 giá trị ngẫu nhiên cho SECRET_KEY, POSTGRES_PASSWORD, MIGRATOR_DB_PASSWORD,
# APP_DB_PASSWORD, RAW_DB_PASSWORD
for i in 1 2 3 4 5; do openssl rand -hex 32; done

nano .env
```

Các dòng cần điền (mọi dòng `REQUIRED` trong `.env.example`; các biến khác có mặc định an toàn):

```ini
SR_DOMAIN=scripts.example.com
SR_RAW_DOMAIN=raw.scripts.example.com
SR_TLS_MODE=acme
ACME_EMAIL=admin@example.com              # nhận cảnh báo chứng chỉ sắp hết hạn
SECURITY_CONTACT=mailto:security@example.com
SECURITY_TXT_EXPIRES=2027-06-30T00:00:00Z

SECRET_KEY=<giá trị 1>
POSTGRES_PASSWORD=<giá trị 2>
MIGRATOR_DB_PASSWORD=<giá trị 3>
APP_DB_PASSWORD=<giá trị 4>
RAW_DB_PASSWORD=<giá trị 5>

SMTP_HOST=smtp.gmail.com                  # ví dụ khác: mục Cấu hình SMTP
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USER=no-reply@example.com
SMTP_PASSWORD=<app password>
SMTP_FROM=ScriptRepo <no-reply@example.com>
```

Khởi động:

```bash
docker compose up -d --build
docker compose ps                 # app, raw, db: healthy; migrate: Exited (0)
docker compose logs -f caddy      # lỗi lấy chứng chỉ (nếu có) hiện ở đây, thường xong < 1 phút

# Tạo admin đầu tiên (hỏi mật khẩu; lần đăng nhập đầu sẽ bắt bật TOTP hoặc passkey)
docker compose exec app python -m app.cli create-admin --email admin@example.com
```

### 4. Kiểm tra

```bash
curl -I http://scripts.example.com                         # 308 → https
curl -I https://scripts.example.com                        # 200, có strict-transport-security
curl https://scripts.example.com/.well-known/security.txt
curl -i https://raw.scripts.example.com/r/khong-ton-tai    # 404
```

Mở `https://<SR_DOMAIN>`, đăng nhập, bật 2FA, rồi vào **Quản trị → Cài đặt** để gửi email thử.

Caddy không lấy được chứng chỉ: thường do DNS chưa trỏ đúng, cổng 80 bị chặn từ Internet,
hoặc bản ghi CAA. Sửa nguyên nhân rồi `docker compose restart caddy`; đừng khởi động lại liên
tục vì Let's Encrypt giới hạn số lần thử.

### 5. Ngay sau khi cài

1. Cất `.env` (nhất là `SECRET_KEY`) vào password manager, ngoài máy chủ.
2. SPF/DKIM/DMARC cho tên miền gửi mail: [Email không vào spam](#email-không-vào-spam-spf-dkim-dmarc).
3. Tạo khóa backup và đặt lịch chạy: [Backup và restore](#backup-và-restore).
4. Admin chỉ truy cập từ mạng cố định/VPN: đặt `ADMIN_ALLOWED_CIDRS`
   ([Giới hạn admin theo mạng](#giới-hạn-admin-theo-mạng)).
5. Bật [fail2ban](#fail2ban) hoặc [CrowdSec](#crowdsec).
6. Đặt nhắc gia hạn `SECURITY_TXT_EXPIRES`, rồi đi hết
   [Danh sách kiểm tra khi triển khai](#danh-sách-kiểm-tra-khi-triển-khai).

Nâng cấp về sau: [Nâng cấp phiên bản](#nâng-cấp-phiên-bản).

Những thứ cần cất giữ an toàn ngoài máy chủ: file `.env` (đặc biệt `SECRET_KEY`), khóa giải mã
backup, và (nếu dùng `SR_TLS_MODE=internal`) volume `caddy-data` chứa CA nội bộ.

> Trên máy phát triển, stack dev (`docker-compose.dev.yml`) dùng tên project
> `scriptrepo-dev` nên không đụng tới stack production (project `scriptrepo`).

## Tên miền và HTTPS

Caddy lo toàn bộ TLS. Chọn chế độ bằng `SR_TLS_MODE` trong `.env`:

| Chế độ | Khi nào dùng | Cần gì |
|---|---|---|
| `acme` (mặc định) | Máy chủ có IP public | DNS A/AAAA của **cả hai** tên miền trỏ về máy; cổng 80 và 443 mở từ Internet. Chứng chỉ Let's Encrypt/ZeroSSL tự cấp và tự gia hạn. |
| `internal` | Chỉ dùng trong LAN | Caddy tự làm CA. Phải cài root CA lên máy client (xem dưới), nếu không `curl`/`irm` sẽ từ chối. |
| `files` | Có chứng chỉ công ty | Đặt `cert.pem` (kèm chain) và `key.pem` vào `SR_TLS_CERT_DIR` (mặc định `deploy/caddy/certs/`). Chứng chỉ phải có cả hai tên miền (SAN). |

Lấy và cài root CA của chế độ `internal`:

```bash
docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt > scriptrepo-ca.crt
# Debian/Ubuntu
sudo cp scriptrepo-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates
# Windows (PowerShell admin)
Import-Certificate -FilePath scriptrepo-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
```

Ghi chú:

- **Tại sao cần hai tên miền?** Raw endpoint phục vụ nội dung do người dùng viết. Đặt ở origin
  riêng thì cookie phiên (`__Host-`, không có `Domain`) không bao giờ được gửi tới đó, và một
  script không thể bị trình duyệt hiểu thành trang của ứng dụng.
- **HSTS** được bật với `max-age=31536000` (1 năm) cho cả hai tên miền. Chỉ thêm
  `includeSubDomains` trong `deploy/caddy/Caddyfile` khi mọi subdomain của domain cha đều đã
  có HTTPS.
- Bên trong container, Caddy nghe cổng 8080/8443 (không cần quyền root); Compose ánh xạ ra
  80/443. **Hãy giữ 443:** `PUBLIC_BASE_URL`/`RAW_BASE_URL` được ghép là
  `https://<tên miền>` không kèm cổng, nên nếu đổi `SR_HTTPS_PORT` thì kiểm tra Origin (CSRF)
  từ chối đăng nhập và URL trong one-liner thiếu số cổng. Let's Encrypt (HTTP-01) cũng luôn
  gọi cổng 80. Chỉ đổi các cổng này khi một reverse proxy khác đứng trước và chuyển tiếp
  443 → cổng đó.
- Luôn truy cập bằng tên miền, không bằng IP: chứng chỉ, kiểm tra Origin và passkey đều gắn
  với tên miền.
- **Đứng sau một reverse proxy/CDN khác:** thêm `trusted_proxies static <CIDR>` vào khối
  `servers` của Caddyfile để log và rate limit thấy IP thật.
- Giới hạn kích thước request: 4 MB cho `/api` (script tối đa 1 MiB), 1 KB cho phần còn lại.
- `/.well-known/security.txt` có trên cả hai tên miền, lấy từ `SECURITY_CONTACT` và
  `SECURITY_TXT_EXPIRES`. **Gia hạn `SECURITY_TXT_EXPIRES` trước khi hết hạn** (tối đa 1 năm),
  rồi chạy `docker compose up -d caddy`.

## Cấu hình SMTP

Ứng dụng gửi email mời, đặt lại mật khẩu, mã OTP và cảnh báo bảo mật qua hàng đợi (worker
gửi, tự thử lại). Cấu hình trong `.env`, sau đó chạy `docker compose up -d` và gửi thử ở
**Quản trị → Cài đặt**.

**Gmail / Google Workspace**

```bash
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USER=it-bot@your-domain.com
SMTP_PASSWORD=abcdefghijklmnop          # App Password 16 ký tự, không phải mật khẩu đăng nhập
SMTP_FROM=ScriptRepo <it-bot@your-domain.com>
```

App Password cần bật Xác minh 2 bước cho tài khoản (Google Account → Security → App
passwords). Workspace có thể dùng SMTP relay (`smtp-relay.gmail.com`, xác thực theo IP)
thay vì App Password.

**Microsoft 365 / Exchange Online**

```bash
SMTP_HOST=smtp.office365.com
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USER=scriptrepo@your-domain.com
SMTP_PASSWORD=...
SMTP_FROM=ScriptRepo <scriptrepo@your-domain.com>
```

Phải bật **Authenticated SMTP** cho đúng mailbox đó (Microsoft 365 admin center → Users →
Mail → Manage email apps), và tenant không được chặn SMTP AUTH bằng Security Defaults hay
Conditional Access. `SMTP_FROM` phải là chính mailbox đó (hoặc địa chỉ có quyền Send As).
Nếu tenant đã tắt hẳn Basic Auth cho SMTP, dùng một connector relay theo IP
(`<tenant>.mail.protection.outlook.com`, cổng 25, `starttls`, không user/password).

**Zimbra**

```bash
SMTP_HOST=mail.your-domain.com
SMTP_PORT=587                           # hoặc 465 với SMTP_SECURITY=ssl
SMTP_SECURITY=starttls
SMTP_USER=scriptrepo@your-domain.com
SMTP_PASSWORD=...
SMTP_FROM=ScriptRepo <scriptrepo@your-domain.com>
```

Kiểm tra chứng chỉ của máy chủ Zimbra là hợp lệ (ứng dụng xác thực TLS, không bỏ qua lỗi
chứng chỉ). `SMTP_SECURITY=none` chỉ dùng cho relay nội bộ trên cùng máy/mạng tin cậy.

Lỗi gửi được ghi vào log của `worker` (chỉ loại lỗi, không có nội dung thư hay mật khẩu):
`docker compose logs worker`.

### Email không vào spam: SPF, DKIM, DMARC

Cấu hình ở DNS của **domain trong `SMTP_FROM`** (ví dụ `your-domain.com`):

| Bản ghi | Ví dụ | Ghi chú |
|---|---|---|
| SPF (TXT `@`) | `v=spf1 include:_spf.google.com ~all` | Microsoft 365: `include:spf.protection.outlook.com`; Zimbra/máy chủ riêng: `ip4:<IP máy gửi>` hoặc `mx`. Chỉ được có **một** bản ghi SPF; gộp các `include` vào một dòng. |
| DKIM (TXT `<selector>._domainkey`) | khóa công khai do nhà cung cấp sinh | Google Admin → Gmail → Authenticate email; Microsoft 365 Defender → Email authentication → DKIM (2 CNAME `selector1`/`selector2`); Zimbra: `/opt/zimbra/libexec/zmdkimkeyutil -a -d your-domain.com`. |
| DMARC (TXT `_dmarc`) | `v=DMARC1; p=none; rua=mailto:dmarc@your-domain.com` | Bắt đầu bằng `p=none` để theo dõi báo cáo, sau vài tuần chuyển `p=quarantine` rồi `p=reject`. |

Kiểm tra: gửi email thử tới một hộp Gmail → "Show original" phải thấy `SPF: PASS`,
`DKIM: PASS`, `DMARC: PASS`.

## Nâng cấp phiên bản

Migration chỉ chạy tiến (không có downgrade tự động), nên **luôn backup trước**.

```bash
cd scriptrepo
docker compose --profile tools run --rm backup     # 1. backup mã hóa
git fetch --tags && git checkout <phiên bản mới>   # 2. lấy code mới; đọc ghi chú phát hành
diff .env.example .env                             # 3. biến mới? thêm vào .env
docker compose build --pull                        # 4. build lại, lấy bản vá mới nhất của base image
docker compose up -d                               # 5. migrate chạy trước, app/raw/worker chờ nó xong
docker compose ps && docker compose logs migrate   # 6. kiểm tra
docker compose exec app python -m app.cli verify-audit
```

Nếu `migrate` lỗi, app/raw/worker không khởi động phiên bản mới; xem
`docker compose logs migrate`. Muốn quay lại: `git checkout <phiên bản cũ>`, restore backup
vừa tạo (mục dưới, `--replace`), rồi `docker compose up -d --build`.

Nâng cấp PostgreSQL bản vá (16.x → 16.y) chỉ cần đổi tag trong `deploy/postgres/Dockerfile`.
Nâng major (16 → 17) cần dump/restore: backup, đổi image, xóa volume `db-data`, khởi động
(init tạo lại role), restore.

## Backup và restore

`docker compose --profile tools run --rm backup` chạy `pg_dump` (định dạng custom) và
**mã hóa ngay trong pipe** bằng age hoặc GPG: bản rõ không bao giờ được ghi xuống đĩa. Kết quả
nằm trong `./backups/` (`BACKUP_DIR`), kèm file `.sha256`.

### Chuẩn bị khóa (một lần, trên máy của bạn, không phải máy chủ)

age (khuyên dùng):

```bash
docker run --rm -v "$PWD:/k" --user "$(id -u)" scriptrepo-backup:local age-keygen -o /k/scriptrepo-backup.key
# In ra "Public key: age1...". Cất scriptrepo-backup.key vào password manager/két, KHÔNG để trên máy chủ.
```

Đặt khóa công khai vào `.env`: `BACKUP_AGE_RECIPIENTS=age1...` (có thể nhiều khóa, cách nhau
bằng dấu cách, ví dụ một khóa cho mỗi người giữ backup). Image `scriptrepo-backup` được tạo
khi chạy `docker compose --profile tools build backup`.

GPG: xuất khóa công khai `gpg --export --armor backup@example.com > deploy/backup/keys/backup.asc`
và đặt `BACKUP_GPG_RECIPIENT=backup@example.com`.

Đặt `BACKUP_UID`/`BACKUP_GID` bằng `id -u`/`id -g` của người dùng sở hữu thư mục backup.

### Chạy định kỳ

```bash
# crontab -e (người dùng có quyền docker): 02:15 hằng ngày
15 2 * * * cd /opt/scriptrepo && docker compose --profile tools run --rm backup >> backups/backup.log 2>&1
```

Xoay vòng kiểu ông-cha-con: giữ bản mới nhất của mỗi ngày trong `BACKUP_KEEP_DAILY` (7) ngày
gần nhất, mỗi tuần trong `BACKUP_KEEP_WEEKLY` (4) tuần, mỗi tháng trong `BACKUP_KEEP_MONTHLY`
(6) tháng; bản cũ hơn bị xóa. Hãy đồng bộ `backups/` sang nơi khác (NAS, object storage,
rclone…): file đã mã hóa nên có thể để ở nơi không tin cậy hoàn toàn.

Ngoài database, cần backup riêng: `.env`, và volume `caddy-data` nếu dùng CA nội bộ
(`docker run --rm -v scriptrepo_caddy-data:/d -v "$PWD:/o" alpine tar czf /o/caddy-data.tgz -C /d .`).

### Kiểm tra restore (nên làm hằng tháng)

Restore vào một database tạm `scriptrepo_restore_test`, không đụng dữ liệu đang chạy:

```bash
docker compose --profile tools run --rm \
  -v /đường/dẫn/scriptrepo-backup.key:/restore/identity.txt:ro \
  backup restore.sh /backups/scriptrepo-20250101T021500Z.dump.age
# In số user/script/version/audit đã khôi phục. Sau đó kiểm tra chuỗi hash của audit log:
docker compose run --rm --no-deps \
  -e DATABASE_URL="postgresql+psycopg://sr_app:$(grep ^APP_DB_PASSWORD= .env | cut -d= -f2)@db:5432/scriptrepo_restore_test" \
  app python -m app.cli verify-audit                # phải in "audit log OK"
```

Với GPG, mount khóa bí mật (`gpg --export-secret-keys --armor`) vào `/restore/private.asc`.
Dọn dẹp: `docker compose exec db psql -U postgres -c 'DROP DATABASE scriptrepo_restore_test'`.

### Khôi phục thật

```bash
docker compose stop app raw worker caddy
docker compose --profile tools run --rm -v /đường/dẫn/key:/restore/identity.txt:ro \
  backup restore.sh /backups/<file>.dump.age scriptrepo --replace
docker compose up -d
docker compose exec app python -m app.cli verify-audit
```

Restore vào máy chủ mới: cài như mục Cài đặt với **cùng `.env`** (cùng `SECRET_KEY`, nếu không
mọi TOTP/recovery code sẽ hỏng; cùng mật khẩu DB), chạy `docker compose up -d db`, rồi restore
như trên.

## Bảo mật vận hành

### SECRET_KEY

`SECRET_KEY` dẫn xuất (HKDF) các khóa dùng để: mã hóa secret TOTP (AES-GCM), băm recovery code
và mã OTP email (HMAC), ký CSRF token, tạo dấu vân tay thiết bị.
Phiên đăng nhập, API token, share link, passkey và audit log **không** phụ thuộc vào nó.

Đổi `SECRET_KEY` sẽ làm: mọi ứng dụng TOTP đã đăng ký và mọi recovery code **mất hiệu lực**;
mã OTP email đang chờ hết hiệu lực; mọi người phải tải lại trang (CSRF); email "đăng nhập từ
thiết bị mới" gửi lại một lần. Hiện chưa có cơ chế xoay khóa tự động. Chỉ đổi khi nghi bị lộ, theo
trình tự:

1. Bảo đảm ít nhất một admin có **passkey** (không phụ thuộc `SECRET_KEY`).
2. Đổi `SECRET_KEY` trong `.env`, `docker compose up -d`.
3. Admin đăng nhập bằng passkey, vào **Quản trị → Người dùng → Reset 2FA** cho những người
   dùng TOTP; họ đăng ký lại ở lần đăng nhập tiếp theo.

### Have I Been Pwned khi không có Internet

`HIBP_ENABLED=false` (mặc định). Khi bật, máy chủ gửi 5 ký tự đầu của SHA-1 mật khẩu tới
`api.pwnedpasswords.com` (k-anonymity: không lộ mật khẩu). Nếu không kết nối được, kiểm tra
được **bỏ qua** (không chặn đổi mật khẩu). Ở mạng không có Internet hãy để `false`; các kiểm tra
khác (độ dài ≥ 12, không chứa email, không trùng 5 mật khẩu gần nhất) vẫn áp dụng.

### Tự đăng ký

Mặc định **tắt**: tài khoản chỉ được tạo qua lời mời của admin. Bật ở **Quản trị → Cài đặt →
Cho phép người dùng tự đăng ký**; trang đăng nhập sẽ có thêm link "Đăng ký".

- Người đăng ký nhập email + tên, nhận **mã 6 chữ số** qua email (hết hạn sau 15 phút; sai
  quá 5 lần là mã bị hủy), rồi đặt mật khẩu.
  Tài khoản chỉ được tạo sau khi xác nhận mã, với vai trò người dùng thường.
- Có thể giới hạn tên miền email (ví dụ chỉ `congty.vn`). Nên làm vậy nếu máy chủ mở ra Internet.
- Phản hồi giống nhau dù email đã có tài khoản hay chưa (không lộ ai đang dùng hệ thống); chủ
  email đã có tài khoản nhận thư báo kèm link đặt lại mật khẩu. Mỗi địa chỉ nhận tối đa 3 email
  đăng ký/giờ, mỗi IP 10 yêu cầu/15 phút.
- Admin nhận email (và webhook, nếu có) mỗi khi có người đăng ký. Nếu bật "Bắt buộc 2FA cho
  mọi người dùng", người mới phải thiết lập 2FA ở lần đăng nhập đầu.

### Giới hạn admin theo mạng

`ADMIN_ALLOWED_CIDRS=10.0.0.0/8,192.168.1.0/24` chặn mọi API quản trị từ ngoài các dải này.
IP lấy từ `X-Forwarded-For` **chỉ khi** kết nối đến từ Caddy (`SR_EDGE_SUBNET`).

### Log

- App, raw, worker: log JSON ra stdout (`docker compose logs`), tự che các trường có tên như
  password/token/otp/secret/cookie, chỉ ghi đường dẫn (không ghi query string).
- Caddy: `/var/log/caddy/access.log` (volume `caddy-logs`), JSON, xoay vòng 50 MiB × 10.
  Query string được thay bằng `?[REDACTED]`; header `Referer`, `Cookie`, `Authorization`,
  `Set-Cookie` bị xóa khỏi log. Share token (`?t=…`) và token đặt lại mật khẩu không bao giờ
  xuất hiện trong log.
- Audit log trong DB: chỉ ghi thêm (role `sr_app` không có UPDATE/DELETE), có chuỗi hash;
  kiểm tra bằng `docker compose exec app python -m app.cli verify-audit`.

### fail2ban

Ứng dụng đã tự khóa tài khoản (5 lần sai) và giới hạn theo IP. fail2ban thêm lệnh chặn ở tầng
firewall cho IP cứ tiếp tục thử. Có sẵn filter đọc access log JSON của Caddy:

- `scriptrepo-auth`: 401/403/429 trên `/api/auth/login…`, `reauth`, `password/forgot|reset`,
  `invite/accept`; 10 lần trong 15 phút → chặn 1 giờ.
- `scriptrepo-raw`: 401/404/410/429 trên `/r/…` (dò slug/token); 40 lần trong 10 phút → chặn 1 giờ.

Chạy fail2ban dạng container (không cần cài lên máy chủ):

```bash
docker compose -f docker-compose.yml -f deploy/fail2ban/compose.yml up -d
docker compose -f docker-compose.yml -f deploy/fail2ban/compose.yml exec fail2ban fail2ban-client status scriptrepo-auth
```

Lệnh chặn nằm trong chain `DOCKER-USER` (traffic tới container không đi qua `INPUT`). Thêm
mạng của bạn vào `ignoreip` trong `deploy/fail2ban/jail.d/scriptrepo.local`. Nếu đã có fail2ban
trên máy chủ: chép `deploy/fail2ban/filter.d/*` và `jail.d/*` vào `/etc/fail2ban/`, đặt `logpath`
là đường dẫn volume (`docker volume inspect scriptrepo_caddy-logs -f '{{.Mountpoint}}'`)
+ `/access.log`. Kiểm tra filter:
`fail2ban-regex <access.log> deploy/fail2ban/filter.d/scriptrepo-auth.conf`.

### CrowdSec

Thay cho fail2ban: `docker compose -f docker-compose.yml -f deploy/crowdsec/compose.yml up -d`
chạy agent CrowdSec đọc cùng access log (collection `crowdsecurity/caddy`, cấu hình
`deploy/crowdsec/acquis.yaml`). Quyết định chặn cần một bouncer, ví dụ
`crowdsec-firewall-bouncer` trên máy chủ, đăng ký bằng
`docker compose … exec crowdsec cscli bouncers add host-firewall`.

### Danh sách kiểm tra khi triển khai

- [ ] `.env` quyền 600, có bản sao an toàn ngoài máy chủ; secret sinh ngẫu nhiên.
- [ ] Cả hai tên miền có HTTPS hợp lệ; `curl -I https://<SR_DOMAIN>` có `strict-transport-security`.
- [ ] Admin đầu tiên đã bật TOTP **và** passkey; có ít nhất hai admin để duyệt public chéo.
- [ ] Gửi email thử thành công; SPF/DKIM/DMARC pass.
- [ ] Backup chạy theo lịch, đã thử restore và `verify-audit` OK.
- [ ] `SECURITY_TXT_EXPIRES` còn hạn; fail2ban hoặc CrowdSec đang chạy.
- [ ] Theo dõi cập nhật: `git pull` + `docker compose build --pull && docker compose up -d`
      định kỳ (bản vá base image).

## Hướng dẫn sử dụng

Giao diện có tiếng Việt và tiếng Anh (nút **EN/VI** trên thanh menu) và chế độ sáng/tối (nút
◐). Tên các nút dưới đây là tên trong giao diện tiếng Việt.

### Đăng nhập lần đầu

1. Mở link trong email mời (hoặc bấm **Đăng ký** ở trang đăng nhập nếu admin đã bật tự đăng
   ký), đặt mật khẩu: tối thiểu 12 ký tự. Nên dùng một câu dài dễ nhớ thay vì chuỗi ký tự khó.
2. Admin luôn phải bật 2FA; người dùng thường phải bật nếu admin bắt buộc. Khi đó trang
   **Thiết lập 2FA** hiện ra ngay sau khi nhập mật khẩu.
3. Sai mật khẩu 5 lần liên tiếp thì tài khoản bị tạm khóa 15 phút. Quên mật khẩu: bấm
   **Quên mật khẩu?** ở trang đăng nhập.

### Xác thực 2 lớp (2FA)

Vào **Tài khoản** (góc phải menu) → **Xác thực 2 lớp**. Có ba cách, nên bật ít nhất hai:

| Cách | Cách bật |
|---|---|
| **Ứng dụng xác thực** (Google/Microsoft Authenticator, Aegis…) | Bấm **Thiết lập ứng dụng xác thực**, quét mã QR, nhập mã 6 số để xác nhận. |
| **Passkey / khóa bảo mật** (vân tay, Windows Hello, YubiKey…) | Bấm **Đăng ký passkey**. Cần HTTPS. An toàn nhất, không bị lừa nhập vào trang giả. |
| **Mã qua email** | Kém an toàn nhất; admin không dùng được cách này. |

Khi bật 2FA lần đầu, hệ thống cho **10 mã khôi phục**, chỉ hiển thị một lần. Hãy tải về hoặc
cất vào trình quản lý mật khẩu: đó là cách đăng nhập duy nhất khi mất điện thoại (mỗi mã dùng
1 lần). Mất cả thiết bị lẫn mã khôi phục thì nhờ admin **Reset 2FA**.

Trang **Tài khoản** còn có: đổi tên hiển thị và ngôn ngữ email, đổi mật khẩu (đăng xuất mọi
phiên khác), đổi email đăng nhập (xác nhận qua email mới; email cũ nhận link **khóa tài khoản
khẩn cấp** nếu không phải bạn đổi), danh sách phiên đăng nhập (đăng xuất từng thiết bị), và
API token.

Các thao tác nhạy cảm (đổi mật khẩu, 2FA, tạo token, thao tác admin…) sẽ hỏi lại mật khẩu
hoặc 2FA nếu lần xác thực gần nhất đã quá 10 phút.

### Tạo và sửa script

1. Trang **Script** → **Tạo script**.
2. Điền **Tên** (slug trong URL tự sinh từ tên, có thể sửa), **Ngôn ngữ** (Bash, sh, Python,
   PowerShell, Batch, khác), **Tag** (cách nhau bằng dấu phẩy), **Mô tả** (hỗ trợ Markdown).
3. Dán nội dung vào ô **Nội dung script**. Kích thước tối đa 1 MiB. Ký tự xuống dòng được chuẩn
   hóa theo ngôn ngữ (LF cho Bash/Python, CRLF cho PowerShell/Batch). Với PowerShell có thể
   tick **Thêm BOM UTF-8** nếu máy đích còn dùng Windows PowerShell 5.1 và script có tiếng Việt.
4. Ghi **Ghi chú phiên bản** (thay đổi gì) rồi lưu.

Mỗi lần lưu tạo một **phiên bản mới bất biến** (v1, v2…): nội dung phiên bản cũ không bao giờ
bị sửa. Tab **Lịch sử phiên bản** cho phép xem, so sánh (**So với bản trước** / **So với bản
mới nhất**) và **Khôi phục** một bản cũ (thao tác này tạo phiên bản mới, không xóa lịch sử).

Khi lưu, hệ thống quét các thông tin nhạy cảm (mật khẩu, AWS key, GitHub/Slack token, private
key, chuỗi kết nối có mật khẩu…) và báo theo số dòng. Script riêng tư vẫn lưu được; script có
cảnh báo **không thể công khai**. Hãy chuyển secret sang biến môi trường.

Tìm kiếm ở trang **Script**: gõ từ khóa (tìm trong tên, tag, mô tả và nội dung, không phân biệt
dấu tiếng Việt), lọc theo ngôn ngữ, tag, phạm vi (**Của tôi** / **Được chia sẻ**), xem dạng
**Thẻ** hoặc **Bảng**.

### Chạy script từ máy khác (one-liner)

Trang chi tiết script có khung **Lệnh chạy nhanh**. Bấm biểu tượng copy cạnh lệnh muốn dùng:

- **Chạy ngay**: `curl -fsSL https://<SR_RAW_DOMAIN>/r/<slug>@<phiên bản> | bash`
  (PowerShell: `irm … | iex`).
- **Kiểm tra SHA-256 rồi chạy** (khuyên dùng): tải về, so mã băm với bản bạn đã đọc, chỉ chạy
  khi khớp.
- **Tải về, xem, rồi chạy**, và **Chạy kèm tham số**.

Lệnh mặc định **ghim phiên bản** (`@3`): ai sửa script sau này cũng không làm thay đổi thứ bạn
chạy. Tick **Luôn lấy bản mới nhất** để bỏ `@phiên bản`; chỉ dùng khi bạn tin mọi thay đổi
trong tương lai.

Script **riêng tư** cần [API token](#api-token): chọn **Cách truy cập → API token**. Dòng đầu
tiên trong khung lúc đó là **Đặt token**, đúng cú pháp cho từng shell. Copy và chạy nó trước,
dán token khi được hỏi, rồi chạy lệnh bên dưới **trong cùng cửa sổ terminal**:

```bash
# Linux/macOS (bash, zsh, sh): token không hiện lên màn hình khi dán
printf 'SR_TOKEN: '; stty -echo 2>/dev/null; read -r SR_TOKEN; stty echo 2>/dev/null; echo; export SR_TOKEN
```

```powershell
# PowerShell (Windows PowerShell 5.1 và PowerShell 7): token không hiện lên màn hình
$env:SR_TOKEN = [Net.NetworkCredential]::new('', (Read-Host 'SR_TOKEN' -AsSecureString)).Password
```

```bat
:: cmd (script Batch): cmd không có kiểu nhập ẩn, token sẽ hiện trên màn hình
set /p SR_TOKEN=SR_TOKEN: 
```

Token không nằm trong lệnh nào nên không bị lưu vào lịch sử shell; biến mất khi đóng cửa sổ.
Máy không có tài khoản thì dùng **link chia sẻ** (mục dưới): link raw đã chứa mã truy cập.

### API token

**Tài khoản → API token** → đặt tên gợi nhớ, số ngày hiệu lực (tối đa 365) → **Tạo token**.
Token chỉ hiển thị một lần; hãy lưu ngay. Mặc định token chỉ đọc được script; tick
**scripts:write** nếu cần tạo/sửa script bằng công cụ dòng lệnh. Token có đúng quyền của bạn
(không có quyền admin hay sudo), xem được lần dùng gần nhất, và thu hồi được bất cứ lúc nào.

### Chia sẻ và công khai

Khung **Chia sẻ & công khai** trên trang script (chủ sở hữu hoặc admin):

- **Chia sẻ cho người dùng khác**: tìm theo tên/email, chọn quyền **Xem** hoặc **Sửa**.
- **Link chia sẻ**: cho người không có tài khoản (đối tác, máy chủ tạm). Đặt ghi chú và số ngày
  (mặc định 7, tối đa 90). Link chỉ hiển thị một lần, gồm link trang xem và link raw để chạy
  bằng `curl`/`irm`. Xem được số lượt truy cập; **Thu hồi** để vô hiệu ngay.
- **Công khai** (ai cũng chạy được, không cần đăng nhập): bấm **Yêu cầu công khai**. Một
  **admin khác** (không phải người yêu cầu hay người viết phiên bản đó) phải duyệt. Mỗi lần muốn
  công khai phiên bản mới cũng cần duyệt lại; trong lúc chờ, bản đã duyệt trước vẫn được phục
  vụ. **Chuyển về riêng tư** có hiệu lực ngay. (Hệ thống chỉ có một admin: đặt
  `ALLOW_SELF_APPROVAL=true` trong `.env` để admin tự duyệt.)

Script công khai được liệt kê ở mục **Công khai** trên menu, xem được cả khi chưa đăng nhập.
Chủ sở hữu hoặc admin có thể **Chuyển quyền sở hữu** script cho người khác trên trang script.

### Dành cho admin

- **Người dùng**: **Mời người dùng** (gửi email đặt mật khẩu, hết hạn sau 48 giờ), đổi vai trò
  user/admin, **Khóa**/**Mở khóa**, **Gỡ khóa đăng nhập** (sau 5 lần sai), **Reset 2FA**,
  **Xóa** (phải chuyển script của họ cho người khác trước). Hệ thống không cho xóa/hạ quyền
  admin cuối cùng.
- **Duyệt**: danh sách yêu cầu công khai. Xem nội dung hoặc thay đổi so với bản đang công khai,
  rồi **Duyệt** hoặc **Từ chối** (kèm ghi chú). Người yêu cầu nhận email kết quả.
- **Nhật ký**: mọi thao tác quan trọng (đăng nhập, đổi quyền, sửa script, duyệt…), lọc theo
  hành động/người/thời gian, xuất CSV. Nhật ký chỉ ghi thêm và có chuỗi hash chống sửa.
- **Cài đặt**: bật/tắt script công khai, bắt buộc 2FA cho mọi người, số phiên bản giữ lại mỗi
  script, [tự đăng ký](#tự-đăng-ký), gửi email thử để kiểm tra SMTP.

Admin nhận email cảnh báo khi: có admin mới, 2FA bị gỡ, đăng nhập sai nhiều lần, có tài khoản
bị khóa khẩn cấp, có script chờ duyệt, script công khai thay đổi, raw endpoint bị dò bất thường,
có người tự đăng ký.

## Phát triển

Chỉ cần Docker.

```bash
# DB + Mailpit
docker compose -f docker-compose.dev.yml up -d db mailpit
# API (http://localhost:8000), raw (http://localhost:8001), worker, SPA (http://localhost:5173)
docker compose -f docker-compose.dev.yml up app raw worker frontend

# Tạo admin đầu tiên
docker compose -f docker-compose.dev.yml exec app python -m app.cli create-admin --email admin@example.com

# Test backend (PostgreSQL thật, role ít quyền giống production) + lint
docker compose -f docker-compose.dev.yml run --rm backend-test
docker compose -f docker-compose.dev.yml run --rm --no-deps backend-test ruff check .
# Test frontend
docker compose -f docker-compose.dev.yml run --rm --no-deps frontend sh -c "corepack enable && pnpm typecheck && pnpm test"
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

### Database roles

| Role | Quyền |
|---|---|
| `sr_migrator` | Chủ schema, chỉ dùng để chạy Alembic (service `migrate`) và backup |
| `sr_app` | DML, không DDL; `audit_log` chỉ INSERT/SELECT |
| `sr_raw` | Raw endpoint (service `raw`): chỉ đọc đúng các cột cần (không đọc được hash mật khẩu, secret TOTP), cập nhật bộ đếm, ghi hàng đợi cảnh báo |

Không role nào là superuser. Xem `deploy/postgres/init/01-roles.sh`.

## CI

`.github/workflows/ci.yml` chạy trên mỗi push/PR và hằng tuần:

| Job | Công cụ |
|---|---|
| Backend | pytest trên PostgreSQL 16 (qua `docker-compose.dev.yml`), ruff |
| Frontend | `tsc`, Vitest + Testing Library, build |
| SAST | Bandit, Semgrep (Python, TS/React, Dockerfile, compose, secrets) |
| Dependency | pip-audit (từ `uv.lock`), pnpm audit |
| Secrets | gitleaks trên toàn bộ lịch sử git (`.gitleaks.toml`) |
| Images | build 4 image + Trivy (lỗ hổng HIGH/CRITICAL có bản vá → fail; `.trivyignore` có lý do) + Trivy config |
| DAST | OWASP ZAP baseline trên stack production thật (TLS nội bộ), cả hai tên miền (`.zap/rules.tsv`) |

Dependabot (`.github/dependabot.yml`) đề xuất cập nhật hằng tuần cho uv, npm, Docker image,
compose và GitHub Actions. Mọi phiên bản được ghim trong `uv.lock`, `pnpm-lock.yaml` và tag
image cụ thể.
