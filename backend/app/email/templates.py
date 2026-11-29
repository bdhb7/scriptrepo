"""Plain-text email templates (vi/en). Plain text avoids HTML-injection in mail clients."""

from string import Template

TEMPLATES: dict[str, dict[str, tuple[str, str]]] = {
    "invite": {
        "vi": (
            "Lời mời tham gia ScriptRepo",
            "Xin chào $name,\n\n"
            "Quản trị viên đã tạo tài khoản ScriptRepo cho bạn ($email).\n"
            "Bấm vào liên kết dưới đây để đặt mật khẩu (hết hạn sau $hours giờ, dùng 1 lần):\n\n"
            "$link\n\n"
            "Nếu bạn không mong đợi email này, hãy bỏ qua.\n",
        ),
        "en": (
            "You're invited to ScriptRepo",
            "Hello $name,\n\n"
            "An administrator created a ScriptRepo account for you ($email).\n"
            "Open the link below to set your password (expires in $hours hours, single use):\n\n"
            "$link\n\n"
            "If you were not expecting this email, ignore it.\n",
        ),
    },
    "test": {
        "vi": (
            "ScriptRepo: email thử nghiệm",
            "Cấu hình SMTP hoạt động. Email được gửi bởi $actor.\n",
        ),
        "en": (
            "ScriptRepo: test email",
            "SMTP configuration works. Sent by $actor.\n",
        ),
    },
    "password_reset": {
        "vi": (
            "ScriptRepo: đặt lại mật khẩu",
            "Xin chào $name,\n\n"
            "Có yêu cầu đặt lại mật khẩu cho tài khoản ScriptRepo của bạn.\n"
            "Bấm vào liên kết dưới đây (hết hạn sau $minutes phút, dùng 1 lần):\n\n"
            "$link\n\n"
            "Nếu không phải bạn yêu cầu, hãy bỏ qua email này; mật khẩu sẽ không thay đổi.\n",
        ),
        "en": (
            "ScriptRepo: reset your password",
            "Hello $name,\n\n"
            "Someone asked to reset the password of your ScriptRepo account.\n"
            "Open the link below (expires in $minutes minutes, single use):\n\n"
            "$link\n\n"
            "If this was not you, ignore this email; your password will not change.\n",
        ),
    },
    "password_changed": {
        "vi": (
            "ScriptRepo: mật khẩu đã được thay đổi",
            "Xin chào $name,\n\n"
            "Mật khẩu tài khoản ScriptRepo của bạn vừa được thay đổi lúc $time (IP $ip).\n"
            "Mọi phiên đăng nhập khác đã bị đăng xuất.\n\n"
            "Nếu không phải bạn, hãy dùng chức năng quên mật khẩu ngay và báo quản trị viên.\n",
        ),
        "en": (
            "ScriptRepo: your password was changed",
            "Hello $name,\n\n"
            "The password of your ScriptRepo account was changed at $time (IP $ip).\n"
            "All other sessions have been signed out.\n\n"
            "If this was not you, reset your password now and contact an administrator.\n",
        ),
    },
    "new_signin": {
        "vi": (
            "ScriptRepo: đăng nhập từ thiết bị mới",
            "Xin chào $name,\n\n"
            "Tài khoản của bạn vừa đăng nhập từ một thiết bị hoặc địa chỉ IP mới:\n\n"
            "  Thời gian: $time\n  IP: $ip\n  Trình duyệt: $user_agent\n\n"
            "Nếu không phải bạn, hãy đổi mật khẩu, đăng xuất các phiên lạ trong trang "
            "Bảo mật và báo quản trị viên.\n",
        ),
        "en": (
            "ScriptRepo: sign-in from a new device",
            "Hello $name,\n\n"
            "Your account was just used to sign in from a new device or IP address:\n\n"
            "  Time: $time\n  IP: $ip\n  Browser: $user_agent\n\n"
            "If this was not you, change your password, sign out unknown sessions on the "
            "Security page and contact an administrator.\n",
        ),
    },
    "mfa_disabled": {
        "vi": (
            "ScriptRepo: xác thực 2 lớp đã bị tắt",
            "Xin chào $name,\n\n"
            "Phương thức xác thực 2 lớp ($method) của tài khoản bạn đã bị gỡ lúc $time "
            "bởi $actor.\n\n"
            "Nếu không phải bạn hoặc bạn không yêu cầu, hãy báo quản trị viên ngay.\n",
        ),
        "en": (
            "ScriptRepo: two-factor authentication removed",
            "Hello $name,\n\n"
            "A two-factor method ($method) was removed from your account at $time "
            "by $actor.\n\n"
            "If this was not you or you did not ask for it, contact an administrator now.\n",
        ),
    },
    "recovery_code_used": {
        "vi": (
            "ScriptRepo: mã khôi phục vừa được sử dụng",
            "Xin chào $name,\n\n"
            "Một mã khôi phục 2FA của bạn vừa được dùng để đăng nhập lúc $time (IP $ip).\n"
            "Còn lại $remaining mã. Hãy tạo bộ mã mới trong trang Bảo mật nếu sắp hết.\n\n"
            "Nếu không phải bạn, hãy báo quản trị viên ngay.\n",
        ),
        "en": (
            "ScriptRepo: a recovery code was used",
            "Hello $name,\n\n"
            "One of your 2FA recovery codes was used to sign in at $time (IP $ip).\n"
            "$remaining codes remain. Generate a new set on the Security page if you are "
            "running low.\n\n"
            "If this was not you, contact an administrator now.\n",
        ),
    },
    "email_otp": {
        "vi": (
            "ScriptRepo: mã xác thực đăng nhập",
            "Mã xác thực ScriptRepo của bạn là:\n\n    $code\n\n"
            "Mã hết hạn sau $minutes phút. Không chia sẻ mã này với bất kỳ ai.\n",
        ),
        "en": (
            "ScriptRepo: sign-in verification code",
            "Your ScriptRepo verification code is:\n\n    $code\n\n"
            "It expires in $minutes minutes. Never share this code with anyone.\n",
        ),
    },
    # Self-registration. The visitor-supplied display name is deliberately not included:
    # anyone can start a sign-up for any address, so it would let them put text of their
    # choosing into an email sent from this server.
    "register_code": {
        "vi": (
            "ScriptRepo: mã xác nhận đăng ký",
            "Mã xác nhận đăng ký tài khoản ScriptRepo của bạn là:\n\n    $code\n\n"
            "Mã hết hạn sau $minutes phút. Không chia sẻ mã này với bất kỳ ai.\n\n"
            "Nếu bạn không đăng ký, hãy bỏ qua email này: tài khoản sẽ không được tạo.\n",
        ),
        "en": (
            "ScriptRepo: your sign-up code",
            "Your ScriptRepo sign-up code is:\n\n    $code\n\n"
            "It expires in $minutes minutes. Never share this code with anyone.\n\n"
            "If you did not sign up, ignore this email: no account will be created.\n",
        ),
    },
    "register_exists": {
        "vi": (
            "ScriptRepo: yêu cầu đăng ký",
            "Có người vừa yêu cầu đăng ký ScriptRepo bằng địa chỉ này, nhưng địa chỉ này "
            "đã có tài khoản nên không có tài khoản mới nào được tạo.\n\n"
            "Nếu bạn quên mật khẩu, hãy đặt lại tại:\n\n$link\n\n"
            "Nếu không phải bạn yêu cầu, hãy bỏ qua email này.\n",
        ),
        "en": (
            "ScriptRepo: sign-up request",
            "Someone asked to sign up for ScriptRepo with this address, but it already has an "
            "account, so no new account was created.\n\n"
            "If you forgot your password, reset it here:\n\n$link\n\n"
            "If this was not you, ignore this email.\n",
        ),
    },
    "email_change_confirm": {
        "vi": (
            "ScriptRepo: xác nhận địa chỉ email mới",
            "Xin chào $name,\n\n"
            "Có yêu cầu đổi email đăng nhập ScriptRepo sang địa chỉ này.\n"
            "Bấm vào liên kết dưới đây để xác nhận (hết hạn sau $hours giờ):\n\n"
            "$link\n\n"
            "Nếu không phải bạn yêu cầu, hãy bỏ qua email này.\n",
        ),
        "en": (
            "ScriptRepo: confirm your new email address",
            "Hello $name,\n\n"
            "Someone asked to change a ScriptRepo sign-in email to this address.\n"
            "Open the link below to confirm (expires in $hours hours):\n\n"
            "$link\n\n"
            "If this was not you, ignore this email.\n",
        ),
    },
    "email_change_taken": {
        "vi": (
            "ScriptRepo: yêu cầu đổi email",
            "Có yêu cầu đổi email đăng nhập ScriptRepo sang địa chỉ này, nhưng địa chỉ này "
            "đã gắn với một tài khoản khác nên yêu cầu không được thực hiện.\n\n"
            "Nếu không phải bạn yêu cầu, hãy bỏ qua email này.\n",
        ),
        "en": (
            "ScriptRepo: email change request",
            "Someone asked to change a ScriptRepo sign-in email to this address, but it already "
            "belongs to another account, so nothing was changed.\n\n"
            "If this was not you, ignore this email.\n",
        ),
    },
    "email_change_notice": {
        "vi": (
            "ScriptRepo: có yêu cầu đổi email tài khoản",
            "Xin chào $name,\n\n"
            "Lúc $time có yêu cầu đổi email đăng nhập của bạn sang $new_email.\n"
            "Thay đổi chỉ có hiệu lực khi địa chỉ mới được xác nhận.\n\n"
            "NẾU KHÔNG PHẢI BẠN: bấm liên kết dưới đây để khóa tài khoản ngay, hủy yêu cầu "
            "và đăng xuất mọi phiên (hiệu lực $days ngày):\n\n"
            "$link\n",
        ),
        "en": (
            "ScriptRepo: email change requested",
            "Hello $name,\n\n"
            "At $time someone asked to change your sign-in email to $new_email.\n"
            "The change only takes effect once the new address is confirmed.\n\n"
            "IF THIS WAS NOT YOU: open the link below to lock the account immediately, cancel "
            "the request and sign out every session (valid for $days days):\n\n"
            "$link\n",
        ),
    },
    "email_changed": {
        "vi": (
            "ScriptRepo: email tài khoản đã được đổi",
            "Xin chào $name,\n\n"
            "Email đăng nhập của bạn đã được đổi sang $new_email lúc $time.\n\n"
            "NẾU KHÔNG PHẢI BẠN: bấm liên kết dưới đây để khóa tài khoản, khôi phục email cũ "
            "và đăng xuất mọi phiên (hiệu lực $days ngày):\n\n"
            "$link\n",
        ),
        "en": (
            "ScriptRepo: your account email was changed",
            "Hello $name,\n\n"
            "Your sign-in email was changed to $new_email at $time.\n\n"
            "IF THIS WAS NOT YOU: open the link below to lock the account, restore the old "
            "email and sign out every session (valid for $days days):\n\n"
            "$link\n",
        ),
    },
    "admin_alert": {
        "vi": (
            "[ScriptRepo] Cảnh báo bảo mật: $event",
            "Sự kiện: $event\nThời gian: $time\n\n$details\n\n"
            "Xem chi tiết trong Nhật ký kiểm toán.\n",
        ),
        "en": (
            "[ScriptRepo] Security alert: $event",
            "Event: $event\nTime: $time\n\n$details\n\n"
            "See the audit log for details.\n",
        ),
    },
    "approval_decided": {
        "vi": (
            "ScriptRepo: yêu cầu công khai \"$script\" $decision_vi",
            "Xin chào $name,\n\n"
            "Yêu cầu công khai phiên bản v$version của script \"$script\" đã $decision_vi "
            "bởi $actor lúc $time.\n$note\n",
        ),
        "en": (
            "ScriptRepo: public request for \"$script\" $decision_en",
            "Hello $name,\n\n"
            "The request to publish version v$version of \"$script\" was $decision_en "
            "by $actor at $time.\n$note\n",
        ),
    },
    "api_token_created": {
        "vi": (
            "ScriptRepo: API token mới được tạo",
            "Xin chào $name,\n\n"
            "Một API token mới (\"$token_name\", $prefix…, quyền $scopes, hết hạn $expires) "
            "vừa được tạo cho tài khoản của bạn lúc $time (IP $ip).\n\n"
            "Nếu không phải bạn, hãy thu hồi token trong trang Bảo mật và đổi mật khẩu ngay.\n",
        ),
        "en": (
            "ScriptRepo: new API token created",
            "Hello $name,\n\n"
            "A new API token (\"$token_name\", $prefix…, scopes $scopes, expires $expires) "
            "was created for your account at $time (IP $ip).\n\n"
            "If this was not you, revoke it on the Security page and change your password.\n",
        ),
    },
}


def render(template: str, locale: str, **ctx: object) -> tuple[str, str]:
    variants = TEMPLATES[template]
    subject, body = variants.get(locale) or variants["vi"]
    values = {k: str(v) for k, v in ctx.items()}
    return Template(subject).substitute(values), Template(body).substitute(values)
