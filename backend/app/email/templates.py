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
}


def render(template: str, locale: str, **ctx: object) -> tuple[str, str]:
    variants = TEMPLATES[template]
    subject, body = variants.get(locale) or variants["vi"]
    values = {k: str(v) for k, v in ctx.items()}
    return Template(subject).substitute(values), Template(body).substitute(values)
