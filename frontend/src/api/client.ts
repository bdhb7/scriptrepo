// Fetch wrapper: same-origin cookies, CSRF header, sudo (re-auth) prompt and retry.

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public detail: Record<string, unknown> = {},
  ) {
    super(code);
  }
}

const CSRF_COOKIES = ["__Host-sr_csrf", "sr_csrf"];
const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function readCsrfCookie(): string | null {
  for (const part of document.cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (CSRF_COOKIES.includes(name)) return decodeURIComponent(rest.join("="));
  }
  return null;
}

async function ensureCsrf(force = false): Promise<string> {
  const existing = readCsrfCookie();
  if (existing && !force) return existing;
  const res = await fetch("/api/auth/csrf", { credentials: "same-origin" });
  const body = (await res.json()) as { csrf: string };
  return body.csrf;
}

// The ReauthDialog registers itself here; resolves true when the user re-authenticated.
type ReauthHandler = () => Promise<boolean>;
let reauthHandler: ReauthHandler | null = null;
export function setReauthHandler(handler: ReauthHandler | null) {
  reauthHandler = handler;
}

type Options = { method?: string; body?: unknown; retry?: boolean };

export async function api<T = unknown>(path: string, opts: Options = {}): Promise<T> {
  const method = (opts.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (UNSAFE.has(method)) headers["X-CSRF-Token"] = await ensureCsrf();

  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });

  if (res.ok) {
    if (res.status === 204) return undefined as T;
    const type = res.headers.get("content-type") ?? "";
    return (type.includes("json") ? await res.json() : await res.text()) as T;
  }

  let detail: Record<string, unknown> = {};
  try {
    const body = await res.json();
    detail = typeof body.detail === "object" && body.detail ? body.detail : {};
  } catch {
    /* non-JSON error */
  }
  const code = typeof detail.code === "string" ? detail.code : `http_${res.status}`;

  if (opts.retry !== false) {
    if (code === "csrf_invalid") {
      await ensureCsrf(true);
      return api<T>(path, { ...opts, retry: false });
    }
    if (code === "sudo_required" && reauthHandler && (await reauthHandler())) {
      return api<T>(path, { ...opts, retry: false });
    }
  }
  throw new ApiError(res.status, code, detail);
}

export type User = {
  id: string;
  email: string;
  display_name: string;
  role: "admin" | "user";
  status: "invited" | "active" | "disabled";
  mfa_required: boolean;
  locale: string;
  created_at: string;
  last_login_at: string | null;
  mfa_enabled: boolean;
  mfa_methods: MfaMethod[];
  locked?: boolean;
};

export type MfaMethod = "totp" | "webauthn" | "email";

export type Me = {
  user: User;
  session: { sudo_until: string | null; absolute_expires_at: string };
};

export type Page<T> = { items: T[]; total: number; page: number; page_size: number };

export type LoginResult = {
  status: "ok" | "mfa_required" | "mfa_setup_required";
  me: Me | null;
  methods: string[];
};

export type Passkey = {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
  backed_up: boolean;
};

export type MfaStatus = {
  methods: MfaMethod[];
  usable_methods: MfaMethod[];
  enforced: boolean;
  setup_methods: MfaMethod[];
  passkeys: Passkey[];
  recovery_codes_remaining: number;
};

export type EnrollResult = { recovery_codes: string[] | null; me: Me | null };

export type SessionRow = {
  id: string;
  created_at: string;
  last_seen_at: string;
  ip: string;
  user_agent: string;
  current: boolean;
};

export type Language = "bash" | "sh" | "powershell" | "python" | "batch" | "other";

export type UserBrief = { id: string; email: string; display_name: string };

export type SecretFinding = { rule: string; line: number };

export type ScriptSummary = {
  id: string;
  name: string;
  slug: string;
  language: Language;
  tags: string[];
  visibility: "private" | "public";
  current_version: number;
  public_version: number | null;
  owner: UserBrief;
  created_at: string;
  updated_at: string;
};

export type VersionMeta = {
  version: number;
  sha256: string;
  size_bytes: number;
  language: Language;
  bom: boolean;
  message: string;
  author: UserBrief | null;
  created_at: string;
  secret_findings: SecretFinding[];
  approved_at: string | null;
};

export type Version = VersionMeta & { content: string };

export type Access = "manage" | "edit" | "view" | "public";

export type ApprovalBrief = {
  id: string;
  version: number;
  kind: "publish" | "update";
  status: "pending" | "approved" | "rejected" | "cancelled" | "superseded";
  requested_by: UserBrief | null;
  requested_at: string;
};

export type Script = ScriptSummary & {
  description: string;
  bom: boolean;
  access: Access;
  can_edit: boolean;
  can_manage: boolean;
  pending_approval: ApprovalBrief | null;
  head: Version;
  saved_version: number | null;
};

export type Diff = {
  from_version: number;
  to_version: number;
  from_sha256: string;
  to_sha256: string;
  diff: string;
  added: number;
  removed: number;
};

export type AppConfig = {
  public_base_url: string;
  raw_base_url: string;
  public_scripts_enabled: boolean;
  self_registration_enabled: boolean;
  share_link_default_days: number;
  share_link_max_days: number;
  api_token_max_days: number;
};

export type Share = { user: UserBrief; permission: "view" | "edit"; created_at: string };

export type ShareLink = {
  id: string;
  label: string;
  expires_at: string;
  revoked_at: string | null;
  access_count: number;
  last_access_at: string | null;
  created_at: string;
};

export type ShareLinkCreated = ShareLink & { token: string; raw_url: string; web_url: string };

export type PublicScript = {
  name: string;
  slug: string;
  description: string;
  language: Language;
  tags: string[];
  owner_name: string;
  version: Version;
  pinned_url: string;
  latest_url: string;
};

export type PublicScriptSummary = {
  name: string;
  slug: string;
  language: Language;
  tags: string[];
  version: number;
  owner_name: string;
  updated_at: string;
};

export type Approval = ApprovalBrief & {
  script: ScriptSummary;
  decided_by: UserBrief | null;
  decided_at: string | null;
  note: string;
  sha256: string | null;
  secret_findings: SecretFinding[];
};

export type ApiToken = {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
  created_at: string;
};
