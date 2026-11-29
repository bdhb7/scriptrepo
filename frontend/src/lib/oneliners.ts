// Generates copy-paste commands for running a script from the raw endpoint.
// URLs are single-quoted (safe in bash/sh and PowerShell); share tokens never contain
// quotes (base64url). Token variants read the secret from SR_TOKEN, never inline it.

import type { Language } from "../api/client";

export type Auth = "none" | "token";

export type OneLinerInput = {
  language: Language;
  url: string; // raw URL (pinned or latest), may include ?t=<share token>
  sha256: string;
  slug: string;
  auth: Auth;
};

export type Shell = "sh" | "powershell" | "cmd";

export type OneLiner = {
  id:
    | "run"
    | "run-wget"
    | "verify"
    | "download"
    | "args"
    | "verify-ps"
    | `token-${Shell}`;
  shell: Shell;
  command: string;
};

// Sets SR_TOKEN for the current terminal by prompting for it, so the token is neither in
// the copied command nor in the shell history. cmd.exe has no hidden input: it echoes.
const TOKEN_SETUP: Record<Shell, string> = {
  // POSIX (bash, zsh, dash): `read -s/-p` differ between shells, stty works everywhere.
  sh: "printf 'SR_TOKEN: '; stty -echo 2>/dev/null; read -r SR_TOKEN; stty echo 2>/dev/null; echo; export SR_TOKEN",
  // Windows PowerShell 5.1 and PowerShell 7 (Read-Host -MaskInput needs 7.1+).
  powershell:
    "$env:SR_TOKEN = [Net.NetworkCredential]::new('', (Read-Host 'SR_TOKEN' -AsSecureString)).Password",
  cmd: "set /p SR_TOKEN=SR_TOKEN: ",
};

/** With token auth: one "set SR_TOKEN" line per shell used, placed before the commands. */
function withTokenSetup(lines: OneLiner[], auth: Auth): OneLiner[] {
  if (auth !== "token") return lines;
  const shells = [...new Set(lines.map((l) => l.shell))];
  const setup = shells.map((shell): OneLiner => ({
    id: `token-${shell}`,
    shell,
    command: TOKEN_SETUP[shell],
  }));
  return [...setup, ...lines];
}

const EXT: Record<Language, string> = {
  bash: ".sh",
  sh: ".sh",
  powershell: ".ps1",
  python: ".py",
  batch: ".cmd",
  other: ".txt",
};

const q = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;

// pipe: interpreter reading stdin; runFile: interpreter given a file path.
function unix(i: OneLinerInput, pipe: string, runFile: string, argsForm: string): OneLiner[] {
  const h = i.auth === "token" ? ` -H "Authorization: Bearer $SR_TOKEN"` : "";
  const url = q(i.url);
  const file = `${i.slug}${EXT[i.language]}`;
  const lines: OneLiner[] = [
    { id: "run", shell: "sh", command: `curl -fsSL${h} ${url} | ${pipe}` },
  ];
  if (i.language === "sh") {
    const wh = i.auth === "token" ? ` --header="Authorization: Bearer $SR_TOKEN"` : "";
    lines.push({ id: "run-wget", shell: "sh", command: `wget -qO-${wh} ${url} | sh` });
  }
  lines.push(
    {
      id: "verify",
      shell: "sh",
      // sha256sum format is "<hash>  <file>" (two spaces); the temp file is always removed.
      command:
        `f=$(mktemp) && curl -fsSL${h} -o "$f" ${url} && ` +
        `echo "${i.sha256}  $f" | sha256sum -c - && ${runFile} "$f"; rm -f "$f"`,
    },
    {
      id: "download",
      shell: "sh",
      command: `curl -fsSL${h} -o ${file} ${url} && less ${file} && ${runFile} ${file}`,
    },
    { id: "args", shell: "sh", command: `curl -fsSL${h} ${url} | ${argsForm} arg1 arg2` },
  );
  return lines;
}

function psHeaders(auth: Auth): string {
  return auth === "token" ? ` -Headers @{Authorization="Bearer $env:SR_TOKEN"}` : "";
}

function psVerify(i: OneLinerInput, run: string): string {
  const file = `$env:TEMP\\${i.slug}${EXT[i.language]}`;
  return (
    `$f="${file}"; irm ${q(i.url)}${psHeaders(i.auth)} -OutFile $f; ` +
    `if ((Get-FileHash $f -Algorithm SHA256).Hash -ne '${i.sha256}') ` +
    `{ Remove-Item $f; throw 'SHA256 mismatch' }; ${run}; Remove-Item $f`
  );
}

function powershell(i: OneLinerInput): OneLiner[] {
  const h = psHeaders(i.auth);
  const url = q(i.url);
  const file = `"$env:TEMP\\${i.slug}.ps1"`;
  return [
    { id: "run", shell: "powershell", command: `irm ${url}${h} | iex` },
    // Read as UTF-8 explicitly: Windows PowerShell 5.1 would otherwise assume ANSI.
    { id: "verify", shell: "powershell", command: psVerify(i, "iex (Get-Content $f -Raw -Encoding UTF8)") },
    {
      id: "download",
      shell: "powershell",
      command: `irm ${url}${h} -OutFile ${file}; notepad ${file}; & ${file}`,
    },
    {
      id: "args",
      shell: "powershell",
      command: `& ([scriptblock]::Create((irm ${url}${h}))) -Param value`,
    },
  ];
}

function batch(i: OneLinerInput): OneLiner[] {
  const h = i.auth === "token" ? ` -H "Authorization: Bearer %SR_TOKEN%"` : "";
  const file = `"%TEMP%\\${i.slug}.cmd"`;
  return [
    // cmd.exe: double quotes, curl.exe ships with Windows 10+.
    { id: "download", shell: "cmd", command: `curl.exe -fsSL${h} -o ${file} "${i.url}" && ${file}` },
    { id: "verify-ps", shell: "powershell", command: psVerify(i, "& $f") },
  ];
}

export function oneLiners(i: OneLinerInput): OneLiner[] {
  return withTokenSetup(baseLines(i), i.auth);
}

function baseLines(i: OneLinerInput): OneLiner[] {
  switch (i.language) {
    case "bash":
      return unix(i, "bash", "bash", "bash -s --");
    case "sh":
      return unix(i, "sh", "sh", "sh -s --");
    case "python":
      return unix(i, "python3 -", "python3", "python3 -");
    case "powershell":
      return powershell(i);
    case "batch":
      return batch(i);
    default: {
      const h = i.auth === "token" ? ` -H "Authorization: Bearer $SR_TOKEN"` : "";
      return [
        {
          id: "download",
          shell: "sh",
          command: `curl -fsSL${h} -o ${i.slug}${EXT[i.language]} ${q(i.url)}`,
        },
      ];
    }
  }
}

export function rawUrl(base: string, slug: string, version: number | null, shareToken?: string) {
  const path = `${base}/r/${slug}${version ? `@${version}` : ""}`;
  return shareToken ? `${path}?t=${shareToken}` : path;
}
