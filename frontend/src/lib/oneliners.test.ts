import { describe, expect, it } from "vitest";

import { oneLiners, rawUrl } from "./oneliners";

const SHA = "a".repeat(64);
const base = { sha256: SHA, slug: "fix-dns", auth: "none" as const };
const cmd = (list: ReturnType<typeof oneLiners>, id: string) => list.find((l) => l.id === id)!.command;

describe("rawUrl", () => {
  it("pins, uses latest and appends share tokens", () => {
    expect(rawUrl("https://raw.example", "fix-dns", 3)).toBe("https://raw.example/r/fix-dns@3");
    expect(rawUrl("https://raw.example", "fix-dns", null)).toBe("https://raw.example/r/fix-dns");
    expect(rawUrl("https://raw.example", "fix-dns", 3, "tok")).toBe("https://raw.example/r/fix-dns@3?t=tok");
  });
});

describe("oneLiners", () => {
  const url = "https://raw.example/r/fix-dns@3";

  it("bash", () => {
    const l = oneLiners({ ...base, language: "bash", url });
    expect(cmd(l, "run")).toBe(`curl -fsSL '${url}' | bash`);
    expect(cmd(l, "args")).toBe(`curl -fsSL '${url}' | bash -s -- arg1 arg2`);
    expect(cmd(l, "verify")).toBe(
      `f=$(mktemp) && curl -fsSL -o "$f" '${url}' && echo "${SHA}  $f" | sha256sum -c - && bash "$f"; rm -f "$f"`,
    );
    expect(cmd(l, "download")).toBe(`curl -fsSL -o fix-dns.sh '${url}' && less fix-dns.sh && bash fix-dns.sh`);
  });

  it("sh offers wget too", () => {
    const l = oneLiners({ ...base, language: "sh", url, auth: "token" });
    expect(cmd(l, "run")).toBe(`curl -fsSL -H "Authorization: Bearer $SR_TOKEN" '${url}' | sh`);
    expect(cmd(l, "run-wget")).toBe(`wget -qO- --header="Authorization: Bearer $SR_TOKEN" '${url}' | sh`);
  });

  it("python reads stdin in pipes but files otherwise", () => {
    const l = oneLiners({ ...base, language: "python", url });
    expect(cmd(l, "run")).toBe(`curl -fsSL '${url}' | python3 -`);
    expect(cmd(l, "verify")).toContain('&& python3 "$f"; rm -f "$f"');
    expect(cmd(l, "download")).toMatch(/&& python3 fix-dns\.py$/);
    expect(cmd(l, "args")).toBe(`curl -fsSL '${url}' | python3 - arg1 arg2`);
  });

  it("powershell", () => {
    const l = oneLiners({ ...base, language: "powershell", url, auth: "token" });
    const h = ` -Headers @{Authorization="Bearer $env:SR_TOKEN"}`;
    expect(cmd(l, "run")).toBe(`irm '${url}'${h} | iex`);
    expect(cmd(l, "args")).toBe(`& ([scriptblock]::Create((irm '${url}'${h}))) -Param value`);
    expect(cmd(l, "verify")).toBe(
      `$f="$env:TEMP\\fix-dns.ps1"; irm '${url}'${h} -OutFile $f; ` +
        `if ((Get-FileHash $f -Algorithm SHA256).Hash -ne '${SHA}') { Remove-Item $f; throw 'SHA256 mismatch' }; ` +
        `iex (Get-Content $f -Raw -Encoding UTF8); Remove-Item $f`,
    );
  });

  it("batch uses cmd syntax", () => {
    const l = oneLiners({ ...base, language: "batch", url, auth: "token" });
    expect(cmd(l, "download")).toBe(
      `curl.exe -fsSL -H "Authorization: Bearer %SR_TOKEN%" -o "%TEMP%\\fix-dns.cmd" "${url}" && "%TEMP%\\fix-dns.cmd"`,
    );
    expect(l.find((x) => x.id === "verify-ps")!.shell).toBe("powershell");
  });

  it("never inlines a token value and quotes single quotes in URLs", () => {
    const l = oneLiners({ ...base, language: "bash", url: "https://raw.example/r/x?t=it's" });
    expect(cmd(l, "run")).toBe(`curl -fsSL 'https://raw.example/r/x?t=it'\\''s' | bash`);
  });

  it("token mode starts with a prompt that sets SR_TOKEN for each shell used", () => {
    const ids = (l: ReturnType<typeof oneLiners>) => l.map((x) => x.id);
    const bash = oneLiners({ ...base, language: "bash", url, auth: "token" });
    expect(bash[0].id).toBe("token-sh");
    expect(bash[0].command).toBe(
      "printf 'SR_TOKEN: '; stty -echo 2>/dev/null; read -r SR_TOKEN; stty echo 2>/dev/null; echo; export SR_TOKEN",
    );
    expect(ids(bash).filter((i) => i.startsWith("token-"))).toEqual(["token-sh"]);

    const ps = oneLiners({ ...base, language: "powershell", url, auth: "token" });
    expect(ps[0]).toEqual({
      id: "token-powershell",
      shell: "powershell",
      command: "$env:SR_TOKEN = [Net.NetworkCredential]::new('', (Read-Host 'SR_TOKEN' -AsSecureString)).Password",
    });

    // Batch offers a cmd command and a PowerShell one: one setup line for each.
    const bat = oneLiners({ ...base, language: "batch", url, auth: "token" });
    expect(ids(bat)).toEqual(["token-cmd", "token-powershell", "download", "verify-ps"]);
    expect(bat[0].command).toBe("set /p SR_TOKEN=SR_TOKEN: ");

    // No secret in any setup line, and nothing extra without a token.
    expect(oneLiners({ ...base, language: "bash", url }).some((l) => l.id.startsWith("token-"))).toBe(false);
  });
});
