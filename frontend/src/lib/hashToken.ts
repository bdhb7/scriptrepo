// Tokens in emailed links live in the URL fragment (#token=...), which browsers never
// send to servers, so they stay out of proxy logs and Referer headers.
export function tokenFromHash(): string {
  return new URLSearchParams(window.location.hash.slice(1)).get("token") ?? "";
}

export function dropHash(): void {
  history.replaceState(null, "", window.location.pathname);
}
