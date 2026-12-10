export const MAIL_HEADER = "X-CloudEase-Mail";

export const RESET_FAILED_PAGE = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Reset email not sent</title></head>
<body>
<p>We could not send the reset email. Please try again.</p>
<p><a href="/forgot">Forgot password</a></p>
</body>
</html>`;

export const VERIFY_FAILED_PAGE = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Verification email not sent</title></head>
<body>
<p>We could not send the verification email. Please try again.</p>
<p><a href="/">CloudEase</a></p>
</body>
</html>`;

export function takeMail(headers) {
  const encoded = headers.get(MAIL_HEADER);
  if (!encoded) {
    return null;
  }
  headers.delete(MAIL_HEADER);
  try {
    const binary = atob(encoded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i) & 0xff;
    }
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    const kind = payload && payload.kind;
    if (
      !payload ||
      (kind !== "reset" && kind !== "verify") ||
      typeof payload.to !== "string"
    ) {
      return { failed: true };
    }
    return payload;
  } catch {
    return { failed: true };
  }
}
