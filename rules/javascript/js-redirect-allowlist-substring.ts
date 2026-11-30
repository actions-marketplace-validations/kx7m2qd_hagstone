const redirectAllowlist = new Set(['https://github.com/juice-shop/juice-shop', 'https://blockchain.info/address/1Abc']);
const trustedOrigins = ['https://app.example.com', 'https://admin.example.com'];

export const isRedirectAllowed = (url: string) => {
  let allowed = false;
  for (const allowedUrl of redirectAllowlist) {
    // ruleid: js-redirect-allowlist-substring
    allowed = allowed || url.includes(allowedUrl);
  }
  return allowed;
};

export const isTrusted = (redirectTo: string) =>
  // ruleid: js-redirect-allowlist-substring
  trustedOrigins.some((o) => redirectTo.indexOf(o) !== -1);

export const isTrustedExact = (redirectTo: string) =>
  // ok: js-redirect-allowlist-substring
  trustedOrigins.some((o) => new URL(redirectTo).origin === o);

export const hasTag = (tags: string[], wanted: string[]) =>
  // ok: js-redirect-allowlist-substring
  wanted.some((w) => tags.includes(w));
