import { NextResponse } from 'next/server';

const STYLE = `:root{color-scheme:light dark;--bg:#f9fafc;--ink:#131a2b;--body:#3b4253;--line:#dee1e7;--act:#2954ca;--on:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#0d0e12;--ink:#f0f2f5;--body:#c9ced8;--line:#313642;--act:#709afb;--on:#0d0e12}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--body);font:16px/1.5 system-ui,sans-serif}
main{width:100%;max-width:400px}h1{margin:0 0 8px;color:var(--ink);font-size:22px;font-weight:500;line-height:1.3}p{margin:0 0 24px}
a,button{display:inline-block;min-height:44px;padding:10px 18px;border:0;border-radius:4px;background:var(--act);color:var(--on);font:500 16px/24px system-ui,sans-serif;text-decoration:none;cursor:pointer}
a:focus-visible,button:focus-visible{outline:2px solid var(--act);outline-offset:3px}
pre{margin:24px 0 0;padding-top:16px;border-top:1px solid var(--line);font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere}`;

const PROBLEMS = {
  cancelled: ['Sign-in was cancelled', 'You can try again whenever you are ready.'],
  expired: ['This sign-in has expired', 'It took too long, or it was started in another browser or at another address.'],
  failed: ["We couldn't sign you in", 'Please try again in a moment.'],
} as const;

const escape = (text: string) => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function page(title: string, body: string, status: number): NextResponse {
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>${escape(title)}</title><style>${STYLE}</style><main><h1>${escape(title)}</h1>${body}</main></html>`;
  return new NextResponse(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
      'referrer-policy': 'same-origin',
    },
  });
}

export function problemPage(reason: keyof typeof PROBLEMS, signIn: string, detail: string | null): NextResponse {
  const [title, text] = PROBLEMS[reason];
  return page(title, `<p>${text}</p><a href="${escape(signIn)}">Try again</a>${detail ? `<pre>${escape(detail)}</pre>` : ''}`, 400);
}

export function signOutPage(action: string): NextResponse {
  return page('Sign out?', `<p>You will need to sign in again to come back.</p><form method="post" action="${escape(action)}"><button>Sign out</button></form>`, 200);
}
