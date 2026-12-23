# @dhuri/one

Sign-in, roles, plans and webhooks from [Dhuri One](https://one.dhuritech.com), for Next.js, React and Node.

```bash
npm install @dhuri/one
```

Every value below comes from **Connect** in the console. Each project has a Test and a Live environment, with their own values.

- [Next.js](#nextjs): an app with a server
- [React](#react): a browser app with no server of its own
- [Your backend](#your-backend): check access, verify tokens, receive webhooks

## Next.js

Next.js 16 or later, App Router. In Connect, create a **Web app** with the redirect address `http://localhost:3000/auth/callback` and the sign-out address `http://localhost:3000/`.

`.env.local`

```bash
DHURI_ISSUER=https://one-api.dhuritech.com/oidc/env_your_environment
DHURI_CLIENT_ID=your_client_id
DHURI_CLIENT_SECRET=your_client_secret
DHURI_APP_URL=http://localhost:3000
```

`lib/dhuri.ts`

```ts
import { dhuri } from '@dhuri/one/nextjs';

export const { handlers, proxy, getUser, requireUser, getAccessToken, getMe } = dhuri();
```

`app/auth/[action]/route.ts`

```ts
import { handlers } from '@/lib/dhuri';

export const { GET, POST } = handlers;
```

`proxy.ts`, which keeps people signed in

```ts
export { proxy } from '@/lib/dhuri';

export const config = { matcher: ['/((?!_next/|favicon.ico|.*\\.(?:png|jpg|svg|css|js)$).*)'] };
```

A protected page, `app/account/page.tsx`

```tsx
import { requireUser } from '@/lib/dhuri';

export default async function Account() {
  const user = await requireUser({ returnTo: '/account' });
  return (
    <form action="/auth/sign-out" method="post">
      <p>Signed in as {user.email}</p>
      <button>Sign out</button>
    </form>
  );
}
```

Link to `/auth/sign-in?returnTo=/account` to sign people in. Sign-out is a form, so that another site can't sign your users out.

| Function | Gives |
|---|---|
| `getUser()` | The signed-in person, or `null` |
| `requireUser()` | The signed-in person. Anyone else goes to sign-in first |
| `getAccessToken()` | A token for your own backend |
| `getMe()` | Roles, permissions and plan features as they are now |

In production `DHURI_APP_URL` is required. `DHURI_COOKIE_SECRET` (32 characters or more) is optional; set it if you want to change the client secret without signing people out.

## React

In Connect, create a **Browser app** with the redirect and sign-out address `http://localhost:5173/`, including the last `/`. Browser apps have no secret.

```tsx
import { DhuriProvider, useDhuri, useUser } from '@dhuri/one/react';

function App() {
  return (
    <DhuriProvider issuer={import.meta.env.VITE_DHURI_ISSUER} clientId={import.meta.env.VITE_DHURI_CLIENT_ID}>
      <Account />
    </DhuriProvider>
  );
}

function Account() {
  const { status, user } = useUser();
  const { signIn, signOut } = useDhuri();
  if (status === 'loading') return null;
  if (status === 'signed-out') return <button onClick={() => signIn()}>Sign in</button>;
  return <button onClick={() => signOut()}>Sign out {user.email}</button>;
}
```

Tokens stay in the tab and are gone when it closes. Send `await getAccessToken()` to your backend as `Authorization: Bearer …` and [verify it there](#verify-a-token).

## Showing what someone can do

```ts
import { can, hasFeature } from '@dhuri/one';

can(user, 'invoices:write');
hasFeature(user, 'exports');
```

Hiding a button is not access control. Check again on your server before doing the thing.

## Your backend

These need no framework. They run on Node 20.9 or later and on other runtimes with `fetch` and Web Crypto.

### Check access

Create a secret key under **API keys** and keep it in `DHURI_SECRET_KEY`. It never belongs in a browser.

```ts
import { Dhuri } from '@dhuri/one';

const dhuri = new Dhuri();
const { allowed, reason } = await dhuri.check({ user: user.id, permission: 'invoices:write' });
```

`recordUsage()` counts a metered feature, and `get`, `post`, `put`, `patch` and `delete` reach the rest of the API with types. A refused request throws `DhuriError` with a `code` and a `requestId`.

### Verify a token

```ts
import { DhuriTokenVerifier } from '@dhuri/one';

const verifier = new DhuriTokenVerifier({ issuer: process.env.DHURI_ISSUER!, clientId: process.env.DHURI_CLIENT_ID! });
const user = await verifier.verifyRequest(request); // null unless the token is genuine, current and for this app
```

### Receive webhooks

```ts
import { DhuriWebhooks } from '@dhuri/one';

const webhooks = new DhuriWebhooks({ secret: process.env.DHURI_WEBHOOK_SECRET! });

export async function POST(request: Request) {
  const event = await webhooks.read(request).catch(() => null);
  if (!event) return new Response(null, { status: 400 });
  // The same event can arrive twice: remember event.id.
  return new Response(null, { status: 204 });
}
```

## License

Apache-2.0
