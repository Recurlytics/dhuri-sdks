import Link from 'next/link';
import { getUser } from '@/lib/dhuri';

export default async function Home() {
  const user = await getUser();
  return (
    <>
      <h1>Your app</h1>
      {user ? (
        <>
          <p>Signed in as {user.email}.</p>
          <Link className="button" href="/account">Open your account</Link>
        </>
      ) : (
        <>
          <p>Sign in to see your account and what you can do.</p>
          {/* A plain link: sign-in leaves the app, so it must not be prefetched. */}
          <a className="button" href="/auth/sign-in?returnTo=/account">Sign in</a>
        </>
      )}
    </>
  );
}
