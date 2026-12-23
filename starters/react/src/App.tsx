import { can, useDhuri, useUser } from '@dhuri/one/react';

export function App() {
  const { status, user, error } = useUser();
  const { signIn, signOut } = useDhuri();

  if (status === 'loading') return <p>Loading…</p>;
  if (status === 'signed-out') {
    return (
      <>
        <h1>Your app</h1>
        <p role={error ? 'alert' : undefined}>{error?.message ?? 'Sign in to see your account and what you can do.'}</p>
        <button className="button" onClick={() => signIn()}>Sign in</button>
      </>
    );
  }
  return (
    <>
      <h1>{user.name ?? user.email}</h1>
      <dl>
        <dt>Email</dt><dd>{user.email}</dd>
        <dt>Roles</dt><dd>{user.roles.join(', ') || 'None yet'}</dd>
        <dt>Plans</dt><dd>{user.plans.join(', ') || 'None yet'}</dd>
      </dl>
      <h2>Access check</h2>
      {can(user, 'reports:read') ? (
        <p className="allowed">You can read reports.</p>
      ) : (
        <p>You can&rsquo;t read reports yet. Give a role the permission <code>reports:read</code>, assign it to yourself, then sign in again.</p>
      )}
      <button className="button secondary" onClick={() => signOut()}>Sign out</button>
    </>
  );
}
