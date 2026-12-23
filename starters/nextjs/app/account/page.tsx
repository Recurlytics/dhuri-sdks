import { can } from '@dhuri/one';
import { requireUser } from '@/lib/dhuri';

export default async function Account() {
  const user = await requireUser({ returnTo: '/account' });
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
      <form action="/auth/sign-out" method="post">
        <button className="button secondary">Sign out</button>
      </form>
    </>
  );
}
