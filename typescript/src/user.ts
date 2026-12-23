import type { JWTPayload } from 'jose';

/** `true` or `false` for an on/off feature; the cap, or `'unlimited'`, for a counted one. */
export type Feature = boolean | number | 'unlimited' | null;

export interface PlanAccess {
  plan: string;
  name: string;
  /** `active` while the plan is held; `past_due` when it ended unpaid and paying still restores it. */
  status: string;
  startsAt: string | null;
  /** Null when the plan has no end. */
  endsAt: string | null;
  renews: boolean;
  graceEndsAt: string | null;
}

export interface DhuriUser {
  /** Dhuri's id for the person, `usr_…`. */
  id: string;
  /** Your own id for them, when you have set one. */
  externalId: string | null;
  email: string | null;
  emailVerified: boolean;
  name: string | null;
  /** The team they are acting for, when sign-in named one. */
  teamId: string | null;
  environmentId: string | null;
  roles: string[];
  permissions: string[];
  plans: string[];
  features: Record<string, Feature>;
  planAccess: PlanAccess[];
  /** The metadata fields you chose to include in tokens. */
  metadata: Record<string, unknown>;
  /**
   * True when the person has too many permissions or features to fit in a token. `can()` and `hasFeature()`
   * then answer false; ask the API with `check()` instead.
   */
  accessOmitted: boolean;
}

const text = (value: unknown): string | null => (typeof value === 'string' ? value : null);
const list = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
const record = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};

function plan(value: unknown): PlanAccess {
  const p = record(value);
  return {
    plan: text(p.plan) ?? '',
    name: text(p.name) ?? '',
    status: text(p.status) ?? '',
    startsAt: text(p.starts_at),
    endsAt: text(p.ends_at),
    renews: p.renews === true,
    graceEndsAt: text(p.grace_ends_at),
  };
}

/** Reads the claims of a token that has already been verified. */
export function userFromClaims(claims: JWTPayload): DhuriUser {
  return {
    id: claims.sub ?? '',
    externalId: text(claims.external_id),
    email: text(claims.email),
    emailVerified: claims.email_verified === true,
    name: text(claims.name),
    teamId: text(claims.team_id),
    environmentId: text(claims.env),
    roles: list(claims.roles),
    permissions: list(claims.permissions),
    plans: list(claims.plans),
    features: record(claims.features) as Record<string, Feature>,
    planAccess: Array.isArray(claims.plan_access) ? claims.plan_access.map(plan) : [],
    metadata: record(claims.meta),
    accessOmitted: typeof claims.ent_ref === 'string',
  };
}

type Access = Pick<DhuriUser, 'permissions' | 'features'> | null | undefined;

function grants(held: string, wanted: string): boolean {
  if (held === wanted) return true;
  const have = held.split(':');
  const want = wanted.split(':');
  for (let i = 0; i < have.length; i++) {
    if (have[i] === '*' && i === have.length - 1) return want.length >= have.length;
    if (i >= want.length || (have[i] !== '*' && have[i] !== want[i])) return false;
  }
  return have.length === want.length;
}

/**
 * Whether the person holds a permission, wildcards included: `orders:*` covers `orders:create`.
 * Good for deciding what to show. Enforce it again on the server.
 */
export function can(user: Access, permission: string): boolean {
  return !!user && user.permissions.some((held) => grants(held, permission));
}

/** Whether the person's plan includes a feature. A counted feature counts as included when its cap is above zero. */
export function hasFeature(user: Access, feature: string): boolean {
  const value = user && Object.hasOwn(user.features, feature) ? user.features[feature] : null;
  return value === true || value === 'unlimited' || (typeof value === 'number' && value > 0);
}
