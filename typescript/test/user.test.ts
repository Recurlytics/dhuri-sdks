import { describe, expect, it } from 'vitest';
import { can, hasFeature } from '../src/index.js';
import { localPath } from '../src/urls.js';
import { userFromClaims } from '../src/user.js';

const user = (claims: object) => userFromClaims({ sub: 'usr_1', ...claims });

describe('can', () => {
  it.each([
    [['invoices:read'], 'invoices:read', true],
    [['invoices:read'], 'invoices:write', false],
    [['invoices:read'], 'invoices:read:all', false],
    [['invoices:*'], 'invoices:read', true],
    [['invoices:*'], 'invoices:read:all', true],
    [['invoices:*'], 'invoices', false],
    [['invoices:*:own'], 'invoices:read:own', true],
    [['invoices:*:own'], 'invoices:read:all', false],
    [[], 'invoices:read', false],
  ])('%j for %s is %s', (permissions, wanted, allowed) => {
    expect(can(user({ permissions }), wanted)).toBe(allowed);
  });

  it('allows nobody when nobody is signed in or the list was left out', () => {
    expect(can(null, 'a')).toBe(false);
    expect(can(user({ ent_ref: 'me/entitlements' }), 'a')).toBe(false);
  });
});

describe('hasFeature', () => {
  it('knows switches, limits and features that are not in the plan', () => {
    const u = user({ features: { on: true, off: false, seats: 5, none: 0, all: 'unlimited' } });
    expect(['on', 'off', 'seats', 'none', 'all', 'other', 'constructor'].map((f) => hasFeature(u, f)))
      .toEqual([true, false, true, false, true, false, false]);
  });
});

describe('localPath', () => {
  it.each(['//evil.example', '/\\evil.example', 'https://evil.example', 'javascript:alert(1)', '/\t/evil.example', '/a/..//evil.example', 'evil', '', null])(
    'refuses %j', (value) => expect(localPath(value)).toBe('/'));
  it('keeps a path of this site', () => expect(localPath('/a/b?c=//d#e')).toBe('/a/b?c=//d#e'));
});
