import { describe, expect, it } from 'vitest';
import { DhuriWebhookError, DhuriWebhooks } from '../src/index.js';

const secret = 'whsec_0123456789abcdef0123456789abcdef';
const body = '{"id":"evt_1","type":"plan.assigned","data":{"note":"नेपाल"}}';
const webhooks = new DhuriWebhooks({ secret });
const now = new Date(1_790_531_125_000);
const at = (seconds: number) => new Date(now.getTime() + seconds * 1000);

describe('webhook deliveries', () => {
  it('match the signature the platform produces', async () => {
    expect(await webhooks.sign('{}', new Date(1_700_000_000_000)))
      .toBe('t=1700000000,v1=0fca9f08dbc39196bdaeab06f9dfd51d4ec8ff78891eaa65e01177bbec862b61');
  });

  it('are accepted when genuine', async () => {
    expect(await webhooks.check(body, await webhooks.sign(body, now), now)).toBeNull();
    const request = new Request('https://app.example.com/webhooks', {
      method: 'POST', body, headers: { 'Dhuri-Signature': await webhooks.sign(body) },
    });
    expect((await webhooks.read(request)).type).toBe('plan.assigned');
  });

  it('are refused when the body changed', async () => {
    expect(await webhooks.check(`${body} `, await webhooks.sign(body, now), now)).toBe('signature does not match');
  });

  it('are refused when signed with another secret', async () => {
    const other = new DhuriWebhooks({ secret: 'whsec_other' });
    expect(await webhooks.check(body, await other.sign(body, now), now)).toBe('signature does not match');
  });

  it('are refused when replayed later, or with the time changed', async () => {
    const signature = await webhooks.sign(body, now);
    expect(await webhooks.check(body, signature, at(301))).toBe('timestamp outside tolerance (301s)');
    expect(await webhooks.check(body, signature.replace(/t=\d+/, `t=${now.getTime() / 1000 + 301}`), at(301)))
      .toBe('signature does not match');
  });

  it('may be a little late, or from a clock that is ahead', async () => {
    const signature = await webhooks.sign(body, now);
    expect(await webhooks.check(body, signature, at(299))).toBeNull();
    expect(await webhooks.check(body, signature, at(-299))).toBeNull();
    expect(await webhooks.check(body, signature, at(-301))).toBe('timestamp outside tolerance (-301s)');
    expect(await new DhuriWebhooks({ secret, tolerance: 60 }).check(body, signature, at(61))).toMatch(/outside tolerance/);
  });

  it.each([
    [null, 'no Dhuri-Signature header'],
    ['', 'no Dhuri-Signature header'],
    ['t=soon,v1=ab', 'malformed timestamp'],
    ['v1=ab', 'no timestamp in signature header'],
    [`t=${now.getTime() / 1000}`, 'no v1 signature'],
    [`t=${now.getTime() / 1000},v1=zz`, 'signature does not match'],
  ])('with the header %j are refused', async (header, reason) => {
    expect(await webhooks.check(body, header, now)).toBe(reason);
  });

  it('throw when they are not to be trusted', async () => {
    await expect(webhooks.verify(body, null)).rejects.toBeInstanceOf(DhuriWebhookError);
  });

  it('need a secret', () => {
    expect(() => new DhuriWebhooks({ secret: undefined })).toThrow(/signing secret/);
  });
});
