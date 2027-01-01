/**
 * Verifier policy, line `require_approval_signature` (protocol.md → *Verifier
 * policy*): which tickets need which approval signatures, per signed mode, and
 * what happens when the caller does not say whether the action was above a cap.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as ed from '@noble/ed25519';
import { encodeDidKey } from '../src/did-key';
import { signMandate } from '../src/mandate';
import { signTicket, type TicketPayload } from '../src/ticket';
import { signApproval, type ApprovalObject } from '../src/owner-signature';
import { evaluateVerifierPolicy, PolicyError, type VerifierPolicy } from '../src/verifier-policy';
import type { Mandate, MandatePayload } from '../src/types';

const POLICY: VerifierPolicy = { typ: 'HAP-verifier-policy', version: '0.8', require_approval_signature: true };
const HASH = (c: string) => 'sha256:' + c.repeat(64);

interface Person { key: Uint8Array; did: string }
async function person(): Promise<Person> {
  const key = ed.utils.randomPrivateKey();
  return { key, did: encodeDidKey(await ed.getPublicKeyAsync(key)) };
}

let as: Person, owner: Person, ann: Person, ben: Person;
beforeAll(async () => {
  [as, owner, ann, ben] = await Promise.all([person(), person(), person(), person()]);
});

async function mandate(mode: MandatePayload['commitment_mode'], aboveCapApprovals?: number, over: Partial<MandatePayload> = {}): Promise<Mandate> {
  return signMandate({
    mandate_id: 'm-1', version: '0.8', profile_id: 'charge@0.7', bounds_hash: HASH('1'), scope_hash: HASH('2'),
    execution_context_hash: HASH('3'), profile_hash: HASH('5'), issuer: as.did, mandate_owners: [{ did: owner.did }],
    gate_content_hashes: { intent: HASH('4') }, commitment_mode: mode, issued_at: 1, expires_at: 2_000_000_000,
    ...(aboveCapApprovals !== undefined
      ? { above_cap_caps: { amount_max: 1000 }, above_cap_approvers: [owner.did, ann.did, ben.did], above_cap_approvals: aboveCapApprovals }
      : {}),
    ...over,
  }, as.key);
}

async function approve(by: Person, n: string) {
  const approval: ApprovalObject = {
    typ: 'HAP-approval', version: '0.8', approver_did: by.did, proposal_id: 'p-1', mandate_id: 'm-1',
    action: 'pay', action_type: 'charge', decision: 'commit', content_hash: HASH('7'), proposal_content_hash: HASH('7'), decided_at: 10, nonce: n,
  };
  return { alg: 'EdDSA' as const, signature: await signApproval(approval, by.key), nonce: n, decided_at: 10 };
}

async function ticket(opts: { proposal?: boolean; ownerSigned?: boolean; approvers?: Person[]; amount?: number; over?: Partial<TicketPayload> }): Promise<TicketPayload> {
  return signTicket({
    id: 't-1', mandateId: 'm-1', groupId: null, boundsHash: HASH('1'), profileId: 'charge@0.7', action: 'pay', actionType: 'charge',
    executionContext: { amount: opts.amount ?? 5000 }, limits: {}, version: '0.8', issuer: as.did, timestamp: 11,
    ...(opts.proposal ? { proposalId: 'p-1', proposalContentHash: HASH('7') } : { idempotencyKey: 'k-1' }),
    ...(opts.ownerSigned ? { approvalSignature: await approve(owner, 'o') } : {}),
    ...(opts.approvers
      ? { approvalSignatures: await Promise.all(opts.approvers.map(async (a, i) => ({ approver_did: a.did, ...(await approve(a, `a${i}`)) }))) }
      : {}),
    ...opts.over,
  } as Omit<TicketPayload, 'signature'>, as.key);
}

const check = (m: Mandate, t: TicketPayload, aboveCap?: boolean) =>
  evaluateVerifierPolicy(POLICY, { ticket: t, mandate: m, now: 20, ...(aboveCap === undefined ? {} : { aboveCap }) });

async function refused(p: Promise<void>, message?: RegExp) {
  const err = await p.then(() => undefined, (e: unknown) => e);
  expect(err).toBeInstanceOf(PolicyError);
  expect((err as PolicyError).line).toBe('require_approval_signature');
  expect((err as PolicyError).code).toBe('APPROVAL_SIGNATURE_REQUIRED');
  if (message) expect((err as PolicyError).message).toMatch(message);
}

describe('require_approval_signature: review_above_cap', () => {
  it('a ticket that names a proposal and carries no signature is refused, whatever aboveCap says', async () => {
    const m = await mandate('review_above_cap', 1);
    const t = await ticket({ proposal: true });
    await refused(check(m, t));
    await refused(check(m, t, true));
    await refused(check(m, t, false));
  });

  it('enough approver signatures pass without aboveCap; the owner need not sign', async () => {
    await expect(check(await mandate('review_above_cap', 2), await ticket({ proposal: true, approvers: [ann, ben] }))).resolves.toBeUndefined();
  });

  it('fewer distinct approvers than above_cap_approvals are refused; the owner never counts', async () => {
    const two = await mandate('review_above_cap', 2);
    await refused(check(two, await ticket({ proposal: true, approvers: [ann] })));
    await refused(check(two, await ticket({ proposal: true, approvers: [ann, ann] })));
    await refused(check(two, await ticket({ proposal: true, approvers: [ann, owner] })));
    await refused(check(await mandate('review_above_cap', 1), await ticket({ proposal: true, ownerSigned: true })));
  });

  it('a ticket below the caps names no proposal and needs no signature', async () => {
    const m = await mandate('review_above_cap', 1);
    const t = await ticket({ amount: 5 });
    await expect(check(m, t)).resolves.toBeUndefined();
    await expect(check(m, t, false)).resolves.toBeUndefined();
  });

  it('a ticket that names no proposal is refused when the caller knows the action was above a cap', async () => {
    await refused(check(await mandate('review_above_cap', 1), await ticket({}), true));
  });
});

describe('require_approval_signature: review', () => {
  it('without above-cap fields: the owner signature decides, aboveCap is not needed', async () => {
    const m = await mandate('review');
    await expect(check(m, await ticket({ proposal: true, ownerSigned: true }))).resolves.toBeUndefined();
    await refused(check(m, await ticket({ proposal: true })));
  });

  it('a ticket that names no proposal is refused: nothing shows the owner decided', async () => {
    await refused(check(await mandate('review'), await ticket({})));
  });

  it('with above-cap fields, owner signature only: the answer depends on aboveCap, and unknown is refused with the way out', async () => {
    const m = await mandate('review', 1);
    const t = await ticket({ proposal: true, ownerSigned: true });
    await expect(check(m, t, false)).resolves.toBeUndefined();
    await refused(check(m, t, true));
    await refused(check(m, t), /pass aboveCap/);
  });

  it('with above-cap fields and both signatures: passes without aboveCap', async () => {
    const m = await mandate('review', 1);
    await expect(check(m, await ticket({ proposal: true, ownerSigned: true, approvers: [ann] }))).resolves.toBeUndefined();
  });

  it('with above-cap fields, one approver of two: refused when aboveCap is unknown', async () => {
    await refused(check(await mandate('review', 2), await ticket({ proposal: true, ownerSigned: true, approvers: [ann] })), /pass aboveCap/);
  });

  it('with above-cap fields, approvers only: refused for the missing owner signature, not for aboveCap', async () => {
    await refused(check(await mandate('review', 1), await ticket({ proposal: true, approvers: [ann] })), /lacks a verifiable signature/);
  });
});

describe('require_approval_signature: a signature that is there must verify', () => {
  it('an owner signature or an approver signature made over another proposal is refused', async () => {
    const over = { proposalId: 'p-2' };
    await refused(check(await mandate('review'), await ticket({ proposal: true, ownerSigned: true, over })), /does not verify/);
    await refused(check(await mandate('review_above_cap', 1), await ticket({ proposal: true, approvers: [ann], over })), /does not verify/);
  });

  it('a signature by another key under the approver\'s name is refused', async () => {
    const forged = { approver_did: ann.did, ...(await approve(ben, 'f')) };
    await refused(check(await mandate('review_above_cap', 1), await ticket({ proposal: true, over: { approvalSignatures: [forged] } })), /does not verify/);
  });

  it('an approver the mandate does not name is refused', async () => {
    const eve = await person();
    await refused(check(await mandate('review_above_cap', 1), await ticket({ proposal: true, approvers: [eve] })), /above_cap_approvers/);
  });
});

describe('require_approval_signature: the mandate must say what is needed', () => {
  it.each([
    ['an unknown mode', { commitment_mode: 'Review' }],
    ['no mode', { commitment_mode: undefined }],
    ['a count of zero', { above_cap_approvals: 0 }],
    ['no count', { above_cap_approvals: undefined }],
    ['caps without approvers', { above_cap_approvers: undefined, above_cap_approvals: undefined }],
    ['no owner', { mandate_owners: [] }],
  ])('%s is refused', async (_name, over) => {
    const clean = Object.fromEntries(Object.entries({ ...(await mandate('review_above_cap', 1)).payload, ...over }).filter(([, v]) => v !== undefined));
    const m = await signMandate(clean as unknown as MandatePayload, as.key);
    await refused(check(m, await ticket({ proposal: true })), /does not say which approvals/);
  });

  it('another mandate than the ticket\'s is refused, also when the ticket names no proposal', async () => {
    await refused(check(await mandate('automatic'), await ticket({ over: { mandateId: 'm-2' } })), /not the one the ticket/);
    await refused(check(await mandate('automatic'), await ticket({ over: { version: '0.7' } })), /not the one the ticket/);
  });

  it('aboveCap: true for a mandate without above-cap caps is refused and named', async () => {
    await refused(check(await mandate('automatic'), await ticket({}), true), /no above-cap caps/);
    await refused(check(await mandate('review'), await ticket({ proposal: true, ownerSigned: true }), true), /no above-cap caps/);
  });
});

describe('require_approval_signature: v0.7', () => {
  const v07 = { version: '0.7' as const };
  it.each([['listed approvers', () => [ann.did]], ['an empty approver list', () => [] as string[]]])(
    'review_above_cap with %s: a ticket that names a proposal is refused, one that names none passes',
    async (_name, approvers) => {
      const m = await mandate('review_above_cap', undefined, { ...v07, above_cap_caps: { amount_max: 1000 }, above_cap_approvers: approvers() });
      await refused(check(m, await ticket({ proposal: true, over: v07 })), /lacks a verifiable signature/);
      await expect(check(m, await ticket({ amount: 5, over: v07 }))).resolves.toBeUndefined();
    });
});

describe('require_approval_signature: automatic and inputs', () => {
  it('an automatic ticket needs no approval signature', async () => {
    await expect(check(await mandate('automatic'), await ticket({}))).resolves.toBeUndefined();
    await expect(check(await mandate('automatic'), await ticket({ proposal: true }))).resolves.toBeUndefined();
  });

  it('without the mandate the line cannot be checked and refuses', async () => {
    await refused(evaluateVerifierPolicy(POLICY, { ticket: await ticket({}), now: 20 }), /mandate are needed/);
  });
});
