/**
 * Verifier policy — `HAP-verifier-policy` (protocol.md → *Owner Signatures*
 * → *Verifier policy*, new in v0.8, specification-led).
 *
 * The relying party's own, declarative statement of what it demands of a
 * ticket (or projection) before acting on or trusting it. Every present
 * line is a conjunct; an unmet line is a refusal naming the line and its
 * code; absent lines impose nothing. The policy is never sent to the
 * Authority Server.
 */

import { HapError, type HapErrorCode } from './errors';
import type { Mandate, OwnerSignatureBinding } from './types';
import type { TicketPayload } from './ticket';
import { verifyTicketSignature, verifyTicketApprovals, approvalsSufficient } from './ticket';
import { verifyTicketProjection, verifyProjectionOwner, type TicketProjection } from './ticket-projection';
import { verifyMandateSignature } from './mandate';
import { verifyOwnerSignatures, bindingRank, BINDING_RANK } from './owner-signature';

export interface VerifierPolicy {
  typ: 'HAP-verifier-policy';
  version: string;
  trusted_issuers?: string[];
  min_binding?: OwnerSignatureBinding | string;
  required_owners?: string[];
  profile_hashes?: Record<string, string>;
  action_types?: string[];
  freshness_seconds?: number;
  required_fields?: string[];
  require_approval_signature?: boolean;
}

/** A refusal naming the policy line that failed. */
export class PolicyError extends HapError {
  constructor(public readonly line: keyof VerifierPolicy, code: HapErrorCode, message: string) {
    super(code, `${line}: ${message}`);
    this.name = 'PolicyError';
  }
}

export interface PolicyInput {
  /** The complete ticket, where the relying party holds it. */
  ticket?: TicketPayload;
  /** Or the projection, where only the public view was served. */
  projection?: TicketProjection;
  /** The mandate the artifact chains to, where the policy needs it
   * (`min_binding`, `required_owners`, `profile_hashes`, `require_approval_signature`). */
  mandate?: Mandate;
  now?: number;
  /** The relying party acts on the artifact (freshness applies to `valid_until`). */
  asAuthorization?: boolean;
  /**
   * Whether the ticket's action exceeded a cap in the mandate's
   * `above_cap_caps`, or lacks the field such a cap reads (which counts as
   * above it). Which execution-context field a cap reads is declared by the
   * profile (`boundType.of`), so only the caller can tell.
   *
   * `require_approval_signature` needs it in one case: a `review` mandate that
   * carries above-cap fields. Left out there, the ticket passes only if it
   * carries the approvers' signatures as well; otherwise the line refuses and
   * says so. Under `review_above_cap` a ticket that names a proposal is above
   * the cap by itself and this value is not consulted; `true` on a ticket
   * that names none is refused.
   */
  aboveCap?: boolean;
}

/**
 * Evaluate a policy (protocol.md → *Verifier policy*, "Evaluation"). The
 * artifact's own signature is verified first under `trusted_issuers` where
 * present, else under any resolvable issuer.
 * @throws PolicyError with the line and the code the table assigns.
 */
export async function evaluateVerifierPolicy(policy: VerifierPolicy, input: PolicyInput): Promise<void> {
  if (policy.typ !== 'HAP-verifier-policy') {
    throw new HapError('POLICY_UNMET', 'policy document must carry typ "HAP-verifier-policy"');
  }
  const artifact = input.ticket ?? input.projection;
  if (!artifact) throw new HapError('POLICY_UNMET', 'no ticket or projection to evaluate');
  const now = input.now ?? Math.floor(Date.now() / 1000);

  // trusted_issuers — an unlisted issuer, or a signature that does not verify
  // under the listed key, is reported as INVALID_SIGNATURE on purpose.
  try {
    if (input.ticket) {
      await verifyTicketSignature(input.ticket, { trustedIssuers: policy.trusted_issuers });
    } else if (input.projection) {
      await verifyTicketProjection(input.projection, { trustedIssuers: policy.trusted_issuers, now, asAuthorization: input.asAuthorization });
    }
    if (input.mandate) {
      await verifyMandateSignature(input.mandate, { trustedIssuers: policy.trusted_issuers });
    }
  } catch (err) {
    const code = err instanceof HapError ? err.code : 'INVALID_SIGNATURE';
    throw new PolicyError(code === 'POLICY_UNMET' ? 'freshness_seconds' : 'trusted_issuers', code, (err as Error).message);
  }

  // Owner signatures on the mandate — verified once, used by two lines.
  let verifiedOwnerDids: Map<string, string> | undefined; // did → binding
  const needOwners = policy.min_binding !== undefined || policy.required_owners !== undefined;
  if (needOwners) {
    verifiedOwnerDids = new Map();
    if (input.mandate) {
      try {
        const entries = await verifyOwnerSignatures(input.mandate);
        for (const e of entries) verifiedOwnerDids.set(e.did, e.binding ?? 'raw');
        if (input.projection?.owner) await verifyProjectionOwner(input.projection, input.mandate);
      } catch (err) {
        throw new PolicyError('min_binding', 'OWNER_SIGNATURE_REQUIRED', `no verifiable owner signature: ${(err as Error).message}`);
      }
    }
  }

  if (policy.min_binding !== undefined) {
    const minRank = BINDING_RANK[policy.min_binding as OwnerSignatureBinding];
    if (minRank === undefined) {
      throw new PolicyError('min_binding', 'OWNER_SIGNATURE_REQUIRED', `unknown binding "${policy.min_binding}" — satisfies no minimum`);
    }
    const best = Math.max(-1, ...[...verifiedOwnerDids!.values()].map(bindingRank));
    if (best < minRank) {
      throw new PolicyError('min_binding', 'OWNER_SIGNATURE_REQUIRED', `no verified owner signature at binding >= "${policy.min_binding}"`);
    }
  }

  if (policy.required_owners !== undefined) {
    for (const did of policy.required_owners) {
      if (!verifiedOwnerDids!.has(did)) {
        throw new PolicyError('required_owners', 'OWNER_SIGNATURE_REQUIRED', `no verified owner signature by ${did}`);
      }
    }
  }

  if (policy.profile_hashes !== undefined) {
    const mandate = input.mandate;
    if (!mandate) throw new PolicyError('profile_hashes', 'PROFILE_HASH_MISMATCH', 'the mandate is needed to check profile_hashes');
    const expected = policy.profile_hashes[mandate.payload.profile_id];
    if (expected === undefined) {
      throw new PolicyError('profile_hashes', 'PROFILE_HASH_MISMATCH', `profile ${mandate.payload.profile_id} is not listed`);
    }
    if (expected !== mandate.payload.profile_hash) {
      throw new PolicyError('profile_hashes', 'PROFILE_HASH_MISMATCH', `profile_hash differs from the listed one for ${mandate.payload.profile_id}`);
    }
    if (mandate.payload.mandate_id !== artifact.mandateId) {
      throw new PolicyError('profile_hashes', 'PROFILE_HASH_MISMATCH', 'the mandate supplied is not the one the artifact names');
    }
  }

  if (policy.action_types !== undefined && !policy.action_types.includes(artifact.actionType)) {
    throw new PolicyError('action_types', 'POLICY_UNMET', `actionType ${artifact.actionType} is not in the listed set`);
  }

  if (policy.freshness_seconds !== undefined) {
    if (now - artifact.timestamp > policy.freshness_seconds) {
      throw new PolicyError('freshness_seconds', 'POLICY_UNMET', `ticket is ${now - artifact.timestamp}s old, policy allows ${policy.freshness_seconds}s`);
    }
    if (input.projection && input.asAuthorization && now > input.projection.valid_until) {
      throw new PolicyError('freshness_seconds', 'POLICY_UNMET', 'projection presented after valid_until');
    }
  }

  if (policy.required_fields !== undefined) {
    const ctx = input.ticket?.executionContext ?? input.projection?.executionContext ?? {};
    for (const f of policy.required_fields) {
      if (ctx[f] === undefined) {
        throw new PolicyError('required_fields', 'POLICY_UNMET', `execution-context field ${f} is not ${input.ticket ? 'present' : 'disclosed'}`);
      }
    }
  }

  if (policy.require_approval_signature) {
    await checkApprovalSignatures(input);
  }
}

/**
 * `require_approval_signature`: the ticket carries a verifiable signature for
 * each decision it rests on. Which decisions those are follows from the signed
 * mode, never from which signatures the ticket happens to carry:
 *
 * - `review`: the Mandate Owner's, always; above a cap the approvers' too.
 * - `review_above_cap`: the approvers'. A proposal exists only above a cap
 *   (*Commitment Modes*, rule 6), so naming one is being above it. A ticket
 *   that names none was issued below the caps and rests on no decision.
 * - `automatic`: none.
 */
async function checkApprovalSignatures(input: PolicyInput): Promise<void> {
  const refuse = (message: string) => new PolicyError('require_approval_signature', 'APPROVAL_SIGNATURE_REQUIRED', message);
  const { ticket, mandate } = input;
  if (!ticket || !mandate) throw refuse('the complete ticket and its mandate are needed to verify approvals');

  const { commitment_mode: mode, above_cap_approvers: capApprovers } = mandate.payload;
  const namesProposal = ticket.proposalId !== undefined;
  if (!namesProposal && mode !== 'review' && input.aboveCap !== true) return;

  let verified;
  try {
    verified = await verifyTicketApprovals(ticket, mandate);
  } catch (err) {
    throw refuse((err as Error).message);
  }

  const aboveCap = mode === 'review_above_cap' && namesProposal ? true : input.aboveCap;
  if (aboveCap === undefined && mode === 'review' && capApprovers !== undefined) {
    // Unknown. Signatures for both decisions satisfy either answer.
    if (approvalsSufficient(mandate, verified, true)) return;
    if (approvalsSufficient(mandate, verified, false)) {
      throw refuse(
        "the ticket carries the Mandate Owner's approval but not enough above-cap approvals, and the mandate has above-cap caps: " +
          'pass aboveCap (true or false) to say whether the action exceeded one',
      );
    }
  }
  if (!approvalsSufficient(mandate, verified, aboveCap ?? false)) {
    throw refuse('the ticket lacks a verifiable signature for each decision it rests on');
  }
}
