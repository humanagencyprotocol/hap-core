/**
 * `boundActionTypes` — which action types' tickets count toward a cumulative
 * bound's running total, for a gateway's own usage DISPLAY only.
 *
 * Cumulative enforcement itself moved to the Authority Server exclusively in
 * v0.7 (protocol.md → *Enforcement Authority*; *Migration from v0.6* semantic
 * change 9: "Local cumulative enforcement is removed, not merely
 * deprecated"). `boundActionTypes` survives as a pure, exported helper
 * because a gateway still needs to partition totals for DISPLAY the same way
 * the Authority Server partitions them for enforcement — the two must not
 * disagree about what a number means, even though only the AS decides
 * whether it refuses.
 *
 * (Previously pinned alongside the now-removed local cumulative-enforcement
 * tests in cumulative-partition.test.ts / cumulative-action-type.test.ts /
 * cumulative-path.test.ts — those exercised `gatekeeper.verify()` refusing on
 * a cumulative bound from its own records, which is no longer something this
 * package does.)
 */
import { describe, it, expect } from 'vitest';
import { boundActionTypes } from '../src/gatekeeper';
import type { ProfileBoundsField } from '../src/types';

describe('boundActionTypes', () => {
  const f = (def: Partial<ProfileBoundsField>) => def as ProfileBoundsField;

  it('declared appliesTo wins', () => {
    expect(boundActionTypes('anything', f({ appliesTo: ['order'], boundType: { kind: 'cumulative_sum', of: 'value', window: 'daily' } })))
      .toEqual(['order']);
  });

  it('an undeclared count bound governs every action type, whatever its name', () => {
    // The name is never read (Bounds Schema rule 3): `delete_daily_max` without
    // appliesTo is not narrowed to "delete", and `booking_daily_max` is not
    // narrowed to "booking" (which once skipped calendar's limit for every write).
    for (const name of ['delete_daily_max', 'booking_daily_max', 'post_monthly_max', 'transaction_count_daily_max', 'limit']) {
      expect(boundActionTypes(name, f({ boundType: { kind: 'cumulative_count', window: 'daily' } })), name).toBeUndefined();
    }
  });

  it('an undeclared sum governs every action type', () => {
    expect(boundActionTypes('amount_daily_max', f({ boundType: { kind: 'cumulative_sum', of: 'amount', window: 'daily' } }))).toBeUndefined();
    expect(boundActionTypes('spend_monthly_max', f({ boundType: { kind: 'cumulative_sum', of: 'amount', window: 'monthly' } }))).toBeUndefined();
  });

  it('two bounds with the same declaration select the same action types, whatever their names', () => {
    const def = f({ appliesTo: ['write'], boundType: { kind: 'cumulative_count', window: 'daily' } });
    expect(boundActionTypes('delete_daily_max', def)).toEqual(boundActionTypes('write_daily_max', def));
  });
});
