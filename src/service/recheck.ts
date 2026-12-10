import { policyOf } from '../custody/docket.js';
import { reviewMinute, type MinuteReview } from '../custody/review.js';
import type { Policy } from '../custody/case.js';

/**
 * Duty-officer minute recheck: read every incoming seal book, reconstruct the
 * actual predecessor relationships inside the reviewed minute, report item
 * whereabouts and receipt effectiveness, and isolate seal-destination disputes
 * with the exact businesses they block.
 *
 * The result is independent of the order in which the packet files were passed:
 * packets are canonicalized by content digest and chain order is derived from
 * the carried credentials with deterministic id tie-breaks.
 */
export function recheckMinute(inputs: readonly Buffer[], inputPolicy: Policy, minute: number): MinuteReview {
  return reviewMinute(inputs, policyOf(inputPolicy), minute);
}
