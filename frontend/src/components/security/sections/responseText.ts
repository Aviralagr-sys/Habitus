import type { ResponseStatus } from '../../../types/api';

export const RESPONSE_WORD: Record<ResponseStatus, string> = {
  proposed: 'Waiting for your approval',
  approved: 'Approved, waiting for the laptop to pick it up',
  dispatched: 'Sent to the laptop, waiting for the result',
  completed: 'Done',
  failed: 'Did not complete',
  rejected: 'Rejected',
  expired: 'Expired without being run',
  cancelled: 'Cancelled',
};
export const OUTCOME_TEXT: Record<string, string> = {
  done: 'Completed.', error: 'The laptop could not do it.', no_match: 'No matching program was running.', no_report: 'The laptop never reported back, so the result is unknown.',
  refused_protected: 'Refused on the laptop: that program is protected.', refused_trusted: 'Refused on the laptop: that program is a trusted, signed one.',
  refused_mismatch: 'Refused on the laptop: a program with that name is running from a different place or with a different signature, so it was left alone.',
};
