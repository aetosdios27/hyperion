// POST /api/waitlist: design-partner signups.
// Vercel Function (Node.js runtime, Web-standard fetch signature).
// All logic lives in ./_lib/waitlist.ts so it can be unit-tested.

import { handleWaitlist } from "./_lib/waitlist.js";

export default {
  fetch(request: Request): Promise<Response> {
    return handleWaitlist(request, process.env);
  },
};
