-- Run this on the live database just before going back from 4.0 to 3.0.0.
-- Version 3 lets anyone accept an invitation without proving the address, so open invitations must end first.
-- Accounts with two-step sign-in need nothing: version 3 cannot sign them in (see core/migrations.py).
BEGIN;
UPDATE org_invitations SET status = 'cancelled' WHERE status = 'pending';
-- Version 3 shows people the targets and scores of scans they ran for an organization they have left.
UPDATE scan_history s SET user_id = NULL
 WHERE s.org_id IS NOT NULL AND s.user_id IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = s.org_id AND m.user_id = s.user_id);
COMMIT;
