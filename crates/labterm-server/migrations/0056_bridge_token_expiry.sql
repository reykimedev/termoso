-- API bridge and keyd tokens expire after a year (session::BRIDGE_TTL) instead of
-- twenty. Tokens issued before get a year from this migration, so nothing stops at once.
UPDATE sessions
   SET expires_at = LEAST(expires_at, now() + interval '365 days')
 WHERE bridge_id IS NOT NULL AND revoked_at IS NULL;
