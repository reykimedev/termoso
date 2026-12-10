-- RDP sessions (`connect.rdp`): built-in roles that may open Telnet sessions
-- get RDP too, like new teams do (authz::BUILTIN_ROLES). Custom roles are left
-- for their team to decide.
UPDATE team_roles
SET permissions = array_append(permissions, 'connect.rdp')
WHERE builtin
  AND 'connect.telnet' = ANY(permissions)
  AND NOT ('connect.rdp' = ANY(permissions));
