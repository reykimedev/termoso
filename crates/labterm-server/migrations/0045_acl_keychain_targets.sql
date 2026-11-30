-- Keys and credentials (identities) get access rules of their own, like
-- hosts and groups. Clients combine an item's own rule with the rule it gets
-- from the hosts that use it (the stricter wins); the server keeps refusing
-- writes on directly ruled items below `edit`.
ALTER TABLE entity_acl DROP CONSTRAINT entity_acl_entity_kind_check;
ALTER TABLE entity_acl ADD CONSTRAINT entity_acl_entity_kind_check
    CHECK (entity_kind IN ('group', 'host', 'ssh_key', 'identity'));
