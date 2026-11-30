-- Snippets and snippet packages get access rules too. A package rule covers
-- the snippets and packages inside it, like a group rule covers its hosts.
ALTER TABLE entity_acl DROP CONSTRAINT entity_acl_entity_kind_check;
ALTER TABLE entity_acl ADD CONSTRAINT entity_acl_entity_kind_check
    CHECK (entity_kind IN ('group', 'host', 'ssh_key', 'identity', 'snippet', 'snippet_package'));
