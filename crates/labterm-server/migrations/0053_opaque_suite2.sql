-- CNSA 2.0 sign-in (decision 0003, issue #391): a second OPAQUE record per
-- account in suite 2 (OPRF P384-SHA384, 3DH over P-384, combined key
-- stretching), next to the suite 1 record until the suite-1-only clients have
-- aged out. wrapped_private_key2 holds the same account secret as
-- wrapped_private_key, wrapped under the suite 2 account KEK
-- (HKDF-SHA-384 of the suite 2 export key, label labterm/v2/account-kek).
-- Both are NULL together: the server never stores one without the other.
ALTER TABLE users
    ADD COLUMN opaque_record2 bytea,
    ADD COLUMN wrapped_private_key2 text,
    ADD CONSTRAINT users_opaque_suite2_pair
        CHECK ((opaque_record2 IS NULL) = (wrapped_private_key2 IS NULL));
