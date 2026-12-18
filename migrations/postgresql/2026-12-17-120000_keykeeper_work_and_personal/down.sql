DROP TABLE keykeeper_sorted_items;
DROP TABLE keykeeper_cipher_creators;
DROP TABLE keykeeper_work_sites;
DROP INDEX collections_keykeeper_own_member;
ALTER TABLE collections DROP COLUMN keykeeper_own_email;
ALTER TABLE collections DROP COLUMN keykeeper_own_member;
