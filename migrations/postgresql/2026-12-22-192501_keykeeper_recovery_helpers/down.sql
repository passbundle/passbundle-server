DROP TABLE keykeeper_helper_rounds;
DROP TABLE keykeeper_helper_handles;
DROP TABLE keykeeper_helper_requests;
DROP TABLE keykeeper_family_helper_choices;
DROP TABLE keykeeper_helper_challenges;
DROP TABLE keykeeper_recovery_helpers;
DROP TABLE keykeeper_helper_keys;
ALTER TABLE keykeeper_account_recovery DROP COLUMN helper_list_counter;
ALTER TABLE keykeeper_account_recovery DROP COLUMN helper_list;
