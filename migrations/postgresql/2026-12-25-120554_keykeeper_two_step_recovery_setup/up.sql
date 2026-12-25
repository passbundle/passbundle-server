-- Keykeeper: a session to set up two-step login that the two-step recovery
-- code started, for someone a rule covers: the account's security stamp, a
-- hash of its two-step methods, and the code's hash as they were then. Its
-- save goes through only while all three still are (DESIGN.md, "The two-step
-- recovery code where a company requires two-step login").
ALTER TABLE two_step_setup_sessions ADD COLUMN recovery_stamp TEXT;
ALTER TABLE two_step_setup_sessions ADD COLUMN recovery_methods TEXT;
ALTER TABLE two_step_setup_sessions ADD COLUMN recovery_code TEXT;
