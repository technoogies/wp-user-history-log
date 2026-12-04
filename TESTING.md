# Automated tests

GitHub Actions runs the test suite automatically for every pull request and every push to `main`. No local Docker setup is required to contribute or review a pull request.

The CI matrix covers:

- PHP 7.4 with WordPress 6.0, the plugin's declared minimums.
- PHP 8.3 with the latest stable WordPress release.
- Single-site and multisite WordPress authorization.
- PHP and JavaScript syntax.
- Unit-level source security invariants.
- WordPress integration tests using a real temporary MySQL database.
- Locked Composer dependency auditing.

## What the first tests protect

The suite checks that:

- direct web access remains blocked;
- no unauthenticated WordPress AJAX hooks are introduced;
- first-party plugin code does not add outbound HTTP calls except the GitHub Release update check (vendored Plugin Update Checker; public repo; no token);
- plugin activation creates its history table;
- sensitive profile history is encrypted at rest and still renders correctly;
- password changes store an event but no password value or hash;
- history output escapes HTML and script payloads;
- users cannot count another user's history without permission;
- username changes reject insufficient permissions and invalid nonces;
- subsite administrators cannot change network-global usernames while network super administrators can;
- failed username, mapping, nicename, or audit writes leave identity, history, and site_admins consistent;
- simulated history-clear and username-change insert, update, and commit failures leave records unchanged;
- a nontransactional history or users table configuration is detected and refused;
- historical search input, unique token hashes, and serialized token storage remain within fixed budgets;
- a historically matching user remains excluded when `exclude`, site membership, or another query restriction excludes that ID;
- tampered history ciphertext is rejected visibly;
- legacy CBC rows remain readable and are re-encrypted;
- key rotation keeps previous versions readable;
- an unknown key version fails visibly;
- administrators receive `manage_user_history` on activation, and account editors without that capability cannot clear history;
- default retention does not prune records, while an enabled window removes only eligible rows and writes a maintenance event;
- personal-data export returns decrypted history and the eraser retains records unless explicitly allowed;
- operator IP collection stays on by default and can be disabled;
- Settings retention defaults to 0, IP collection honors the Settings option after the constant, and Clear All Logs requires manage_user_history and a real transaction;
- account lock requires edit_users and edit_user, refuses self-lock and multisite super-admin lock, blocks login and application passwords, and migrates baba_user_locked once;
- login recording stays off by default, logs only existing-account failures, never stores passwords, encrypts non-searchable user-agents, follows collect_ip, and Log Out Everywhere requires edit_users and edit_user;
- new session tokens prefer a public client IP from CF-Connecting-IP, X-Real-IP, or the client address in X-Forwarded-For, and do not rewrite existing session rows; history and activity IPs stay on REMOTE_ADDR;
- dashboard access stays off by default, does not auto-enable when Remove Dashboard Access is present, requires manage_user_history and manage_options to enable, keeps AJAX unlocked unless opted in, and matches allowlist wildcards without treating them as registered admin pages;
- username restrictions stay off by default, do not auto-enable from Restrict Usernames, never rename existing accounts, apply to Change Username only when apply-to-admins is on, and expose user_history_validate_username;
- activity log stays off by default, records only enabled event groups, reuses the daily prune hook for both tables, refuses TRUNCATE, and requires manage_user_history for the page and transactional Clear Activity Log;
- a user can edit only their own nicename; editing another account still requires `edit_users` and `edit_user`, not a hard-coded administrator role slug;
- new accounts get a unique nicename from display name or first+last that is never the username; profile saves do not rewrite an existing nicename;
- Users → Rewrite matching nicenames posts from the GET users list, only counts, and the confirm step rewrites a nicename only when it still equals the username (including a-addavies with first name A and last name D Davies), then reports how many changed and how many were skipped;
- a user's Gravatar and profile photo stay on until that user's profile checkbox is checked, subscribers and staff are treated the same, and user_history_disable_gravatar can override one user;
- staff notes and tags are user meta, visible only to people who can edit users, with an All Users tag filter, and personal-data erasure removes them without deleting account history;
- a successful login stamps last login even when login recording is off, Users shows that time, the duplicate screen is read-only, and the CSV uses that same site user list behind manage_user_history and list_users;
- the inactive-user report lists accounts on this site with no last-login stamp, or a stamp at least as old as the day count on the page, and it does not record logins, send email, lock anyone, or save an on/off switch;
- the who-can-edit-whom matrix stays off until an admin turns it on, starts with every box unchecked until the matrix is saved, does not rewrite a saved matrix, denies edit/delete/promote/remove only for unchecked pairs, does not grant edit_users, still lets a user edit their own nicename, and still lets a multisite super admin edit every user;
- login lockout stays off until an admin turns it on, counts failed sign-ins for existing accounts only, locks through the existing account lock after the chosen number of failures in the chosen window, skips a password-reset refusal and a multisite super admin, and does not store passwords;
- application password inventory lists and revokes existing WordPress application passwords on the Sessions tab for people who can edit users and that account, does not create a password or change the account password, hides the hash, and follows the who-can-edit-whom matrix when it is on;
- password policy stays off until an admin turns on required resets or a password age above 0, blocks sign-in and application passwords only while a reset is required, never stores a password, refuses self-reset and multisite super-admin reset, and still allows Lost your password and WP-CLI;
- registration approval stays off until an admin turns it on, holds public registrations and multisite activations without emailing them, leaves Users → Add New and plain account inserts able to sign in, and deletes only a waiting account on deny;
- welcome and role-change emails stay off until an admin turns each one on, skip a signup that is still waiting, do not send the welcome email when that signup is approved, include no password, and do not treat the first role on a new account as a role change;
- the empty-history notice is built with text nodes instead of a jQuery `.html()` string;
- plugin header Version matches the readme stable tag;
- GitHub Release tags 1.8.0 and v1.8.0 normalize to the same version;
- the updater points at this public repo and never sets a GitHub token;
- the Release workflow publishes a tag that matches Version: when main is bumped.

These are regression tests for behavior that is already safe. They deliberately do not encode the known insecure behavior as “correct.”

## Known gaps

The suite covers the shipped security controls and does not replace browser testing, load testing, a full privacy-program review, or testing against every third-party plugin.

Nontransactional engines are simulated with the `user_history_table_engine` filter so CI can refuse MyISAM-like configurations without converting WordPress core tables.

## Optional local execution

Local execution requires PHP 7.4 or newer, Composer, MySQL/MariaDB, `curl`, and the usual archive tools. Docker is not required.

```bash
composer install
bash bin/install-wp-tests.sh wordpress_test root root localhost latest
composer lint
composer test
composer test:multisite
node --check assets/js/admin.js
composer audit
```

Change the database user, password, and host arguments as needed. The installer writes WordPress and its test library under `/tmp` by default; set `WP_CORE_DIR` and `WP_TESTS_DIR` to use other locations.

Useful focused commands:

```bash
composer test:unit
composer test:integration
composer test:multisite
```
