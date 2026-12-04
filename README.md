# User Management & History

A WordPress plugin that records account history and helps admins manage users: change username, edit nicename, delete user, lock or unlock accounts, and monitor logins and sessions. It also lists and revokes WordPress application passwords, and offers dashboard access control, registration username rules, a site-wide activity log, unique nicenames, and updates from GitHub Releases.

<img width="1547" height="1071" alt="image" src="https://github.com/user-attachments/assets/1ba77413-4e63-416b-8ca4-242e499acadb" />


## Features

- **Account History** - Logs changes to username, email, display name, nicename, first/last name, nickname, website, bio, and role
- **Password Change Logging** - Records when passwords are changed (without storing any password data)
- **Change Username** - Change usernames from the user edit page (WordPress normally does not allow this)
- **Edit Nicename** - Edit nicename under Nickname. You can edit your own. Editing someone else's still requires permission to edit that account
- **Delete User** - Delete User button on the user edit page
- **Search by Previous Values** - Find users on the All Users page by their old email or username
- **See Who Made Changes** - Each log entry shows whether the user changed their own profile or if an admin made the change
- **Clear History** - Operators with the dedicated `manage_user_history` capability can clear a user's history log
- **User History Settings** - A User History admin menu (after Users) with retention, IP collection, and Clear All Logs
- **Lock Accounts** - Lock a user to sign them out and block logins; migrate existing Lock User Account flags once
- **Login lockout** - Optional. After a chosen number of failed logins for an existing account, within a chosen number of minutes, that account is locked. Off until an admin turns it on, so an update does not change sign-in
- **Login and session monitoring** - Optional login/logout/failed-login history (off by default) and a Sessions tab with Log Out Everywhere
- **Application passwords** - On that Sessions tab, people who can edit users can list and revoke WordPress application passwords. This does not create a password or change the account password. There is no on/off switch
- **Dashboard Access** - Optional `/wp-admin` restriction (off by default). Enabling it requires `manage_user_history` and `manage_options`
- **Registration username rules** - Optional rules for new registrations (off by default) with a Test Usernames tool
- **Activity Log** - Optional site-wide log of content, media, comments, users, logins, extensions, and settings (off by default)
- **Unique nicenames** - New users get a URL-friendly nicename from display name or first+last; it is never the username and stays unique. Users has a button to rewrite older accounts whose nicename still matches the username. Accounts that already differ are skipped
- **Profile photo** - A checkbox on each user profile, off until checked, that turns off that user's Gravatar and profile photo. Subscribers and staff are treated the same
- **Staff notes and tags** - A private note and comma-separated tags on the user profile, visible only to people who can edit users. Users can filter by a tag. Stored as user meta, with no new table
- **Last login** - A Last login column on Users. It stores the time of a successful login even when login recording is off
- **Duplicate users** - A read-only User History screen that lists accounts on this site sharing an email or username
- **Inactive users** - A read-only User History screen of accounts with no last-login time, or a last login older than the number of days on the page. It does not change sign-in, and there is no on/off switch. Requires `manage_user_history` and `list_users`
- **User CSV** - Download that same user list, including last login. Requires `manage_user_history` and `list_users`. The file does not lock or change anyone
- **Who can edit whom** - Optional role matrix under User History. Off until an admin turns it on. Until the matrix is saved, every box starts unchecked. A matrix you already saved is left as it is. Unchecking a box stops a role that can already edit users from editing that role. It does not grant edit access. Your own profile, including nicename under Nickname, stays editable. On multisite, a super admin can still edit every user
- **Password policy** - Optional required password reset and password age under User History. Both stay off until an admin turns them on, so an update does not change sign-in. No password is stored and no email is sent
- **Registration approval** - Optional queue for new signups under User History. Off until an admin turns it on, so registration does not change on update. Public signups wait and cannot sign in until approved. Users → Add New is not held. This screen does not send email
- **Welcome and role-change emails** - Optional mail under User History → Emails. Both stay off until an admin turns them on. A person who is still waiting is not emailed. Approving them does not send the welcome email. No password is included
- **GitHub Release updates** - The Plugins screen shows updates from this repo’s public GitHub Releases (no WordPress.org listing and no GitHub token)
- **Privacy Export** - WordPress personal-data export includes decrypted account history, plus any staff note, tags, and last login. Erasure removes the note, tags, and last-login stamp. The audit trail stays unless an operator explicitly allows removal
- **Multisite Compatible** - Works with WordPress multisite installations
- **Members Plugin Compatible** - Works with the Members plugin for multiple role assignments

## Requirements

- WordPress 5.0+
- PHP 7.4+

## Installation

1. Download the plugin and upload to `/wp-content/plugins/user-history/`
2. Activate through the 'Plugins' menu in WordPress
3. Visit **User History → Settings** for retention, IP, and Activity Log options, or any user's edit page to see their Account History section

After a GitHub Release exists, **Plugins** shows an update when that Release tag is newer than the installed `Version:` header. Click **Check for updates** next to the plugin if you just published a Release and do not want to wait for the next automatic check (about 12 hours).

### Publishing a GitHub Release

WordPress only sees an update after a **Release** exists for the new `Version:`. Merging a version bump to `main` runs the **Release** GitHub Action, which creates a tag that matches `Version:` (for example `1.9.0`) and publishes that Release.

**One-time first Release:** this repo had no Releases when the updater shipped. The Action publishes a Release for the current `Version:` when that Release does not exist yet (a version bump on `main`, or **Actions → Release → Run workflow**). After a merge, wait a minute and open [Releases](https://github.com/technoogies/wp-user-history-log/releases). If `1.9.0` is missing, publish it once by hand:

1. Open the repository on GitHub.
2. Click **Releases** in the right column (or the tag icon).
3. Click **Create a new release** (or **Draft a new release**).
4. Click **Choose a tag**, type the plugin `Version:` exactly (example: `1.9.0`), then **Create new tag**. `v1.9.0` also works; the updater treats both as 1.9.0.
5. Set the target to **main**.
6. Set the release title to that same version.
7. Paste the changelog for that version if you want it shown on **View details**.
8. Leave **Set as a pre-release** unchecked (those are ignored).
9. Click **Publish release**.

Do this once for the current version if no Release exists. Later version bumps on `main` should publish themselves.

## Usage

### Viewing History

Go to **Users > All Users**, click on any user to edit their profile, and scroll down to the "Account History" section.

### Changing a Username

On the user edit page, click the "Change" link next to the username field. Enter the new username and click "Change" to save.

On WordPress multisite, usernames belong to the shared network users table. Username changes therefore require both the `manage_network_users` capability and super-administrator status, in addition to the existing `edit_users` and target-level `edit_user` checks. Single-site authorization is unchanged.

If the renamed account is a super administrator, the plugin prepares and verifies the `site_admins` mapping before committing identity changes. A failed mapping, user, nicename, display-name, or audit write leaves the previous username, nicename, display name, audit history, and super-administrator list unchanged.

Username changes and history clearing require InnoDB (or a table that can be converted to InnoDB). Activation and upgrade create the history table as InnoDB and convert an existing nontransactional history table when possible. If transactional storage is unavailable, those destructive actions are refused and no rows are changed. The plugin does not alter WordPress core tables such as `wp_users`.

### Searching by Previous Values

On the All Users page, use the search box to search for any previous email, username, or name. Users who previously had matching values will appear in the results.

Historical matches are added inside the existing WordPress user-search expression. Users that the original query already excluded — for example by `exclude`, site membership, role, or another plugin AND restriction — stay excluded.

Historical search indexing uses conservative resource limits:

- Searchable values up to 1,024 bytes are eligible for indexing.
- Each history entry stores at most 128 unique token hashes and 8,192 serialized token bytes.
- Search requests use at most five token hashes.

WordPress still saves a profile value that exceeds 1,024 bytes. To avoid copying or indexing oversized sensitive content, the history entry stores an encrypted fixed omission notice instead of that value. Normal usernames, email addresses, display names, and personal names remain well within the limit.

### Clearing History

On the user edit page, scroll down to the Account History section and click the "Clear Log" button. The button and AJAX action require the dedicated `manage_user_history` capability in addition to the existing `edit_users` / `edit_user` checks. Activation and upgrade grant that capability to the administrator role. An account editor who can view or search history but does not have `manage_user_history` cannot clear it.

Clearing deletes existing history and writes a maintenance event in one transaction; a failed maintenance insert or commit leaves the previous history unchanged.

### Settings

Open **User History → Settings** (also linked from the Plugins screen). The menu requires `manage_user_history`. An account that can edit users but does not have that capability cannot open it.

### Retention

Automatic retention pruning is off by default. The Settings field shows **0** (keep forever / cleanup off). Existing history and activity rows are kept until an operator types a positive day count in Settings or sets the `user_history_retention_days` option or filter. When enabled, the existing daily hook removes only rows older than that window from both the account-history table and the activity log, and writes a maintenance audit event. A failed delete, maintenance insert, or commit leaves the previous rows unchanged. Settings does not add a second cron.

### Clear All Logs

On **User History → Settings**, operators with `manage_user_history` can clear every history row on the site. The action asks for confirmation, runs in a real database transaction, deletes rows (it does not truncate the table), and writes a maintenance event on the operator's account history. If a transaction cannot start, nothing is changed. Clear All Logs does not empty the Activity Log; that has its own transactional Clear Activity Log button.

### Activity Log

Open **User History → Activity Log**. The page and the enable checkbox require `manage_user_history`. The log stays **off** after an update. When enabled, choose event groups (Content, Media, Comments, Users, Logins, Extensions, Settings). Descriptions are built at display time from a stored action key. IPs follow the same Settings / `USER_HISTORY_COLLECT_IP` rules as account history and use `REMOTE_ADDR` only. Clear Activity Log needs `manage_user_history`, uses a real transaction, deletes rows (it does not truncate), and writes a maintenance event.

### Personal Data and Uninstall

WordPress Tools → Export Personal Data includes decrypted account-history rows. The registered eraser keeps history as an audit record unless the `user_history_erase_personal_data` filter returns true. Uninstalling the plugin does not drop the history table or options unless `USER_HISTORY_DELETE_DATA_ON_UNINSTALL` is defined as true or the `user_history_delete_data_on_uninstall` option is set.

Operator IP addresses are still collected by default. Uncheck **Record IP addresses** on Settings to stop storing them, define `USER_HISTORY_COLLECT_IP` as false, or return false from the `user_history_collect_ip` filter. The constant wins when it is defined.

## Tracked Fields

| Field | Description |
|-------|-------------|
| Username | user_login |
| Email | user_email |
| Password | Change event only (no values stored) |
| Display Name | display_name |
| Nicename | user_nicename |
| Website URL | user_url |
| First Name | first_name meta |
| Last Name | last_name meta |
| Nickname | nickname meta |
| Biographical Info | description meta |
| Role | Capabilities (supports multiple roles) |

## Hooks

Sensitive history values are stored with versioned authenticated encryption (libsodium `secretbox` when available, otherwise OpenSSL AES-256-GCM). Each value is prefixed with a format and key version. Legacy AES-256-CBC rows remain readable and are re-encrypted on upgrade or when displayed. A failed decryption is shown as an explicit unavailable notice instead of a blank value.

Encryption protects stored history from casual reading of the database. It does not protect against a fully compromised WordPress host: the same process that encrypts values can also decrypt them, and key material is derived from WordPress salts or an optional `USER_HISTORY_ENCRYPTION_KEY` constant on that host.

The current key is derived from WordPress salts and a stored key-version option. Operators do not need a separate key store. To pin key material, add this optional constant to `wp-config.php` before activation or rotation:

```php
define('USER_HISTORY_ENCRYPTION_KEY', 'replace-with-a-long-random-secret');
```

Previous key versions are retained only for decryption. To rotate:

```php
do_action('user_history_rotate_encryption_key');
```

Optional governance constants and options:

```php
// Stop storing operator IP addresses. Collection remains on unless this is set.
// Settings can also store user_history_collect_ip as 0. The constant wins when defined.
define('USER_HISTORY_COLLECT_IP', false);

// Keep history forever by default (Settings shows 0). A positive value enables daily pruning of older rows.
update_option('user_history_retention_days', 365);

// Wipe the history table only when the operator explicitly uninstalls with this set.
define('USER_HISTORY_DELETE_DATA_ON_UNINSTALL', true);
```

### Actions

```php
// Fires after a username has been changed
do_action('user_history_username_changed', $user_id, $old_username, $new_username);

// Increments the stored key version and keeps previous versions for decryption
do_action('user_history_rotate_encryption_key');

// Daily hook used only when a positive retention window is configured
do_action('user_history_prune_history');
```

### Filters

```php
// Optional positive day count. Default 0 keeps all history.
add_filter('user_history_retention_days', function ($days) {
    return (int) $days;
});

// Allow Tools → Erase Personal Data to remove a user's history. Default false.
add_filter('user_history_erase_personal_data', '__return_true');

// Operator IP collection stays on unless this returns false.
add_filter('user_history_collect_ip', function ($collect) {
    return (bool) $collect;
});

// Filter an activity log entry before it is saved. Return false to skip.
add_filter('user_history_activity_log_entry', function ($entry) {
    return $entry;
});

// Turn off Gravatar and the profile photo for one user.
// Default is true only when that user's profile checkbox is checked.
add_filter('user_history_disable_gravatar', function ($disable, $user_id) {
    return (bool) $disable;
}, 10, 2);
```

## Screenshots

### Account History Section
The history log appears at the bottom of the user edit page, showing all tracked changes with timestamps and who made each change.

### Change Username
Click "Change" next to the username field to reveal an inline form for changing the username.

### Locking an account

On a user edit page, use **Lock Account**. That user is signed out immediately and cannot sign in until unlocked. You cannot lock yourself or a multisite super administrator. Lock and unlock require `edit_users` and `edit_user` on that account.

**Users** shows a Locked badge, Lock / Unlock row actions, bulk actions, and a Locked view. **User History → Lock Accounts** holds the custom login message, login lockout, and a short list of locked users.

**Login lockout** on that page stays off until you check it. Saving it needs `manage_user_history` and `manage_options`. The default is 5 failed logins within 15 minutes. Only an existing account is counted. Unknown usernames are ignored, and the password is not stored. Record logins can stay off. Reaching the limit locks that account the same way as **Lock Account**: they are signed out, and they stay locked until someone unlocks them. A correct password that is refused because a password reset is required does not count. This can lock an administrator. Another administrator can unlock them on Users. WP-CLI still works for a locked account. A multisite super admin is not locked.

Accounts already locked by the Lock User Account plugin (`baba_user_locked = yes`) are copied once on activation or upgrade. WP-CLI can still act as a locked user so they can be unlocked from the command line.

### Logins and sessions

**User History → Settings** has **Record logins** off by default. When you turn it on, Account History → **Logins** shows login, logout, and failed-login rows (failed attempts only when the typed username or email matches a real account). Passwords are never stored. The browser/OS label is parsed locally. IP follows the existing Record IP addresses setting.

The **Sessions** tab is always available to people who can edit that user. The list is newest login first. The first view shows 25 sessions. **Load Pages** shows the older ones, 100 per page, under those 25. Session tokens stay stored. **Log Out Everywhere** requires `edit_users` and `edit_user`. Confirming it on your own account warns that you will be signed out too.

**Application Passwords** is on that same tab for people who can edit users and that account. It lists the WordPress application passwords already stored for the account: name, created time, last used time, and last IP. **Revoke** removes that one password. Apps using it stop working. The account password is not changed, and this screen does not create a new password. There is no site-wide switch. Someone who can only edit their own nicename does not see the list. When **Who Can Edit Whom** is on, an unchecked pair cannot see or revoke those passwords. The password value is never shown. Account History records the name and Revoked, encrypted, and does not make the name searchable.

New logins store the visitor IP when `CF-Connecting-IP`, `X-Real-IP`, or the client address in `X-Forwarded-For` is a public IP. That replaces the proxy address WordPress would have copied from `REMOTE_ADDR`. Sessions already stored keep the old server IP until they end. **Record IP addresses** still applies only to history and activity rows, which stay on `REMOTE_ADDR`.

### Dashboard access

**User History → Dashboard Access** is off until an operator with `manage_user_history` and `manage_options` turns it on. Restricted users are redirected (homepage by default). Profile access stays available unless you uncheck it. AJAX stays unlocked by default. An allowlist can keep specific admin URLs reachable (`admin.php?page=example-*` matches those pages only).

If Remove Dashboard Access options exist (`rda_*`), they are copied once. The restriction stays off even when that plugin is still active.

### Username restrictions

**User History → Username Restrictions** is off until you turn it on. Rules apply to **new** registrations only. Existing accounts are never renamed and can still log in. Block exact names (`admin`) or fragments (`support` matches `mysupport`). Disallow spaces separately. Test Usernames uses the same reasons as registration.

Administrators bypass the rules on **Users → Add New** and **Change Username** unless **Also apply the rules to usernames chosen by administrators** is on. The `user_history_validate_username` filter can add a custom rule. Restrict Usernames settings (`c2c_restrict_usernames`) are imported once; the switch stays off.

### Profile photo

On **Users → Edit user**, and on your own profile, **Profile photo** has **Turn off Gravatar and profile photo for this user**. It stays unchecked until you check it. Only that user gets a blank image from this site. Subscribers and staff work the same way. There is no site-wide switch and no new role. The `user_history_disable_gravatar` filter can override the choice for one user.

### Staff notes and tags

**Users → Edit user** has **Staff notes** for people who can edit users. Someone who cannot edit users does not see the note or the tags, including on their own profile. Tags are comma-separated (`vip, needs follow up`) and are saved as short labels (`vip`, `needs-follow-up`). **Users** then shows a **Tag:** link for each one. That link lists only accounts with that tag. The note is one user meta value (`user_history_staff_note`). Each tag is one meta row (`user_history_staff_tag`). There is no new table.

On multisite, the same `edit_users` rule applies, so a subsite administrator without `manage_network_users` does not see the note. The meta is stored on the user, so the note is the same record across the network.

A personal-data export includes the note and tags. Erasing personal data removes them. Account history is still kept unless erasure is explicitly allowed.

### Last login, duplicates, and CSV

**Users** has a **Last login** column. A successful login saves the time even when **User History → Settings** has login recording turned off. The column says **Never** until that happens. The stamp is the time only. It does not store an IP address or a browser, and it does not write an Account History row by itself.

**User History → Duplicates** lists accounts on this site that share an email address or a username. Capital letters are ignored. A blank value is not a match. The page does not change, lock, or disable anyone.

**User History → Inactive** lists accounts on this site whose last login is at least the number of days on the page, and accounts with no last-login time. The number starts at 90. It only changes that list. It is not saved, and there is no on/off switch. Never means there is no stamp yet. You need `manage_user_history` and `list_users`. The page does not change sign-in, lock, email, or disable anyone.

**Download users CSV** on that page uses the same user list, including last login. A blank last login means there is no stamp yet. The download needs `manage_user_history` and `list_users`. Someone who can edit users but does not have `manage_user_history` does not get the file. The file does not include passwords, staff notes, or sessions.

A personal-data export includes the last-login time. Erasing personal data removes that stamp. Account history is still kept unless erasure is explicitly allowed.

### Nicenames

New accounts get a nicename from the display name, or from first and last name on **Users → Add New**. The value is never equal to the username. If that slug is already taken, it adds `-2`, `-3`, and so on. Saving the rest of a profile does not rewrite an existing nicename. Nicename stays under Nickname. You can edit your own. Changing someone else's still requires permission to edit that account.

**Users** has **Rewrite matching nicenames**. That button only counts. The next screen shows how many accounts still use the username as the nicename and how many already differ. **Update matching nicenames** asks you to confirm, then rewrites only the matches, using the same display-name or first-and-last rule. A username such as `a-addavies` whose nicename is still `a-addavies` is included. Usernames are not changed. You need to be allowed to edit users.

### Who can edit whom

**User History → Who Can Edit Whom** is off until you turn it on. WordPress keeps deciding who can edit users until then. Saving a change needs `manage_user_history` and `manage_options`.

Until you save this screen, every box starts unchecked. Check the pairs you still want to allow before you turn the matrix on and save. Saving with the switch on applies the boxes you leave unchecked. Opening the page does not change a matrix you already saved. A role added after that save keeps WordPress rules until you save again.

Each row is the role doing the editing. Each column is the role on the account being edited. A checked box does not give that role edit access. After you turn the matrix on, an unchecked box stops that row from editing, deleting, or changing the role of accounts with that column role. On **Users**, Edit and Delete disappear for those accounts. Opening that profile directly is refused.

You can still edit your own profile. Nicename stays under Nickname. You can edit your own nicename. Changing someone else's nicename still requires permission to edit that account. On a multisite network, a super admin can still edit every user.

### Password policy

**User History → Password Policy** stays off until you turn it on. Installing this version does not change who can sign in.

**Allow a required password reset** adds **Require password reset** on the user edit page and on Users. That person is signed out. The next sign-in with the old password is refused and points them to **Lost your password**. This plugin does not send the email. You cannot require a reset for yourself or for a multisite super admin. Someone who cannot edit that account does not get the button, and the request fails. Who Can Edit Whom still applies when that matrix is on.

**Password age** uses the number on the same page. 0 means passwords do not expire. Type 1 or more days to require a reset after a password reaches that age. Accounts without a saved password date start from the day you turn this on. If a saved date is already older than the number, that person must reset on the next sign-in. Saving the page gives your own account a fresh date when the new number would otherwise sign you out. Other accounts are not refreshed. Set the number back to 0 and passwords stop expiring. Uncheck the require-reset box and a saved flag stops blocking sign-in.

Application passwords on Sessions stay listed. They cannot be used while a reset is required, and they are not deleted. WP-CLI is not blocked. A personal-data export includes the password date and whether a reset is required. Erasing personal data does not clear those, and it does not remove account history.

### Registration approval

**User History → Registrations** stays off until you turn it on. Installing this version does not change who can register or who can sign in.

Check **Hold new registrations for approval** and save. You need `manage_user_history` and `manage_options` to turn it on. Someone who uses the public registration form, or activates a multisite signup, shows up on that page and cannot sign in until you click **Approve**. **Users → Add New** still creates an account that can sign in, because you are the one creating it.

This page does not send a welcome email or a role-change email. WordPress's usual new-account email is held for people in the queue, so they are not emailed while they wait. After you approve someone, they use **Lost your password** if they still need a password. **Deny** deletes that new account. It does not delete anyone who is not waiting. Accounts that already existed are not added to the list.

### Welcome and role-change emails

**User History → Emails** stays off until you turn a message on. Installing this version does not send either one.

You need `manage_user_history` and `manage_options` to turn one on. The welcome email goes to a new account that is not waiting for approval. **Users → Add New** can receive it. A public signup that is still waiting does not, and **Approve** on Registrations does not send it. It does not replace the new-account email WordPress already sends, and it never includes a password.

The role-change email goes to that person when a role they already had changes, including a second role added beside the first. The first role on a new account does not send it. Someone who is still waiting is not emailed. WP-CLI does not send either message. Saving the page does not send a message by itself. The subject and message can use the placeholders shown on the page. Leave them as shown to use that text.

If you turn the switch off again, new signups work as before. Anyone still waiting stays waiting until you approve or deny them. Who Can Edit Whom still applies when that matrix is on. A personal-data export includes the waiting flag only while they are waiting. Erasing personal data does not approve them, and it does not remove account history.

## Changelog

### 1.20.0
- Added User History → Emails. Welcome and role-change emails stay off until an admin turns them on
- A person who is still waiting for approval is not emailed. Approving them does not send the welcome email. No password is included
- The first role on a new account does not send the role-change email. WP-CLI does not send either message

### 1.19.0
- Added User History → Registrations. It stays off until an admin turns it on, so an update does not change registration or sign-in
- Public registrations and multisite signup activations wait in the queue and cannot sign in until approved. Users → Add New is not held
- Approve does not send email. Deny deletes only that waiting account. WordPress's new-account email is held while someone is waiting

### 1.18.0
- Added User History → Inactive, a read-only list of accounts on this site with no last-login time, or a last login older than the number of days on the page
- The day count starts at 90 and only changes that list. It is not saved. There is no on/off switch, and sign-in is unchanged
- You need `manage_user_history` and `list_users`. The page does not lock, email, or disable anyone

### 1.17.0
- Added optional login lockout on User History → Lock Accounts. It stays off until an admin turns it on, so an update does not change sign-in
- After the chosen number of failed logins for an existing account, within the chosen minutes, that account is locked and signed out. Unknown usernames are ignored. No password is stored. A multisite super admin is not locked
- Who Can Edit Whom now starts with every box unchecked until the matrix is saved. A matrix an admin already saved is left as it is. The matrix stays off until an admin turns it on. Your own profile, including nicename under Nickname, stays editable. On multisite, a super admin can still edit every user

### 1.16.0
- Added User History → Password Policy. Required password resets and password age both stay off until an admin turns them on
- Require password reset signs that user out until they use Lost your password. You cannot require it for yourself or a multisite super admin. No email is sent and no password is stored
- Password age of 0 does not expire passwords. A positive number requires a reset after that many days. Accounts without a saved date start from the day you turn it on

### 1.15.0
- Added an Application Passwords list on Account History → Sessions for people who can edit users
- Revoke removes one existing WordPress application password. The account password is not changed, and this screen does not create a new password
- There is no on/off switch. Who Can Edit Whom still applies when it is on. Someone who can only edit their own nicename does not see the list

### 1.14.0
- Added User History → Who Can Edit Whom, a role matrix that stays off until an admin turns it on
- Unchecking a box stops a role that can already edit users from editing, deleting, or changing the role of that other role. Checked boxes do not grant edit access
- Your own profile stays editable. Nicename stays under Nickname. On multisite, a super admin can still edit every user

### 1.13.0
- Added a Last login column on Users. A successful login saves the time even when login recording is off
- Added User History → Duplicates, a read-only list of accounts on this site that share an email or username
- Added a CSV download of that same user list, including last login. It requires `manage_user_history` and `list_users`, and it does not lock or change anyone
- A personal-data export includes last login. Erasing personal data removes that stamp. Account history is unchanged

### 1.12.1
- Fixed Rewrite matching nicenames so accounts whose nicename is still the username are updated, including a username like a-addavies
- The new nicename uses the display name, or first and last name, and is never left equal to the username
- You can edit your own nicename under Nickname. Editing someone else's nicename still requires permission to edit that account

### 1.12.0
- Added a private staff note on the user profile. Only people who can edit users can see or save it
- Added tags on that same profile, stored as user meta, with a tag filter on Users
- A personal-data export includes the note and tags. Erasing personal data removes them. Account history is unchanged

### 1.11.1
- Added a Users screen button to rewrite nicenames that still match the username
- The button counts matches first, then asks for confirmation before it writes
- After the update, Users shows how many nicenames changed and how many were skipped
- Accounts whose nicename already differs from the username are left alone

### 1.11.0
- Added a profile checkbox to turn off Gravatar and the profile photo for that user
- Left the checkbox unchecked, so photos stay until someone checks that user
- Subscribers and staff are treated the same. There is no site-wide switch and no new role

### 1.10.0
- Sessions lists the newest login first and shows 25 sessions until Load Pages is clicked
- Older sessions then load 100 per page, under those 25. Session tokens are not deleted
- New sessions store a public client IP from CF-Connecting-IP, X-Real-IP, or X-Forwarded-For when the server address is the proxy
- Existing session rows keep their stored IP until that session ends. History and activity IP collection is unchanged

### 1.9.0
- Show plugin updates in wp-admin from this repo’s public GitHub Releases
- Vendored Plugin Update Checker so sites do not need Composer or a GitHub token
- Added a GitHub Action that publishes a Release when `Version:` is bumped on `main`

### 1.8.0
- Generated a unique nicename for new accounts from display name or first+last
- Kept the nicename different from the username and added a suffix when that slug was already taken
- Left existing accounts unchanged; the profile Nicename field stays editable under Nickname

### 1.7.0
- Added an optional site-wide Activity Log (default off) under User History → Activity Log
- Reused the existing daily retention hook to prune both account history and activity rows; no second cron and no TRUNCATE
- Clear Activity Log requires manage_user_history and a real transaction

### 1.6.0
- Added optional registration username rules under User History → Username Restrictions (default off)
- Added a Test Usernames tool and optional apply-to-admins checks for Add New and Change Username
- Imported Restrict Usernames settings once without auto-enabling the rules

### 1.5.0
- Added optional `/wp-admin` restriction under User History → Dashboard Access (default off)
- Imported Remove Dashboard Access settings once without auto-enabling the restriction

### 1.4.0
- Added optional login/logout/failed-login recording (default off) with encrypted, non-searchable user-agents
- Added Account History Logins and Sessions tabs, plus Log Out Everywhere

### 1.3.0
- Added account lock/unlock with session termination, login and application-password blocking, and a Locked view on All Users
- Added User History → Lock Accounts for a custom lock message
- Migrated Lock User Account plugin flags once (`baba_user_locked` → `user_history_locked`)

### 1.2.0
- Added a User History admin menu after Users, with Settings as the only page
- Exposed retention (default 0 / keep forever) and IP collection (default on) on Settings
- Added Clear All Logs behind `manage_user_history`, using a real transaction and a maintenance event
- Linked Settings from the Plugins screen

### 1.1.1
- Replaced hard-coded administrator role-name checks with `edit_users` / `edit_user` capability policy for nicename edits
- Built the empty-history notice with text nodes instead of a jQuery `.html()` string
- Omitted raw database and update error details from logs unless `WP_DEBUG` is enabled
- Documented that history encryption does not protect a fully compromised WordPress host

### 1.1.0
- Required the dedicated `manage_user_history` capability to clear history, granted to administrators on activation and upgrade
- Left viewing and historical search on the existing `edit_users` / `edit_user` checks
- Added optional retention pruning that stays off until a positive day count is configured
- Registered WordPress personal-data export and a conservative eraser that retains history by default
- Documented uninstall so history is kept unless the operator explicitly chooses deletion
- Made operator IP collection optional without changing the default

### 1.0.9
- Replaced unauthenticated AES-256-CBC history encryption with versioned authenticated encryption
- Kept legacy ciphertext readable during migration and showed decryption failures instead of blank values
- Added salt-derived key versioning and rotation without a separate key store

### 1.0.8
- Kept historical user-search matches inside the existing `WP_User_Query` search group
- Preserved exclude, site membership, and other query restrictions when a previous value matches

### 1.0.7
- Required and verified InnoDB for the history table during activation and upgrade
- Refused history clearing and username changes when transactional storage is unavailable
- Checked transaction begin, commit, and rollback results before treating destructive actions as complete

### 1.0.6
- Made username changes and the multisite super-administrator mapping verify-and-compensate on failure
- Added failure-injection coverage for mapping, identity, and audit writes

### 1.0.5
- Restricted multisite username changes to network super administrators with `manage_network_users`
- Added single-site and multisite authorization regression coverage

### 1.0.4
- Bounded historical search input, unique tokens, and serialized token storage
- Replaced oversized searchable audit values with an encrypted omission notice
- Cleared legacy search-token payloads that exceed the new storage budget

### 1.0.3
- Added Delete User button on user edit page for quick access
- Added Requires at least and Requires PHP headers to plugin file
- Code improvements for WordPress.org plugin directory compliance

### 1.0.2
- Added Clear Log button to delete history for a user
- Improved role change tracking for Members plugin compatibility
- Fixed false positive password change logging when saving without changes
- Fixed duplicate role change entries

### 1.0.1
- Added search functionality to find users by previous email/username
- Added database index for faster history searches
- Improved password change logging (no values stored)
- Added table existence check to prevent errors

### 1.0.0
- Initial release
- Track user profile changes
- Change username feature
- Account History display on user edit page

## License

GPL v2 or later - https://www.gnu.org/licenses/gpl-2.0.html

## Credits

Developed by [WPZOOM](https://www.wpzoom.com)

GitHub Release updates use [YahnisElsts Plugin Update Checker](https://github.com/YahnisElsts/plugin-update-checker) 5.7 (MIT), copied into `lib/plugin-update-checker`.
