=== User Management & History ===
Contributors: wpzoom
Tags: user history, user log, audit log, change username, user tracking
Requires at least: 6.0
Tested up to: 6.9
Requires PHP: 7.4
Stable tag: 1.20.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Track account history and manage users: change username, edit nicename, delete, lock, monitor sessions, and more.

== Description ==

User History tracks all changes made to user profiles and displays a complete history log on the user edit page. This is especially useful when users change their email or username, making it easy to find them by their previous details.

**Features:**

* **Track Profile Changes** - Automatically logs changes to username, email, display name, first/last name, nickname, website, bio, and role
* **Password Change Logging** - Records when passwords are changed (without storing any password data)
* **Change Username** - Allows admins to change usernames directly from the user edit page (WordPress normally doesn't allow this)
* **Search by Previous Values** - Find users on the All Users page by their old email or username
* **See Who Made Changes** - Each log entry shows whether the user changed their own profile or if an admin made the change
* **Clear History** - Operators with the manage_user_history capability can clear the history log for a user
* **User History Settings** - Admin menu after Users with retention, IP collection, and Clear All Logs
* **Lock Accounts** - Lock a user to sign them out and block logins; one-time Lock User Account migration
* **Login lockout** - Optional. After a chosen number of failed logins for an existing account, within a chosen number of minutes, that account is locked. Off until an admin turns it on, so an update does not change sign-in
* **Login and session monitoring** - Optional login recording (off by default) and a Sessions tab with Log Out Everywhere
* **Application passwords** - Account History → Sessions lists WordPress application passwords for people who can edit users, and Revoke removes one. It does not create a password or change the account password. There is no on/off switch
* **Dashboard Access** - Optional /wp-admin restriction (off by default). Enabling requires manage_user_history and manage_options
* **Username Restrictions** - Optional registration username rules (off by default) with a Test Usernames tool
* **Activity Log** - Optional site-wide log of content, media, comments, users, logins, extensions, and settings (off by default)
* **Unique nicenames** - New users get a nicename from display name or first+last; never the username; unique suffix if needed. Users has a button to rewrite older accounts whose nicename still matches the username. Accounts that already differ are skipped
* **Profile photo** - Checkbox on each user profile, off until checked, that turns off that user's Gravatar and profile photo. Subscribers and staff are treated the same
* **Staff notes and tags** - A private note and comma-separated tags on the user profile, visible only to people who can edit users. Users can filter by a tag. Stored as user meta, with no new table
* **Last login** - A Last login column on Users. It stores the time of a successful login even when login recording is off
* **Duplicate users** - A read-only User History screen that lists accounts on this site sharing an email or username
* **Inactive users** - A read-only User History screen of accounts with no last-login time, or a last login older than the number of days on the page. It does not change sign-in, and there is no on/off switch. Requires manage_user_history and list_users
* **User CSV** - Download that same user list, including last login. Requires manage_user_history and list_users. The file does not lock or change anyone
* **Who can edit whom** - Optional role matrix under User History. Off until an admin turns it on. Until the matrix is saved, every box starts unchecked. A matrix you already saved is left as it is. Unchecking a box stops a role that can already edit users from editing that role. It does not grant edit access. Your own profile, including nicename under Nickname, stays editable. On multisite, a super admin can still edit every user
* **Password policy** - Optional required password reset and password age. Both stay off until an admin turns them on, so an update does not change sign-in. No password is stored and no email is sent
* **Registration approval** - Optional queue for new signups. Off until an admin turns it on, so registration does not change on update. Public signups wait and cannot sign in until approved. Users → Add New is not held. This screen does not send email
* **Welcome and role-change emails** - Optional mail on User History → Emails. Both stay off until an admin turns them on. A person who is still waiting is not emailed. Approving them does not send the welcome email. No password is included
* **GitHub updates** - Plugins screen shows updates from this repo's public GitHub Releases
* **Privacy Export** - WordPress personal-data export includes account history, plus any staff note, tags, and last login. Erasure removes the note, tags, and last-login stamp. The audit trail stays unless explicitly allowed
* **Multisite Compatible** - Works with WordPress multisite installations
* **Members Plugin Compatible** - Works with the Members plugin for multiple role assignments

**Use Cases:**

* Find customers who changed their email after making a purchase
* Track when and who changed user roles
* Audit user profile modifications for security
* Allow username changes without database access

== Installation ==

1. Upload the `user-history` folder to the `/wp-content/plugins/` directory
2. Activate the plugin through the 'Plugins' menu in WordPress
3. Visit User History → Settings for retention, IP, and Activity Log options, or any user's edit page to see their Account History section

== Frequently Asked Questions ==

= Where can I see the user history? =

Go to Users > All Users, click on any user to edit their profile, and scroll down to the "Account History" section.

= How do I change a username? =

On the user edit page, click the "Change" link next to the username field. Enter the new username and click "Change" to save.

= Who can change usernames on multisite? =

Because usernames are shared across the network, multisite username changes require a network super administrator with the manage_network_users capability. Single-site permissions are unchanged. Super-administrator mapping is updated only after the intended list is prepared and verified; a failed write restores the previous identity, audit history, and mapping.

= How is history encrypted? =

Sensitive history values use versioned authenticated encryption. New writes prefer libsodium secretbox and fall back to AES-256-GCM. Existing AES-256-CBC rows stay readable and are re-encrypted during upgrade or when viewed. Decryption failures are shown as an unavailable notice, not a blank field. Keys are derived from WordPress salts and a stored version option; an optional USER_HISTORY_ENCRYPTION_KEY constant can pin the key material in wp-config.php.

Encryption protects stored history from casual database reading. It does not protect against a fully compromised WordPress host, because that host already has the salts or optional key used to decrypt the values.

= Does this plugin store passwords? =

No. The plugin only logs that a password was changed, along with the date and who changed it. No password values (hashed or otherwise) are ever stored. Revoking an application password records the name and that it was revoked. It does not record the password.

= Can I search for users by their old email? =

Yes! On the All Users page, use the search box to search for any previous email, username, or name. Users who previously had matching values will appear in the results. Historical matches stay inside the original user query, so excluded users, non-members, and other query restrictions still apply.

= What user fields are tracked? =

* Username (user_login)
* Email (user_email)
* Password (change event only)
* Display Name
* Nicename
* Website URL
* First Name
* Last Name
* Nickname
* Biographical Info
* Role (including multiple roles with Members plugin)

= Is this plugin multisite compatible? =

Yes. The plugin works on multisite installations and properly handles super admin username changes.

= Does it work with the Members plugin? =

Yes. The plugin correctly tracks role changes when using the Members plugin, which allows assigning multiple roles to users.

= How do I clear a user's history? =

On the user edit page, scroll down to the Account History section and click the "Clear Log" button. Clearing requires the dedicated manage_user_history capability in addition to edit_users. Activation and upgrade grant that capability to administrators. An account editor who can view history but does not have manage_user_history cannot clear it. Clearing and username changes require InnoDB. If the history table is not transactional and cannot be converted, those actions are refused and no records are changed.

= How do I clear all history logs? =

Open User History → Settings and use Clear All Logs. This requires manage_user_history, asks for confirmation, runs in a real transaction, and writes a maintenance note on the operator's account history. It does not truncate the table. If a transaction cannot start, nothing is changed. An account without manage_user_history cannot open the menu, and the AJAX request fails.

= Does this plugin automatically delete old history? =

No. The Settings retention field defaults to 0 (keep forever). Retention pruning stays off unless you type a positive number of days or set the user_history_retention_days option or filter. When enabled, only older rows are removed and a maintenance audit event is written. Settings does not add a second daily schedule.

= What happens to history during a personal-data request or uninstall? =

Export Personal Data includes decrypted account-history rows. The eraser keeps history as an audit record unless the user_history_erase_personal_data filter allows removal. Uninstalling the plugin does not delete history unless USER_HISTORY_DELETE_DATA_ON_UNINSTALL is defined or the user_history_delete_data_on_uninstall option is set.

= Are operator IP addresses stored? =

Yes, by default. Uncheck Record IP addresses on User History → Settings, define USER_HISTORY_COLLECT_IP as false, or return false from the user_history_collect_ip filter. The constant wins when it is defined.

= How do I lock a user account? =

On the user edit page, click Lock Account. They are signed out immediately and cannot sign in until you unlock them. You cannot lock yourself or a multisite super admin. Locking requires edit_users and edit_user. All Users has a Locked badge, row actions, bulk Lock / Unlock, and a Locked view. User History → Lock Accounts holds the custom login message and login lockout.

= How do I lock an account after failed logins? =

Open User History → Lock Accounts and check Lock an account after repeated failed logins. It stays off until you do, so installing this version does not change sign-in. Saving it needs manage_user_history and manage_options. The default is 5 failed logins within 15 minutes. Only an existing account is counted. Unknown usernames are ignored, and the password is not stored. Record logins can stay off. Reaching the limit locks that account the same way as Lock Account. They are signed out and stay locked until you unlock them on Users. A correct password that is refused because a password reset is required does not count. This can lock an administrator. Another administrator can unlock them. WP-CLI still works for a locked account. A multisite super admin is not locked.

= What happens to users locked by the Lock User Account plugin? =

On activation or upgrade, users with baba_user_locked set to yes are copied to user_history_locked once. If this plugin has no custom message yet, baba_locked_message is copied. The migration does not lock anyone else.

= How do I record logins? =

Turn on Record logins under User History → Settings. It stays off until you do. Failed logins are stored only for existing accounts. Passwords are never stored. Account History → Sessions is always available to people who can edit that user. Sessions are listed newest first. The first view shows 25. Load Pages shows the older ones, 100 per page, underneath those 25. Session tokens are not deleted. New sessions store a public client IP from CF-Connecting-IP, X-Real-IP, or the client address in X-Forwarded-For when the server address is the proxy. Sessions already stored keep that older IP until they end. Record IP addresses still applies only to history and activity rows.

On that same Sessions tab, Application Passwords lists the WordPress application passwords already on the account: name, created time, last used time, and last IP. Revoke removes that one password. Apps using it stop working. The account password is not changed, and this screen does not create a new password. You need to be able to edit users and that account. Someone who can only edit their own nicename does not see the list. There is no site-wide switch. Who Can Edit Whom still applies when it is on. The password itself is never shown or stored in account history. Revoking writes an Account History row with the name and Revoked.

= How do I restrict the dashboard? =

Open User History → Dashboard Access and turn on Restrict Dashboard Access. This stays off until you do. Enabling it requires manage_user_history and manage_options. A subscriber is redirected; administrators are not. Allow profile keeps profile.php reachable. AJAX stays unlocked unless you check that box. Remove Dashboard Access settings are imported once if present; the switch is not turned on automatically.

= How do I choose who can edit whom? =

Open User History → Who Can Edit Whom. The matrix stays off until you turn it on, so WordPress keeps deciding who can edit users. Saving a change needs manage_user_history and manage_options.

Until you save this screen, every box starts unchecked. Check the pairs you still want to allow before you turn the matrix on and save. Saving with the switch on applies the boxes you leave unchecked. Opening the page does not change a matrix you already saved. A role added after that save keeps WordPress rules until you save again.

Each row is the role doing the editing. Each column is the role on the account being edited. A checked box does not give anyone edit access. An unchecked box, after you turn the matrix on, stops that row from editing, deleting, or changing the role of accounts with that column role. Users then hides Edit and Delete for those accounts. Opening the profile directly is refused.

You can still edit your own profile. Nicename stays under Nickname. You can edit your own nicename. Changing someone else's nicename still requires permission to edit that account. On a multisite network, a super admin can still edit every user.

= How do I require a password reset? =

Open User History → Password Policy. Both controls stay off until you turn them on, so installing this version does not change who can sign in.

Check Allow a required password reset, then open Users → Edit user and click Require password reset. That person is signed out. The next sign-in with the old password is refused and tells them to use Lost your password. This plugin does not send the email. You cannot require a reset for yourself or for a multisite super admin. Someone who can edit users but not that account does not see the button, and the request fails. Who Can Edit Whom still applies when that matrix is on.

Password age is the number on the same page. 0 means passwords do not expire. Type 1 or more days to require a reset after a password reaches that age. Accounts without a saved password date start from the day you turn this on. If a saved date is already older than the number, that person must reset on the next sign-in. Saving the page gives your own account a fresh date when the new number would otherwise sign you out. Other accounts are not refreshed. Turn the number back to 0 and passwords stop expiring. Uncheck the require-reset box and a saved flag stops blocking sign-in.

Application passwords on Sessions stay listed. They cannot be used while a reset is required, and they are not deleted. WP-CLI is not blocked. A personal-data export includes the password date and whether a reset is required. Erasing personal data does not clear those, and it does not remove account history.

= How are nicenames set for new users? =

For new accounts, the plugin slugs the nicename from the display name, or from first and last name on Users → Add New. It is never the same as the username. If that slug is already used, a suffix such as -2 is added. Saving the rest of a profile does not rewrite an existing nicename. Nicename stays under Nickname. You can edit your own. Changing someone else's still requires permission to edit that account.

= How do I update old nicenames that match the username? =

On Users, click Rewrite matching nicenames. That button counts. The next screen tells you how many accounts still use the username as the nicename and how many already differ. Click Update matching nicenames and confirm. Only accounts whose nicename is still the same as the username are changed, including a username such as a-addavies whose nicename is also a-addavies. The new value follows the same display-name or first-and-last rule as a new account, and it will not stay equal to the username. If that slug is taken, a suffix such as -2 is added. Usernames are not changed. You need to be able to edit users.

= How do I get plugin updates? =

This plugin is not listed on WordPress.org. After a GitHub Release is published for a newer Version, the Plugins screen shows the update. Click Check for updates next to the plugin if you just published a Release. No GitHub token is required. The Release tag should match Version: (1.9.0 or v1.9.0).

= Where do I see last login? =

Open Users. The Last login column shows the time of that person's last successful login, or Never if they have not logged in since this version. The time is saved even when User History → Settings has login recording turned off. It stores the time only, not the IP address or the browser. Turning login recording on still keeps the separate Logins tab.

= How do I find duplicate emails or usernames? =

Open User History → Duplicates. The page lists accounts on this site that share an email address or a username. Capital letters are ignored. A blank value is not treated as a match. The page does not change, lock, or disable anyone.

= How do I see inactive users? =

Open User History → Inactive. The page lists accounts on this site that have no last-login time, and accounts whose last login is at least the number of days you type. The number starts at 90 and only changes this list. It is not saved, and there is no on/off switch. Never means there is no stamp yet. Last login is the same time as the Users column, including when login recording is off. You need manage_user_history and list_users. The page does not change sign-in, lock, email, or disable anyone.

= How do I download a CSV of users? =

On User History → Duplicates, click Download users CSV. The file is the same list of users on this site that the page checks, and it includes last login. A blank last login means there is no stamp yet. You need manage_user_history and list_users. Someone who can edit users but does not have manage_user_history does not get the file. The file does not include passwords, staff notes, or sessions, and downloading it does not change any account.

= How do I add a private note or tag on a user? =

Open Users, then Edit user. Staff notes is on that screen for people who can edit users. Someone who cannot edit users does not see the note or the tags, including on their own profile. Tags are comma-separated, such as vip, needs follow up. Users then shows a Tag link for each one, and that link lists only people with that tag. Notes and tags are user meta. There is no new table. On a multisite network, only people who can edit users see them, and the note is the same record on every site. A personal-data export includes the note and tags. Erasing personal data removes them. Account history is still kept unless you already allowed that.

= How do I turn off one user's Gravatar? =

Open Users → Edit user, or your own profile, and check Turn off Gravatar and profile photo for this user. It stays unchecked until you do that. Only that user gets a blank image from this site. Subscribers and staff work the same way. There is no site-wide switch and no new role. The user_history_disable_gravatar filter can change the choice for one user.

= How do I approve new registrations? =

Open User History → Registrations. The box is unchecked, and registration works the way it does today. Check Hold new registrations for approval and save when new people should wait. You need manage_user_history and manage_options to turn it on.

Someone who uses the public registration form, or activates a multisite signup, is listed on that page and cannot sign in until you approve them. Users → Add New still creates an account that can sign in. This page does not send a welcome email or a role-change email. WordPress's new-account email is held for people who land in the queue. After you approve someone, they use Lost your password if they still need a password. Deny deletes that new account only. People who already had accounts are not added to the list. If you turn the switch off later, new signups work as before, and anyone still waiting stays waiting until you approve or deny them. Welcome and role-change emails live on User History → Emails. Those switches stay off until you turn them on, and they still do not email someone who is waiting. Approving a person here does not send the welcome email.

= How do I send a welcome or role-change email? =

Open User History → Emails. Both boxes are unchecked, and nothing new is sent. Check the one you want and save. You need manage_user_history and manage_options to turn one on.

The welcome email goes to a new account that is not waiting for approval. Users → Add New can receive it. A public signup that is still waiting does not. Approving that person on Registrations does not send it either. It does not replace the new-account email WordPress already sends, and it does not include a password.

The role-change email goes to that person when a role they already had changes, including a second role. The first role on a new account does not send it. Someone who is still waiting is not emailed. WP-CLI does not send either message. Saving the page does not send a message by itself.

= How do I restrict registration usernames? =

Open User History → Username Restrictions and turn the feature on. It stays off until you do. Block exact names or fragments, optionally disallow spaces, and use Test Usernames to see the same reasons. Existing accounts are never renamed. Users → Add New and Change Username bypass the rules unless you also apply them to administrators. Restrict Usernames settings are imported once if present; the switch is not turned on automatically.

== Screenshots ==

1. Account History section on the user edit page
2. Change username feature
3. Search results showing users found by previous email/username

== Changelog ==

= 1.20.0 =
* Added User History → Emails. Welcome and role-change emails stay off until an admin turns them on
* A person who is still waiting for approval is not emailed. Approving them does not send the welcome email. No password is included
* The first role on a new account does not send the role-change email. WP-CLI does not send either message

= 1.19.0 =
* Added User History → Registrations. It stays off until an admin turns it on, so an update does not change registration or sign-in
* Public registrations and multisite signup activations wait in the queue and cannot sign in until approved. Users → Add New is not held
* Approve does not send email. Deny deletes only that waiting account. WordPress's new-account email is held while someone is waiting

= 1.18.0 =
* Added User History → Inactive, a read-only list of accounts on this site with no last-login time, or a last login older than the number of days on the page
* The day count starts at 90 and only changes that list. It is not saved. There is no on/off switch, and sign-in is unchanged
* You need manage_user_history and list_users. The page does not lock, email, or disable anyone

= 1.17.0 =
* Added optional login lockout on User History → Lock Accounts. It stays off until an admin turns it on, so an update does not change sign-in
* After the chosen number of failed logins for an existing account, within the chosen minutes, that account is locked and signed out. Unknown usernames are ignored. No password is stored. A multisite super admin is not locked
* Who Can Edit Whom now starts with every box unchecked until the matrix is saved. A matrix an admin already saved is left as it is. The matrix stays off until an admin turns it on. Your own profile, including nicename under Nickname, stays editable. On multisite, a super admin can still edit every user

= 1.16.0 =
* Added User History → Password Policy. Required password resets and password age both stay off until an admin turns them on
* Require password reset signs that user out until they use Lost your password. You cannot require it for yourself or a multisite super admin. No email is sent and no password is stored
* Password age of 0 does not expire passwords. A positive number requires a reset after that many days. Accounts without a saved date start from the day you turn it on

= 1.15.0 =
* Added an Application Passwords list on Account History → Sessions for people who can edit users
* Revoke removes one existing WordPress application password. The account password is not changed, and this screen does not create a new password
* There is no on/off switch. Who Can Edit Whom still applies when it is on. Someone who can only edit their own nicename does not see the list

= 1.14.0 =
* Added User History → Who Can Edit Whom, a role matrix that stays off until an admin turns it on
* Unchecking a box stops a role that can already edit users from editing, deleting, or changing the role of that other role. Checked boxes do not grant edit access
* Your own profile stays editable. Nicename stays under Nickname. On multisite, a super admin can still edit every user

= 1.13.0 =
* Added a Last login column on Users. A successful login saves the time even when login recording is off
* Added User History → Duplicates, a read-only list of accounts on this site that share an email or username
* Added a CSV download of that same user list, including last login. It requires manage_user_history and list_users, and it does not lock or change anyone
* A personal-data export includes last login. Erasing personal data removes that stamp. Account history is unchanged

= 1.12.1 =
* Fixed Rewrite matching nicenames so accounts whose nicename is still the username are updated, including a username like a-addavies
* The new nicename uses the display name, or first and last name, and is never left equal to the username
* You can edit your own nicename under Nickname. Editing someone else's nicename still requires permission to edit that account

= 1.12.0 =
* Added a private staff note on the user profile. Only people who can edit users can see or save it
* Added tags on that same profile, stored as user meta, with a tag filter on Users
* A personal-data export includes the note and tags. Erasing personal data removes them. Account history is unchanged

= 1.11.1 =
* Added a Users screen button to rewrite nicenames that still match the username
* The button counts matches first, then asks you to confirm before it writes
* After the update, Users shows how many nicenames changed and how many were skipped
* Accounts whose nicename already differs from the username are left alone

= 1.11.0 =
* Added a profile checkbox to turn off Gravatar and the profile photo for that user
* Left the checkbox unchecked, so photos stay until someone checks that user
* Subscribers and staff are treated the same. There is no site-wide switch and no new role

= 1.10.0 =
* Sessions lists the newest login first and shows 25 sessions until Load Pages is clicked
* Older sessions then load 100 per page, under those 25. Session tokens are not deleted
* New sessions store a public client IP from CF-Connecting-IP, X-Real-IP, or X-Forwarded-For when the server address is the proxy
* Existing session rows keep their stored IP until that session ends. History and activity IP collection is unchanged

= 1.9.0 =
* Show plugin updates in wp-admin from this repo's public GitHub Releases
* Vendored Plugin Update Checker so sites do not need Composer or a GitHub token
* Added a GitHub Action that publishes a Release when Version: is bumped on main

= 1.8.0 =
* Generated a unique nicename for new accounts from display name or first+last
* Kept the nicename different from the username and added a suffix when that slug was already taken
* Left existing accounts unchanged; the profile Nicename field stays editable under Nickname

= 1.7.0 =
* Added an optional site-wide Activity Log (default off) under User History → Activity Log
* Reused the existing daily retention hook to prune both account history and activity rows; no second cron and no TRUNCATE
* Clear Activity Log requires manage_user_history and a real transaction

= 1.6.0 =
* Added optional registration username rules under User History → Username Restrictions (default off)
* Added a Test Usernames tool and optional apply-to-admins checks for Add New and Change Username
* Imported Restrict Usernames settings once without auto-enabling the rules

= 1.5.0 =
* Added optional /wp-admin restriction under User History → Dashboard Access (default off)
* Imported Remove Dashboard Access settings once without auto-enabling the restriction

= 1.4.0 =
* Added optional login/logout/failed-login recording (default off) with encrypted, non-searchable user-agents
* Added Account History Logins and Sessions tabs, plus Log Out Everywhere

= 1.3.0 =
* Added account lock/unlock with session termination, login and application-password blocking, and a Locked view on All Users
* Added User History → Lock Accounts for a custom lock message
* Migrated Lock User Account plugin flags once

= 1.2.0 =
* Added a User History admin menu after Users, with Settings as the only page
* Exposed retention (default 0 / keep forever) and IP collection (default on) on Settings
* Added Clear All Logs behind manage_user_history, using a real transaction and a maintenance event
* Linked Settings from the Plugins screen

= 1.1.1 =
* Replaced hard-coded administrator role-name checks with edit_users / edit_user capability policy for nicename edits
* Built the empty-history notice with text nodes instead of a jQuery .html() string
* Omitted raw database and update error details from logs unless WP_DEBUG is enabled
* Documented that history encryption does not protect a fully compromised WordPress host

= 1.1.0 =
* Required the dedicated manage_user_history capability to clear history, granted to administrators on activation and upgrade
* Left viewing and historical search on the existing edit_users / edit_user checks
* Added optional retention pruning that stays off until a positive day count is configured
* Registered WordPress personal-data export and a conservative eraser that retains history by default
* Documented uninstall so history is kept unless the operator explicitly chooses deletion
* Made operator IP collection optional without changing the default

= 1.0.9 =
* Replaced unauthenticated AES-256-CBC history encryption with versioned authenticated encryption
* Kept legacy ciphertext readable during migration and showed decryption failures instead of blank values
* Added salt-derived key versioning and rotation without a separate key store

= 1.0.8 =
* Kept historical user-search matches inside the existing WordPress user query
* Preserved exclude, site membership, and other query restrictions when a previous value matches

= 1.0.7 =
* Required and verified InnoDB for the history table during activation and upgrade
* Refused history clearing and username changes when transactional storage is unavailable
* Checked transaction begin, commit, and rollback results before treating destructive actions as complete

= 1.0.6 =
* Made username changes and the multisite super-administrator mapping verify-and-compensate on failure
* Added failure-injection coverage for mapping, identity, and audit writes

= 1.0.5 =
* Restricted multisite username changes to network super administrators with manage_network_users
* Added single-site and multisite authorization regression coverage

= 1.0.4 =
* Bounded historical search input, unique tokens, and serialized token storage
* Replaced oversized searchable audit values with an encrypted omission notice
* Cleared legacy search-token payloads that exceed the new storage budget

= 1.0.3 =
* Added Delete User button on user edit page for quick access
* Added Requires at least and Requires PHP headers to plugin file
* Code improvements for WordPress.org plugin directory compliance

= 1.0.2 =
* Added Clear Log button to delete history for a user
* Improved role change tracking for Members plugin compatibility
* Fixed false positive password change logging when saving without changes
* Fixed duplicate role change entries

= 1.0.1 =
* Added search functionality to find users by previous email/username
* Added database index for faster history searches
* Improved password change logging (no values stored)
* Added table existence check to prevent errors

= 1.0.0 =
* Initial release
* Track user profile changes
* Change username feature
* Account History display on user edit page

== Upgrade Notice ==

= 1.20.0 =
User History → Emails is off until you turn a message on. An update does not send welcome or role-change email. Registrations still does not email someone who is waiting, and Approve still does not send the welcome email.

= 1.19.0 =
User History → Registrations is off until you turn it on. Registration and sign-in do not change on update. The page does not send welcome or role-change email.

= 1.18.0 =
User History → Inactive lists accounts that have not signed in for the number of days on the page, or that have no last-login time. The page only looks. Sign-in does not change, and there is no on/off switch.

= 1.17.0 =
Login lockout is off until you turn it on under User History → Lock Accounts. Sign-in does not change on update. Who Can Edit Whom still stays off. A matrix you already saved is left as it is. A matrix you have not saved yet shows every box unchecked.

= 1.16.0 =
Password Policy is off until you turn it on. Sign-in, nicename editing, Sessions application passwords, and who can edit whom stay as they are until then.

= 1.15.0 =
Account History → Sessions lists WordPress application passwords for people who can edit that user. Revoke removes one. It does not create a password or change who can edit whom.

= 1.14.0 =
User History has an optional Who Can Edit Whom matrix. It stays off, so who can edit users does not change until you turn it on and uncheck a box. Your own profile and nicename are unchanged.

= 1.13.0 =
Users shows a Last login column. User History → Duplicates lists shared emails and usernames and can download a user CSV. Nothing is locked or changed.

= 1.12.1 =
Rewrite matching nicenames now updates accounts whose nicename is still the username. You can edit your own nicename under Nickname. Other profile fields are unchanged.

= 1.12.0 =
User profiles have a private staff note and tags for people who can edit users. Users can filter by a tag. Someone who cannot edit users does not see the note.

= 1.11.1 =
Users has a button to rewrite nicenames that still match the username. It asks you to confirm, then shows how many changed and how many were skipped. Other nicenames stay as they are.

= 1.11.0 =
Each profile has a checkbox to turn off that user's Gravatar and profile photo. It stays unchecked until you check it. Other users are not changed.

= 1.10.0 =
The Sessions tab shows the 25 newest sessions first. Load Pages shows older sessions 100 at a time. Nothing is deleted. New sessions record a public client IP when the server address is the proxy. Existing session rows keep their old IP until they end.

= 1.9.0 =
Adds GitHub Release updates on the Plugins screen. After this version is published as a GitHub Release, newer Releases appear as normal WordPress plugin updates.

= 1.8.0 =
New accounts get a unique nicename from display name or first+last. It is never the username. Existing accounts are not changed.

= 1.7.0 =
Adds an optional site-wide Activity Log. It stays off until you enable it. Retention still defaults to 0 (keep forever) and the existing daily hook prunes both tables.

= 1.6.0 =
Adds optional registration username rules. They stay off until you enable them. Existing Restrict Usernames settings are imported once but the rules are not turned on automatically.

= 1.5.0 =
Adds optional dashboard access control. It stays off until you enable it. Existing Remove Dashboard Access settings are imported once but the restriction is not turned on automatically.

= 1.4.0 =
Adds optional login recording (off by default) and a Sessions tab. Existing sites do not start logging logins until you turn the setting on.

= 1.3.0 =
Adds account locking. Users already locked by Lock User Account stay locked. WP-CLI still works for locked accounts.

= 1.2.0 =
Adds a User History Settings screen. Retention stays 0 (keep forever) and IP collection stays on until you change them.

= 1.1.1 =
Uses capability checks for nicename edits and keeps raw database errors out of logs unless WP_DEBUG is on.

= 1.1.0 =
Adds a dedicated clear-history capability and optional retention/privacy controls. Existing history is kept unless an operator explicitly enables pruning, erasure, or uninstall deletion.

= 1.0.9 =
Stores sensitive history with authenticated encryption and migrates readable legacy rows.

= 1.0.8 =
Keeps historical user search inside existing All Users query restrictions.

= 1.0.7 =
Requires InnoDB for history clearing and username changes, and refuses those actions when a transaction cannot be guaranteed.

= 1.0.6 =
Makes username changes and super-administrator mapping failure-safe.

= 1.0.5 =
Restricts network-global username changes to appropriately authorized multisite administrators.

= 1.0.4 =
Limits historical search resource use and removes oversized legacy token payloads.

= 1.0.3 =
Adds Delete User button on user edit page. Code improvements for WordPress.org compliance.

= 1.0.2 =
Adds Clear Log button, fixes role tracking with Members plugin, and fixes false positive password logging.

= 1.0.1 =
Adds ability to search users by their previous email or username on the All Users page.
