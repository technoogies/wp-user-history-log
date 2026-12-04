<?php

/**
 * Uninstall handler for WP User History Log.
 *
 * History is kept by default so uninstalling the plugin does not erase the audit trail.
 * Set USER_HISTORY_DELETE_DATA_ON_UNINSTALL to true in wp-config.php, or store a truthy
 * user_history_delete_data_on_uninstall option, before deleting the plugin if the
 * operator wants the table and plugin options removed.
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

/**
 * Remove plugin tables and options for the current site only when explicitly requested.
 */
function user_history_uninstall_current_site() {
    if (function_exists('wp_unschedule_hook')) {
        wp_unschedule_hook('user_history_prune_history');
    }

    $delete_data = (defined('USER_HISTORY_DELETE_DATA_ON_UNINSTALL') && USER_HISTORY_DELETE_DATA_ON_UNINSTALL)
        || (bool) get_option('user_history_delete_data_on_uninstall');

    if (!$delete_data) {
        return;
    }

    global $wpdb;

    $table_name = $wpdb->prefix . 'user_history';
    if (preg_match('/^[A-Za-z0-9_]+$/', $table_name)) {
        $wpdb->query("DROP TABLE IF EXISTS `{$table_name}`");
    }

    $activity_table = $wpdb->prefix . 'user_activity_log';
    if (preg_match('/^[A-Za-z0-9_]+$/', $activity_table)) {
        $wpdb->query("DROP TABLE IF EXISTS `{$activity_table}`");
    }

    delete_option('user_history_version');
    delete_option('user_history_key_version');
    delete_option('user_history_retired_key_versions');
    delete_option('user_history_crypto_current');
    delete_option('user_history_retention_days');
    delete_option('user_history_collect_ip');
    delete_option('user_history_login_tracking_enabled');
    delete_option('user_history_locked_message');
    delete_option('user_history_migrated_lock');
    delete_option('user_history_login_lockout_enabled');
    delete_option('user_history_login_lockout_attempts');
    delete_option('user_history_login_lockout_minutes');
    delete_option('user_history_dashboard_access_enabled');
    delete_option('user_history_dashboard_access_switch');
    delete_option('user_history_dashboard_access_cap');
    delete_option('user_history_dashboard_redirect_url');
    delete_option('user_history_dashboard_enable_profile');
    delete_option('user_history_dashboard_login_message');
    delete_option('user_history_dashboard_lock_ajax');
    delete_option('user_history_dashboard_url_allowlist');
    delete_option('user_history_migrated_rda');
    delete_option('user_history_username_restrictions_enabled');
    delete_option('user_history_username_disallow_spaces');
    delete_option('user_history_username_min_length');
    delete_option('user_history_username_max_length');
    delete_option('user_history_username_blocklist');
    delete_option('user_history_username_partial_blocklist');
    delete_option('user_history_username_required_partials');
    delete_option('user_history_username_error_message');
    delete_option('user_history_username_apply_to_admins');
    delete_option('user_history_migrated_restrict_usernames');
    delete_option('user_history_activity_log_enabled');
    delete_option('user_history_activity_log_events');
    delete_option('user_history_delete_data_on_uninstall');
    delete_option('user_history_edit_matrix_enabled');
    delete_option('user_history_edit_matrix');
    delete_option('user_history_force_password_reset_enabled');
    delete_option('user_history_password_max_age_days');
    delete_option('user_history_password_age_started_at');
    delete_option('user_history_password_reset_message');
    delete_option('user_history_registration_approval_enabled');
    delete_option('user_history_welcome_email_enabled');
    delete_option('user_history_welcome_email_subject');
    delete_option('user_history_welcome_email_body');
    delete_option('user_history_role_email_enabled');
    delete_option('user_history_role_email_subject');
    delete_option('user_history_role_email_body');

    if (function_exists('delete_metadata')) {
        delete_metadata('user', 0, 'user_history_locked', '', true);
        delete_metadata('user', 0, 'user_history_login_failures', '', true);
        delete_metadata('user', 0, 'user_history_disable_gravatar', '', true);
        delete_metadata('user', 0, 'user_history_staff_note', '', true);
        delete_metadata('user', 0, 'user_history_staff_tag', '', true);
        delete_metadata('user', 0, 'user_history_last_login', '', true);
        delete_metadata('user', 0, 'user_history_force_password_reset', '', true);
        delete_metadata('user', 0, 'user_history_password_changed_at', '', true);
        delete_metadata('user', 0, 'user_history_registration_status', '', true);
        delete_metadata('user', 0, 'user_history_registration_requested_at', '', true);
    }
}

if (is_multisite()) {
    $site_ids = get_sites(
        [
            'fields'   => 'ids',
            'number'   => 500,
            'archived' => 0,
            'deleted'  => 0,
            'spam'     => 0,
        ]
    );

    foreach ((array) $site_ids as $site_id) {
        $site_id = (int) $site_id;
        if (!user_history_site_tables_are_available($site_id)) {
            continue;
        }

        switch_to_blog($site_id);
        user_history_uninstall_current_site();
        restore_current_blog();
    }
} else {
    user_history_uninstall_current_site();
}

/**
 * Skip leftover blog records whose tables were already removed.
 */
function user_history_site_tables_are_available($site_id) {
    global $wpdb;

    $site_id = (int) $site_id;
    if ($site_id < 1) {
        return false;
    }

    $table = $wpdb->get_blog_prefix($site_id) . 'options';
    if (!preg_match('/^[A-Za-z0-9_]+$/', $table)) {
        return false;
    }

    $previous_suppress = $wpdb->suppress_errors(true);
    $found = $wpdb->get_var("SHOW CREATE TABLE `{$table}`");
    $wpdb->suppress_errors($previous_suppress);

    return is_string($found) && $found !== '';
}
