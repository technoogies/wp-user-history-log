<?php

use PHPUnit\Framework\TestCase;

final class PluginSourceSecurityTest extends TestCase
{
    private string $source;

    protected function setUp(): void
    {
        $this->source = file_get_contents(dirname(__DIR__, 2) . '/wp-user-history-logging.php');
    }

    public function test_direct_web_access_is_blocked_before_plugin_code_runs(): void
    {
        $guard_position = strpos($this->source, "if (!defined('ABSPATH'))");
        $class_position = strpos($this->source, 'class User_History');

        $this->assertNotFalse($guard_position);
        $this->assertNotFalse($class_position);
        $this->assertLessThan($class_position, $guard_position);
    }

    public function test_ajax_actions_are_authenticated_only(): void
    {
        $this->assertStringContainsString('wp_ajax_load_more_user_history', $this->source);
        $this->assertStringContainsString('wp_ajax_user_history_change_username', $this->source);
        $this->assertStringContainsString('get_admin_username_error', $this->source);
        $this->assertStringContainsString('wp_ajax_clear_user_history', $this->source);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $this->source);

        $settings = $this->settingsSource();
        $this->assertStringContainsString('wp_ajax_user_history_clear_all_logs', $settings);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $settings);

        $lock = $this->lockSource();
        $this->assertStringContainsString("wp_ajax_' . self::AJAX_ACTION", $lock);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $lock);
        $this->assertStringNotContainsString('ipinfo.io', $lock);
        $this->assertStringNotContainsString('TRUNCATE', $lock);
        $this->assertStringContainsString("defined('WP_CLI') && WP_CLI", $lock);
        $this->assertStringContainsString('current_operator_can_lock_user', $lock);

        $login = $this->loginSource();
        $this->assertStringContainsString("wp_ajax_' . self::DESTROY_ACTION", $login);
        $this->assertStringContainsString("wp_ajax_' . self::LOAD_PAGES_ACTION", $login);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $login);
        $this->assertStringContainsString('attach_session_information', $login);
        $this->assertStringContainsString('set_logged_in_cookie', $login);
        $this->assertStringContainsString('HTTP_CF_CONNECTING_IP', $login);
        $this->assertStringContainsString('HTTP_X_REAL_IP', $login);
        $this->assertStringContainsString('HTTP_X_FORWARDED_FOR', $login);
        $this->assertStringContainsString('FILTER_FLAG_NO_PRIV_RANGE', $login);
        $this->assertStringNotContainsString('user_history_collect_ip', $login);
        $this->assertStringNotContainsString('ipinfo.io', $login);
        $this->assertStringNotContainsString('TRUNCATE', $login);
        $this->assertStringContainsString("get_option(self::OPTION_KEY, '0')", $login);
        $this->assertStringContainsString('current_operator_can_destroy_sessions', $login);
        $this->assertStringContainsString('parse_user_agent', $login);

        $dashboard = $this->dashboardSource();
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $dashboard);
        $this->assertStringNotContainsString('ipinfo.io', $dashboard);
        $this->assertStringNotContainsString('TRUNCATE', $dashboard);
        $this->assertStringNotContainsString('is_plugin_active', $dashboard);
        $this->assertStringContainsString("get_option(self::OPTION_ENABLED, '0')", $dashboard);
        $this->assertStringContainsString('current_operator_can_enable', $dashboard);
        $this->assertStringContainsString("current_user_can('manage_options')", $dashboard);
        $this->assertStringContainsString('maybe_import_rda_settings', $dashboard);
        $this->assertStringContainsString('should_restrict_ajax_request', $dashboard);
        $this->assertStringContainsString('request_matches_allowlist', $dashboard);

        $usernames = $this->usernameSource();
        $this->assertStringContainsString("wp_ajax_' . self::TEST_ACTION", $usernames);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $usernames);
        $this->assertStringNotContainsString('ipinfo.io', $usernames);
        $this->assertStringNotContainsString('TRUNCATE', $usernames);
        $this->assertStringNotContainsString('is_plugin_active', $usernames);
        $this->assertStringContainsString("get_option(self::OPTION_ENABLED, '0')", $usernames);
        $this->assertStringContainsString("apply_filters('user_history_validate_username'", $usernames);
        $this->assertStringContainsString('get_admin_username_error', $usernames);
        $this->assertStringContainsString('maybe_import_restrict_usernames_settings', $usernames);
        $this->assertStringContainsString('createTextNode', $usernames);
        $this->assertStringNotContainsString('innerHTML', $usernames);

        $newNicename = $this->newUserNicenameSource();
        $this->assertStringContainsString("if (!defined('ABSPATH'))", $newNicename);
        $this->assertStringContainsString("add_filter('wp_pre_insert_user_data'", $newNicename);
        $this->assertStringContainsString('if ($update || !is_array($data))', $newNicename);
        $this->assertStringContainsString('sanitize_nicename_value', $newNicename);
        $this->assertStringContainsString('is_nicename_unique', $newNicename);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $newNicename);
        $this->assertStringNotContainsString('TRUNCATE', $newNicename);
        $this->assertStringNotContainsString('ipinfo.io', $newNicename);
        $this->assertStringNotContainsString('wp_update_user', $newNicename);
        $this->assertStringNotContainsString('get_users', $newNicename);
        $this->assertStringContainsString('nicename_for_existing_user', $newNicename);

        $rewrite = $this->nicenameRewriteSource();
        $this->assertStringContainsString("if (!defined('ABSPATH'))", $rewrite);
        $this->assertStringContainsString("current_user_can('edit_users')", $rewrite);
        $this->assertStringContainsString("current_user_can('manage_network_users')", $rewrite);
        $this->assertStringContainsString("current_user_can('edit_user'", $rewrite);
        $this->assertStringContainsString('wp_verify_nonce', $rewrite);
        $this->assertStringContainsString('user_history_nicename_rewrite_preview', $rewrite);
        $this->assertStringContainsString('user_history_nicename_rewrite_confirm', $rewrite);
        $this->assertStringContainsString("add_action('load-users.php'", $rewrite);
        $this->assertStringContainsString('REQUEST_METHOD', $rewrite);
        $this->assertStringContainsString('nicename_matches_login', $rewrite);
        $this->assertStringContainsString('nicename_for_existing_user', $rewrite);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $rewrite);
        $this->assertStringNotContainsString('TRUNCATE', $rewrite);
        $this->assertStringNotContainsString('innerHTML', $rewrite);
        $this->assertStringNotContainsString('ipinfo.io', $rewrite);
        $this->assertStringContainsString('boot_nicename_rewrite', $this->source);
        $this->assertStringContainsString('class-nicename-rewrite.php', $this->source);

        $activity = $this->activitySource();
        $this->assertStringContainsString("wp_ajax_' . self::CLEAR_ACTION", $activity);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $activity);
        $this->assertStringNotContainsString('ipinfo.io', $activity);
        $this->assertStringNotContainsString('TRUNCATE', $activity);
        $this->assertStringContainsString("get_option(self::OPTION_ENABLED, '0')", $activity);
        $this->assertStringContainsString('ENGINE=InnoDB', $activity);
        $this->assertStringContainsString('user_history_user_locked', $activity);
        $this->assertStringContainsString('user_history_user_unlocked', $activity);
        $this->assertStringContainsString('user_history_username_changed', $activity);
        $this->assertStringContainsString('REMOTE_ADDR', $activity);
        $this->assertStringNotContainsString('HTTP_X_FORWARDED_FOR', $activity);
        $this->assertStringNotContainsString('HTTP_CF_CONNECTING_IP', $activity);
        $this->assertStringNotContainsString('HTTP_X_REAL_IP', $activity);
        $this->assertStringNotContainsString('HTTP_X_FORWARDED_FOR', $this->source);
        $this->assertStringNotContainsString('HTTP_CF_CONNECTING_IP', $this->source);
        $this->assertStringNotContainsString('HTTP_X_REAL_IP', $this->source);
        $this->assertStringNotContainsString('innerHTML', $activity);

        $updater = $this->updaterSource();
        $this->assertStringContainsString("if (!defined('ABSPATH'))", $updater);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $updater);
        $this->assertStringNotContainsString('->setAuthentication(', $updater);
        $this->assertStringNotContainsString('TRUNCATE', $updater);
        $this->assertStringContainsString('https://github.com/technoogies/wp-user-history-log', $updater);
    }

    public function test_plugin_has_no_outbound_http_calls(): void
    {
        $http_pattern = '/\b(?:wp_remote_(?:get|post|request)|curl_exec|file_get_contents\s*\(\s*[\'"]https?:)/';
        $this->assertDoesNotMatchRegularExpression($http_pattern, $this->source);

        $root = dirname(__DIR__, 2);
        $first_party = array_merge(
            [$root . '/uninstall.php'],
            glob($root . '/includes/*.php') ?: []
        );

        foreach ($first_party as $file) {
            $contents = file_get_contents($file);
            $this->assertNotFalse($contents);
            $this->assertDoesNotMatchRegularExpression(
                $http_pattern,
                $contents,
                basename($file) . ' must not add outbound HTTP calls'
            );
        }
    }

    public function test_history_table_creation_requires_innodb(): void
    {
        $this->assertMatchesRegularExpression('/CREATE TABLE[\s\S]*ENGINE=InnoDB/', $this->source);
        $this->assertStringContainsString('ensure_history_table_engine', $this->source);
        $this->assertStringContainsString('begin_required_transaction', $this->source);
        $this->assertStringNotContainsString('maybe_begin_transaction', $this->source);
    }

    public function test_historical_search_does_not_append_an_outer_or(): void
    {
        $this->assertStringContainsString('insert_historical_ids_into_search_group', $this->source);
        $this->assertStringNotContainsString('$query->query_where .= " OR', $this->source);
    }

    public function test_new_history_writes_use_authenticated_encryption(): void
    {
        $this->assertStringContainsString('sodium_crypto_secretbox', $this->source);
        $this->assertStringContainsString('aes-256-gcm', $this->source);
        $this->assertStringContainsString("CRYPTO_ENVELOPE = 'uh1'", $this->source);
        $this->assertStringContainsString('decrypt_legacy_cbc', $this->source);
    }

    public function test_clear_history_requires_dedicated_capability(): void
    {
        $this->assertStringContainsString("CLEAR_HISTORY_CAPABILITY = 'manage_user_history'", $this->source);
        $this->assertStringContainsString('current_operator_can_clear_history', $this->source);
        $this->assertStringContainsString('grant_history_management_capability', $this->source);
        $this->assertStringContainsString('wp_privacy_personal_data_exporters', $this->source);
        $this->assertStringContainsString('wp_privacy_personal_data_erasers', $this->source);
        $this->assertStringContainsString("apply_filters('user_history_erase_personal_data', false", $this->source);
        $this->assertStringContainsString("get_option('user_history_retention_days', 0)", $this->source);
        $this->assertDoesNotMatchRegularExpression(
            "/get_option\(\s*'user_history_retention_days'\s*,\s*30/",
            $this->source
        );
        $this->assertStringNotContainsString('TRUNCATE', $this->source);
    }

    public function test_settings_module_keeps_fork_defaults_and_clear_all_guards(): void
    {
        $settings = $this->settingsSource();

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $settings);
        $this->assertMatchesRegularExpression("/'default'\s*=>\s*0/", $settings);
        $this->assertDoesNotMatchRegularExpression(
            "/user_history_retention_days',\s*30/",
            $settings
        );
        $this->assertStringNotContainsString('TRUNCATE', $settings);
        $this->assertStringContainsString("MENU_SLUG = 'user-history'", $settings);
        $this->assertStringContainsString('User_History_Activity_Log::MENU_SLUG', $settings);
        $this->assertStringContainsString('User_History_Dashboard_Access::MENU_SLUG', $settings);
        $this->assertStringContainsString('User_History_Username_Restrictions::MENU_SLUG', $settings);
        $this->assertStringContainsString('CLEAR_HISTORY_CAPABILITY', $settings);
        $this->assertStringContainsString('0 means keep history forever', $settings);
        $this->assertStringContainsString("get_option('user_history_collect_ip', '1')", $settings);
        $this->assertStringContainsString("get_option(User_History_Login_Tracker::OPTION_KEY, '0')", $settings);
        $this->assertDoesNotMatchRegularExpression(
            "/user_history_login_tracking_enabled',\s*'1'/",
            $settings
        );
        $this->assertStringNotContainsString('user_history_disable_staff_gravatar', $settings);
        $this->assertStringNotContainsString('Turn off Gravatar and profile photos for staff', $settings);
    }

    public function test_profile_photo_is_per_user_and_off_until_checked(): void
    {
        $photos = $this->profilePhotoSource();

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $photos);
        $this->assertStringContainsString("META_KEY = 'user_history_disable_gravatar'", $photos);
        $this->assertStringContainsString('get_user_meta($user_id, self::META_KEY, true)', $photos);
        $this->assertStringContainsString("apply_filters('user_history_disable_gravatar'", $photos);
        $this->assertStringContainsString("includes_url('images/blank.gif')", $photos);
        $this->assertStringContainsString("add_action('show_user_profile'", $photos);
        $this->assertStringContainsString("add_action('edit_user_profile'", $photos);
        $this->assertStringContainsString("current_user_can('edit_user', \$user_id)", $photos);
        $this->assertStringNotContainsString('CREATE TABLE', $photos);
        $this->assertStringNotContainsString('TRUNCATE', $photos);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $photos);
        $this->assertStringNotContainsString('gravatar.com', $photos);
        $this->assertStringNotContainsString('add_role', $photos);
        $this->assertStringNotContainsString('is_staff', $photos);
        $this->assertStringContainsString('boot_profile_photo', $this->source);
        $this->assertStringContainsString('class-profile-photo.php', $this->source);
        $this->assertStringNotContainsString('boot_staff_avatars', $this->source);
        $this->assertStringNotContainsString('class-staff-avatars.php', $this->source);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_disable_gravatar', '', true)", $uninstall);
        $this->assertStringNotContainsString('user_history_disable_staff_gravatar', $uninstall);
    }

    public function test_staff_notes_are_private_user_meta_without_a_new_table(): void
    {
        $notes = $this->staffNotesSource();

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $notes);
        $this->assertStringContainsString("META_NOTE = 'user_history_staff_note'", $notes);
        $this->assertStringContainsString("META_TAG = 'user_history_staff_tag'", $notes);
        $this->assertStringContainsString("current_user_can('edit_users')", $notes);
        $this->assertStringContainsString("current_user_can('edit_user', \$user_id)", $notes);
        $this->assertStringContainsString("add_filter('views_users'", $notes);
        $this->assertStringContainsString("add_filter('users_list_table_query_args'", $notes);
        $this->assertStringContainsString('wp_privacy_personal_data_exporters', $notes);
        $this->assertStringContainsString('wp_privacy_personal_data_erasers', $notes);
        $this->assertStringNotContainsString('CREATE TABLE', $notes);
        $this->assertStringNotContainsString('TRUNCATE', $notes);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $notes);
        $this->assertStringNotContainsString('wp_ajax_', $notes);
        $this->assertStringNotContainsString('ipinfo.io', $notes);
        $this->assertStringContainsString('boot_staff_notes', $this->source);
        $this->assertStringContainsString('class-staff-notes.php', $this->source);
        $this->assertStringContainsString('boot_profile_photo', $this->source);
        $this->assertStringContainsString('boot_nicename_rewrite', $this->source);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_staff_note', '', true)", $uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_staff_tag', '', true)", $uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_disable_gravatar', '', true)", $uninstall);
    }

    public function test_user_directory_is_read_only_and_capability_gated(): void
    {
        $directory = $this->userDirectorySource();

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $directory);
        $this->assertStringContainsString("META_LAST_LOGIN = 'user_history_last_login'", $directory);
        $this->assertStringContainsString("add_action('wp_login'", $directory);
        $this->assertStringContainsString('update_user_meta($user_id, self::META_LAST_LOGIN', $directory);
        $this->assertSame(1, substr_count($directory, 'update_user_meta('));
        $this->assertStringContainsString("add_filter('manage_users_columns'", $directory);
        $this->assertStringContainsString('function query_site_users(', $directory);
        $this->assertStringContainsString('return $this->query_site_users();', $directory);
        $this->assertStringContainsString('$rows = $this->query_site_users();', $directory);
        $this->assertStringContainsString('$this->send_csv($this->export_rows());', $directory);
        $this->assertStringContainsString('current_operator_can_export', $directory);
        $this->assertStringContainsString('User_History::CLEAR_HISTORY_CAPABILITY', $directory);
        $this->assertStringContainsString("current_user_can('list_users')", $directory);
        $this->assertStringContainsString('wp_verify_nonce', $directory);
        $this->assertStringContainsString("'blog_id' => get_current_blog_id()", $directory);
        $this->assertStringContainsString("admin_post_' . self::EXPORT_ACTION", $directory);
        $this->assertStringNotContainsString('admin_post_nopriv_', $directory);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $directory);
        $this->assertStringNotContainsString('wp_ajax_', $directory);
        $this->assertStringNotContainsString('user_history_login_tracking_enabled', $directory);
        $this->assertStringContainsString("\$key === 'user_history_locked'", $directory);
        $this->assertStringNotContainsString('user_history_toggle_lock', $directory);
        $this->assertStringNotContainsString('user_pass', $directory);
        $this->assertStringNotContainsString('user_history_staff_note', $directory);
        $this->assertStringNotContainsString('wp_update_user', $directory);
        $this->assertStringNotContainsString('wp_delete_user', $directory);
        $this->assertStringNotContainsString('wp_insert_user', $directory);
        $this->assertStringNotContainsString('CREATE TABLE', $directory);
        $this->assertStringNotContainsString('TRUNCATE', $directory);
        $this->assertStringNotContainsString('ipinfo.io', $directory);
        $this->assertStringNotContainsString('innerHTML', $directory);
        $this->assertStringNotContainsString('HTTP_X_FORWARDED_FOR', $directory);
        $this->assertStringContainsString('wp_privacy_personal_data_exporters', $directory);
        $this->assertStringContainsString('wp_privacy_personal_data_erasers', $directory);
        $this->assertStringContainsString('delete_user_meta($user_id, self::META_LAST_LOGIN)', $directory);
        $this->assertStringContainsString('boot_user_directory', $this->source);
        $this->assertStringContainsString('class-user-directory.php', $this->source);
        $this->assertStringContainsString('boot_staff_notes', $this->source);
        $this->assertStringContainsString('boot_profile_photo', $this->source);
        $this->assertStringContainsString('boot_nicename_rewrite', $this->source);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_last_login', '', true)", $uninstall);
    }

    public function test_inactive_user_report_is_read_only_and_does_not_change_login(): void
    {
        $report = file_get_contents(dirname(__DIR__, 2) . '/includes/class-inactive-users.php');
        $this->assertNotFalse($report);

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $report);
        $this->assertStringContainsString("MENU_SLUG = 'user-history-inactive'", $report);
        $this->assertStringContainsString('function query_site_users(', $this->userDirectorySource());
        $this->assertStringContainsString('query_site_users()', $report);
        $this->assertStringContainsString('current_operator_can_view', $report);
        $this->assertStringContainsString('User_History::CLEAR_HISTORY_CAPABILITY', $report);
        $this->assertStringContainsString("current_user_can('list_users')", $report);
        $this->assertStringContainsString('There is no on/off switch.', $report);
        $this->assertStringContainsString('This page only looks.', $report);
        $this->assertStringNotContainsString('add_action(', $report);
        $this->assertStringNotContainsString('add_filter(', $report);
        $this->assertStringNotContainsString('update_user_meta(', $report);
        $this->assertStringNotContainsString('update_option(', $report);
        $this->assertStringNotContainsString('wp_mail(', $report);
        $this->assertStringNotContainsString('wp_update_user', $report);
        $this->assertStringNotContainsString('wp_insert_user', $report);
        $this->assertStringNotContainsString('wp_delete_user', $report);
        $this->assertStringNotContainsString('wp_ajax_', $report);
        $this->assertStringNotContainsString('admin_post_', $report);
        $this->assertStringNotContainsString('get_users(', $report);
        $this->assertStringNotContainsString('user_history_locked', $report);
        $this->assertStringNotContainsString('CREATE TABLE', $report);
        $this->assertStringNotContainsString('TRUNCATE', $report);
        $this->assertStringNotContainsString('register_setting(', $report);

        $this->assertStringContainsString('boot_inactive_users', $this->source);
        $this->assertStringContainsString('class-inactive-users.php', $this->source);
        $this->assertStringContainsString('User_History_Inactive_Users::MENU_SLUG', $this->settingsSource());
        $this->assertStringContainsString("'list_users'", $this->settingsSource());
    }

    public function test_uninstall_does_not_wipe_history_by_default(): void
    {
        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');

        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("if (!defined('WP_UNINSTALL_PLUGIN'))", $uninstall);
        $this->assertStringContainsString('USER_HISTORY_DELETE_DATA_ON_UNINSTALL', $uninstall);
        $this->assertStringContainsString('user_history_delete_data_on_uninstall', $uninstall);
        $this->assertStringContainsString('if (!$delete_data)', $uninstall);
    }

    public function test_edit_matrix_stays_off_and_does_not_grant_capabilities(): void
    {
        $matrix = file_get_contents(dirname(__DIR__, 2) . '/includes/class-edit-matrix.php');
        $this->assertNotFalse($matrix);

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $matrix);
        $this->assertStringContainsString("OPTION_ENABLED = 'user_history_edit_matrix_enabled'", $matrix);
        $this->assertStringContainsString("get_option(self::OPTION_ENABLED, '0')", $matrix);
        $this->assertStringContainsString("add_filter('map_meta_cap'", $matrix);
        $this->assertStringContainsString("return ['do_not_allow'];", $matrix);
        $this->assertStringContainsString('current_operator_can_save', $matrix);
        $this->assertStringContainsString('User_History::CLEAR_HISTORY_CAPABILITY', $matrix);
        $this->assertStringContainsString("current_user_can('manage_options')", $matrix);
        $this->assertStringContainsString('is_super_admin($actor_id)', $matrix);
        $this->assertStringContainsString('$actor_id === $target_id', $matrix);
        $this->assertStringContainsString('function user_may_edit(', $matrix);
        $this->assertStringNotContainsString('add_cap(', $matrix);
        $this->assertStringNotContainsString('add_role(', $matrix);
        $this->assertStringNotContainsString('TRUNCATE', $matrix);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $matrix);
        $this->assertStringNotContainsString('wp_ajax_', $matrix);
        $this->assertStringNotContainsString('user_history_retention_days', $matrix);
        $this->assertStringContainsString('Nicename stays under Nickname', $matrix);
        $this->assertStringContainsString('every box starts unchecked', $matrix);
        $this->assertStringNotContainsString('every box is checked', $matrix);

        $this->assertStringContainsString('boot_edit_matrix', $this->source);
        $this->assertStringContainsString('class-edit-matrix.php', $this->source);
        $this->assertStringContainsString('user-history_page_user-history-edit-matrix', $this->source);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_option('user_history_edit_matrix_enabled')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_edit_matrix')", $uninstall);
    }

    public function test_application_password_inventory_uses_wordpress_passwords_only(): void
    {
        $inventory = file_get_contents(dirname(__DIR__, 2) . '/includes/class-application-passwords.php');
        $this->assertNotFalse($inventory);

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $inventory);
        $this->assertStringContainsString("wp_ajax_' . self::REVOKE_ACTION", $inventory);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $inventory);
        $this->assertStringContainsString("current_user_can('edit_users')", $inventory);
        $this->assertStringContainsString("current_user_can('edit_user', \$user_id)", $inventory);
        $this->assertStringContainsString('WP_Application_Passwords::get_user_application_passwords', $inventory);
        $this->assertStringContainsString('WP_Application_Passwords::delete_application_password', $inventory);
        $this->assertStringContainsString('check_ajax_referer', $inventory);
        $this->assertStringContainsString("FIELD_NAME = 'application_password'", $inventory);
        $this->assertStringNotContainsString('create_new_application_password', $inventory);
        $this->assertStringNotContainsString('wp_generate_password', $inventory);
        $this->assertStringNotContainsString('wp_hash_password', $inventory);
        $this->assertStringNotContainsString('wp_set_password', $inventory);
        $this->assertStringNotContainsString('register_setting', $inventory);
        $this->assertStringNotContainsString('TRUNCATE', $inventory);
        $this->assertStringNotContainsString('ipinfo.io', $inventory);
        $this->assertStringNotContainsString('innerHTML', $inventory);
        $this->assertStringNotContainsString('add_role(', $inventory);
        $this->assertStringNotContainsString('add_cap(', $inventory);
        $this->assertStringNotContainsString('user_history_retention_days', $inventory);
        $this->assertStringNotContainsString("['password']", $inventory);

        $this->assertStringContainsString('boot_application_passwords', $this->source);
        $this->assertStringContainsString('class-application-passwords.php', $this->source);
        $this->assertStringNotContainsString('create_new_application_password', $this->source);
        $this->assertSame(
            1,
            preg_match('/private \$sensitive_fields = \[([\s\S]*?)\];/', $this->source, $sensitive)
        );
        $this->assertStringContainsString("'application_password'", $sensitive[1]);
        $this->assertSame(
            1,
            preg_match('/private \$searchable_fields = \[([\s\S]*?)\];/', $this->source, $searchable)
        );
        $this->assertStringNotContainsString('application_password', $searchable[1]);

        $script = file_get_contents(dirname(__DIR__, 2) . '/assets/js/admin.js');
        $this->assertNotFalse($script);
        $this->assertStringContainsString('initApplicationPasswords', $script);
        $this->assertStringContainsString('user_history_revoke_application_password', $script);
        $this->assertStringContainsString('createTextNode', $script);
        $this->assertStringNotContainsString('innerHTML', $script);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringNotContainsString('_application_passwords', $uninstall);
        $this->assertStringNotContainsString('delete_application_password', $uninstall);
    }

    public function test_password_policy_stays_off_and_does_not_store_passwords(): void
    {
        $policy = file_get_contents(dirname(__DIR__, 2) . '/includes/class-password-policy.php');
        $this->assertNotFalse($policy);

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $policy);
        $this->assertStringContainsString("OPTION_FORCE_ENABLED = 'user_history_force_password_reset_enabled'", $policy);
        $this->assertStringContainsString("OPTION_MAX_AGE_DAYS = 'user_history_password_max_age_days'", $policy);
        $this->assertStringContainsString("get_option(self::OPTION_FORCE_ENABLED, '0')", $policy);
        $this->assertStringContainsString("get_option(self::OPTION_MAX_AGE_DAYS, 0)", $policy);
        $this->assertStringContainsString("wp_ajax_' . self::AJAX_ACTION", $policy);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $policy);
        $this->assertStringContainsString("current_user_can('edit_users')", $policy);
        $this->assertStringContainsString("current_user_can('edit_user', \$user_id)", $policy);
        $this->assertStringContainsString('is_super_admin', $policy);
        $this->assertStringContainsString("defined('WP_CLI') && WP_CLI", $policy);
        $this->assertStringContainsString('check_ajax_referer', $policy);
        $this->assertStringContainsString('Lost your password', $policy);
        $this->assertStringNotContainsString('allow_password_reset', $policy);
        $this->assertStringNotContainsString('retrieve_password(', $policy);
        $this->assertStringNotContainsString('wp_mail(', $policy);
        $this->assertStringNotContainsString('wp_hash_password', $policy);
        $this->assertStringNotContainsString('wp_generate_password', $policy);
        $this->assertStringNotContainsString('wp_set_password(', $policy);
        $this->assertStringNotContainsString('delete_application_password', $policy);
        $this->assertStringNotContainsString('user_history_retention_days', $policy);
        $this->assertStringNotContainsString('user_nicename', $policy);
        $this->assertStringNotContainsString('TRUNCATE', $policy);
        $this->assertStringNotContainsString('ipinfo.io', $policy);
        $this->assertStringNotContainsString('innerHTML', $policy);
        $this->assertStringNotContainsString('add_role(', $policy);
        $this->assertStringNotContainsString('add_cap(', $policy);
        $this->assertStringNotContainsString('wp_privacy_personal_data_erasers', $policy);

        $this->assertStringContainsString('boot_password_policy', $this->source);
        $this->assertStringContainsString('class-password-policy.php', $this->source);

        $script = file_get_contents(dirname(__DIR__, 2) . '/assets/js/admin.js');
        $this->assertNotFalse($script);
        $this->assertStringContainsString('initPasswordResetToggle', $script);
        $this->assertStringContainsString('placeNicenameField', $script);
        $this->assertStringNotContainsString('innerHTML', $script);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_option('user_history_force_password_reset_enabled')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_password_max_age_days')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_password_age_started_at')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_password_reset_message')", $uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_force_password_reset', '', true)", $uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_password_changed_at', '', true)", $uninstall);
    }

    public function test_login_lockout_stays_off_and_does_not_store_passwords(): void
    {
        $lockout = file_get_contents(dirname(__DIR__, 2) . '/includes/class-login-lockout.php');
        $this->assertNotFalse($lockout);

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $lockout);
        $this->assertStringContainsString("OPTION_ENABLED = 'user_history_login_lockout_enabled'", $lockout);
        $this->assertStringContainsString("get_option(self::OPTION_ENABLED, '0')", $lockout);
        $this->assertStringContainsString('lock_user_for_failed_logins', $lockout);
        $this->assertStringContainsString('is_super_admin', $lockout);
        $this->assertStringContainsString('password_reset_required', $lockout);
        $this->assertStringContainsString('current_operator_can_save', $lockout);
        $this->assertStringContainsString("current_user_can('manage_options')", $lockout);
        $this->assertStringContainsString('User_History::CLEAR_HISTORY_CAPABILITY', $lockout);
        $this->assertStringNotContainsString('wp_ajax_', $lockout);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $lockout);
        $this->assertStringNotContainsString('wp_mail(', $lockout);
        $this->assertStringNotContainsString('wp_hash_password', $lockout);
        $this->assertStringNotContainsString('wp_generate_password', $lockout);
        $this->assertStringNotContainsString('wp_set_password(', $lockout);
        $this->assertStringNotContainsString('user_pass', $lockout);
        $this->assertStringNotContainsString('user_history_retention_days', $lockout);
        $this->assertStringNotContainsString('TRUNCATE', $lockout);
        $this->assertStringNotContainsString('ipinfo.io', $lockout);
        $this->assertStringNotContainsString('innerHTML', $lockout);
        $this->assertStringNotContainsString('add_role(', $lockout);
        $this->assertStringNotContainsString('add_cap(', $lockout);
        $this->assertStringNotContainsString('HTTP_X_FORWARDED_FOR', $lockout);
        $this->assertStringNotContainsString('HTTP_CF_CONNECTING_IP', $lockout);

        $this->assertStringContainsString('boot_login_lockout', $this->source);
        $this->assertStringContainsString('class-login-lockout.php', $this->source);

        $lock = file_get_contents(dirname(__DIR__, 2) . '/includes/class-lock.php');
        $this->assertNotFalse($lock);
        $this->assertStringContainsString('function lock_user_for_failed_logins(', $lock);
        $this->assertStringContainsString('current_operator_can_lock_user', $lock);
        $this->assertStringContainsString("defined('WP_CLI') && WP_CLI", $lock);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_option('user_history_login_lockout_enabled')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_login_lockout_attempts')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_login_lockout_minutes')", $uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_login_failures', '', true)", $uninstall);
    }

    public function test_registration_approval_stays_off_and_does_not_send_mail(): void
    {
        $approval = file_get_contents(dirname(__DIR__, 2) . '/includes/class-registration-approval.php');
        $this->assertNotFalse($approval);

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $approval);
        $this->assertStringContainsString("OPTION_ENABLED = 'user_history_registration_approval_enabled'", $approval);
        $this->assertStringContainsString("get_option(self::OPTION_ENABLED, '0')", $approval);
        $this->assertStringContainsString("'default'           => '0'", $approval);
        $this->assertStringContainsString("add_action('register_new_user'", $approval);
        $this->assertStringContainsString("add_action('wpmu_activate_user'", $approval);
        $this->assertStringContainsString("add_action('woocommerce_created_customer'", $approval);
        $this->assertStringContainsString("add_filter('pre_wp_mail'", $approval);
        $this->assertStringContainsString("add_filter('wpmu_welcome_user_notification'", $approval);
        $this->assertStringContainsString('check_admin_referer', $approval);
        $this->assertStringContainsString("current_user_can('create_users')", $approval);
        $this->assertStringContainsString("current_user_can('edit_users')", $approval);
        $this->assertStringContainsString("current_user_can('edit_user', \$user_id)", $approval);
        $this->assertStringContainsString("current_user_can('delete_users')", $approval);
        $this->assertStringContainsString("current_user_can('delete_user', \$user_id)", $approval);
        $this->assertStringContainsString("current_user_can('manage_options')", $approval);
        $this->assertStringContainsString('is_super_admin', $approval);
        $this->assertStringContainsString("defined('WP_CLI') && WP_CLI", $approval);
        $this->assertStringContainsString('Lost your password', $approval);
        $this->assertStringContainsString("do_action('user_history_registration_approved'", $approval);
        $this->assertStringContainsString("do_action('user_history_registration_denied'", $approval);
        $this->assertStringNotContainsString('wp_mail(', $approval);
        $this->assertStringNotContainsString('wp_new_user_notification(', $approval);
        $this->assertStringNotContainsString('wp_ajax_', $approval);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $approval);
        $this->assertStringNotContainsString('wp_generate_password', $approval);
        $this->assertStringNotContainsString('wp_hash_password', $approval);
        $this->assertStringNotContainsString('wp_set_password(', $approval);
        $this->assertStringNotContainsString('user_pass', $approval);
        $this->assertStringNotContainsString('user_nicename', $approval);
        $this->assertStringNotContainsString('user_history_retention_days', $approval);
        $this->assertStringNotContainsString('user_history_edit_matrix', $approval);
        $this->assertStringNotContainsString('delete_application_password', $approval);
        $this->assertStringNotContainsString('TRUNCATE', $approval);
        $this->assertStringNotContainsString('ipinfo.io', $approval);
        $this->assertStringNotContainsString('innerHTML', $approval);
        $this->assertStringNotContainsString('add_role(', $approval);
        $this->assertStringNotContainsString('add_cap(', $approval);
        $this->assertStringNotContainsString('HTTP_X_FORWARDED_FOR', $approval);

        $this->assertStringContainsString('boot_registration_approval', $this->source);
        $this->assertStringContainsString('class-registration-approval.php', $this->source);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_option('user_history_registration_approval_enabled')", $uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_registration_status', '', true)", $uninstall);
        $this->assertStringContainsString("delete_metadata('user', 0, 'user_history_registration_requested_at', '', true)", $uninstall);
    }

    public function test_welcome_and_role_emails_stay_off_and_skip_waiting_signups(): void
    {
        $emails = file_get_contents(dirname(__DIR__, 2) . '/includes/class-emails.php');
        $this->assertNotFalse($emails);

        $this->assertStringContainsString("if (!defined('ABSPATH'))", $emails);
        $this->assertStringContainsString("OPTION_WELCOME_ENABLED = 'user_history_welcome_email_enabled'", $emails);
        $this->assertStringContainsString("OPTION_ROLE_ENABLED = 'user_history_role_email_enabled'", $emails);
        $this->assertStringContainsString("get_option(self::OPTION_WELCOME_ENABLED, '0')", $emails);
        $this->assertStringContainsString("get_option(self::OPTION_ROLE_ENABLED, '0')", $emails);
        $this->assertMatchesRegularExpression("/'default'\\s*=>\\s*'0'/", $emails);
        $this->assertStringContainsString('current_operator_can_save', $emails);
        $this->assertStringContainsString('User_History::CLEAR_HISTORY_CAPABILITY', $emails);
        $this->assertStringContainsString("current_user_can('manage_options')", $emails);
        $this->assertStringContainsString("defined('WP_CLI') && WP_CLI", $emails);
        $this->assertStringContainsString("add_action('user_history_registration_pending'", $emails);
        $this->assertStringContainsString('->is_pending(', $emails);
        $this->assertStringContainsString('wp_mail(', $emails);
        $this->assertStringNotContainsString('user_history_registration_approved', $emails);
        $this->assertStringNotContainsString('wp_new_user_notification(', $emails);
        $this->assertStringNotContainsString('wp_ajax_', $emails);
        $this->assertStringNotContainsString('wp_ajax_nopriv_', $emails);
        $this->assertStringNotContainsString('wp_generate_password', $emails);
        $this->assertStringNotContainsString('wp_hash_password', $emails);
        $this->assertStringNotContainsString('wp_set_password(', $emails);
        $this->assertStringNotContainsString('user_pass', $emails);
        $this->assertStringNotContainsString('user_history_retention_days', $emails);
        $this->assertStringNotContainsString('user_history_edit_matrix', $emails);
        $this->assertStringNotContainsString('delete_application_password', $emails);
        $this->assertStringNotContainsString('TRUNCATE', $emails);
        $this->assertStringNotContainsString('ipinfo.io', $emails);
        $this->assertStringNotContainsString('innerHTML', $emails);
        $this->assertStringNotContainsString('add_role(', $emails);
        $this->assertStringNotContainsString('add_cap(', $emails);
        $this->assertStringNotContainsString('HTTP_X_FORWARDED_FOR', $emails);

        $this->assertStringContainsString('boot_emails', $this->source);
        $this->assertStringContainsString('class-emails.php', $this->source);

        $approval = file_get_contents(dirname(__DIR__, 2) . '/includes/class-registration-approval.php');
        $this->assertNotFalse($approval);
        $this->assertStringNotContainsString('wp_mail(', $approval);

        $uninstall = file_get_contents(dirname(__DIR__, 2) . '/uninstall.php');
        $this->assertNotFalse($uninstall);
        $this->assertStringContainsString("delete_option('user_history_welcome_email_enabled')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_welcome_email_subject')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_welcome_email_body')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_role_email_enabled')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_role_email_subject')", $uninstall);
        $this->assertStringContainsString("delete_option('user_history_role_email_body')", $uninstall);
    }

    public function test_nicename_policy_uses_capabilities_instead_of_role_slugs(): void
    {
        $this->assertStringContainsString('current_operator_can_change_nicename', $this->source);
        $this->assertStringContainsString("current_user_can('edit_users')", $this->source);
        $this->assertStringNotContainsString('admin_role_slugs', $this->source);
        $this->assertStringNotContainsString('current_operator_is_admin_role', $this->source);
        $this->assertDoesNotMatchRegularExpression(
            "/array_intersect\s*\(\s*\$allowed/",
            $this->source
        );
    }

    public function test_raw_error_details_are_only_logged_through_the_debug_helper(): void
    {
        $this->assertStringContainsString('log_internal_event', $this->source);
        $this->assertDoesNotMatchRegularExpression(
            '/error_log\([^;]*\$wpdb->last_error/',
            $this->source
        );
        $this->assertDoesNotMatchRegularExpression(
            '/error_log\([^;]*get_error_message\s*\(/',
            $this->source
        );
        $this->assertDoesNotMatchRegularExpression(
            '/error_log\([^;]*getMessage\s*\(/',
            $this->source
        );
    }

    public function test_plugin_header_version_matches_readme_stable_tag(): void
    {
        $readme = file_get_contents(dirname(__DIR__, 2) . '/readme.txt');

        $this->assertNotFalse($readme);
        $this->assertSame(1, preg_match('/^\s*\*\s*Version:\s*(.+)$/m', $this->source, $plugin));
        $this->assertSame(1, preg_match('/^Stable tag:\s*(.+)$/m', $readme, $stable));
        $this->assertSame(trim($plugin[1]), trim($stable[1]));
    }

    public function test_empty_history_notice_uses_text_nodes_instead_of_html_sink(): void
    {
        $script = file_get_contents(dirname(__DIR__, 2) . '/assets/js/admin.js');

        $this->assertNotFalse($script);
        $this->assertStringContainsString('createTextNode', $script);
        $this->assertStringContainsString("createElement('p')", $script);
        $this->assertStringNotContainsString('.html(', $script);
        $this->assertStringNotContainsString('innerHTML', $script);
    }

    public function test_nicename_field_is_placed_under_nickname(): void
    {
        $script = file_get_contents(dirname(__DIR__, 2) . '/assets/js/admin.js');
        $styles = file_get_contents(dirname(__DIR__, 2) . '/assets/css/admin.css');

        $this->assertNotFalse($script);
        $this->assertNotFalse($styles);
        $this->assertStringContainsString("add_action('personal_options'", $this->source);
        $this->assertStringContainsString('user-history-nicename-wrap', $this->source);
        $this->assertStringContainsString('placeNicenameField', $script);
        $this->assertStringContainsString('user-nickname-wrap', $script);
        $this->assertStringContainsString('insertAfter', $script);
        $this->assertStringContainsString('.user-history-nicename-wrap:not(.user-history-nicename-placed)', $styles);
        $this->assertStringContainsString('initClearAllLogs', $script);
        $this->assertStringContainsString('initClearActivityLog', $script);
        $this->assertStringContainsString('user_history_clear_all_logs', $script);
        $this->assertStringContainsString('user_history_clear_activity_log', $script);
        $this->assertStringContainsString('placeNicenameField', $script);
        $this->assertStringContainsString('initLockToggle', $script);
        $this->assertStringContainsString('initHistoryTabs', $script);
        $this->assertStringContainsString('initDestroySessions', $script);
        $this->assertStringContainsString('placeNicenameField', $script);
        $this->assertStringContainsString('User_History_New_User_Nicename', $this->source);
        $this->assertStringContainsString('boot_new_user_nicename', $this->source);
        $this->assertStringContainsString('User_History_Update_Checker', $this->source);
        $this->assertStringContainsString('boot_update_checker', $this->source);
    }

    private function settingsSource(): string
    {
        $settings = file_get_contents(dirname(__DIR__, 2) . '/includes/class-settings.php');
        $this->assertNotFalse($settings);

        return $settings;
    }

    private function lockSource(): string
    {
        $lock = file_get_contents(dirname(__DIR__, 2) . '/includes/class-lock.php');
        $this->assertNotFalse($lock);

        return $lock;
    }

    private function loginSource(): string
    {
        $login = file_get_contents(dirname(__DIR__, 2) . '/includes/class-login-tracker.php');
        $this->assertNotFalse($login);

        return $login;
    }

    private function dashboardSource(): string
    {
        $dashboard = file_get_contents(dirname(__DIR__, 2) . '/includes/class-dashboard-access.php');
        $this->assertNotFalse($dashboard);

        return $dashboard;
    }

    private function usernameSource(): string
    {
        $usernames = file_get_contents(dirname(__DIR__, 2) . '/includes/class-username-restrictions.php');
        $this->assertNotFalse($usernames);

        return $usernames;
    }

    private function activitySource(): string
    {
        $activity = file_get_contents(dirname(__DIR__, 2) . '/includes/class-activity-log.php');
        $this->assertNotFalse($activity);

        return $activity;
    }

    private function nicenameRewriteSource(): string
    {
        $rewrite = file_get_contents(dirname(__DIR__, 2) . '/includes/class-nicename-rewrite.php');
        $this->assertNotFalse($rewrite);

        return $rewrite;
    }

    private function newUserNicenameSource(): string
    {
        $nicename = file_get_contents(dirname(__DIR__, 2) . '/includes/class-new-user-nicename.php');
        $this->assertNotFalse($nicename);

        return $nicename;
    }

    private function profilePhotoSource(): string
    {
        $photos = file_get_contents(dirname(__DIR__, 2) . '/includes/class-profile-photo.php');
        $this->assertNotFalse($photos);

        return $photos;
    }

    private function staffNotesSource(): string
    {
        $notes = file_get_contents(dirname(__DIR__, 2) . '/includes/class-staff-notes.php');
        $this->assertNotFalse($notes);

        return $notes;
    }

    private function userDirectorySource(): string
    {
        $directory = file_get_contents(dirname(__DIR__, 2) . '/includes/class-user-directory.php');
        $this->assertNotFalse($directory);

        return $directory;
    }

    private function updaterSource(): string
    {
        $updater = file_get_contents(dirname(__DIR__, 2) . '/includes/class-update-checker.php');
        $this->assertNotFalse($updater);

        return $updater;
    }
}
