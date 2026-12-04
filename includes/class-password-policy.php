<?php

/**
 * Optional force-password-reset and password-age rules.
 *
 * Both stay off until an administrator turns them on. An update does not
 * change who can sign in. Passwords and hashes are never stored.
 */

if (!defined('ABSPATH')) {
    exit;
}

class User_History_Password_Policy {

    const META_FORCE = 'user_history_force_password_reset';
    const META_CHANGED_AT = 'user_history_password_changed_at';
    const OPTION_FORCE_ENABLED = 'user_history_force_password_reset_enabled';
    const OPTION_MAX_AGE_DAYS = 'user_history_password_max_age_days';
    const OPTION_AGE_STARTED = 'user_history_password_age_started_at';
    const OPTION_MESSAGE = 'user_history_password_reset_message';
    const AJAX_ACTION = 'user_history_toggle_password_reset';
    const NONCE_ACTION = 'user_history_password_reset';
    const MENU_SLUG = 'user-history-password-policy';
    const OPTION_GROUP = 'user_history_password_policy';

    /**
     * @var self|null
     */
    private static $instance = null;

    /**
     * @var User_History
     */
    private $plugin;

    /**
     * @param User_History|null $plugin Main plugin instance.
     * @return self
     */
    public static function get_instance($plugin = null) {
        if (null === self::$instance) {
            if (!$plugin instanceof User_History) {
                $plugin = User_History::get_instance();
            }
            self::$instance = new self($plugin);
        }

        return self::$instance;
    }

    /**
     * @param User_History $plugin Main plugin instance.
     */
    private function __construct($plugin) {
        $this->plugin = $plugin;

        add_filter('authenticate', [$this, 'block_reset_required_auth'], 1001, 3);
        add_action('wp_authenticate_application_password_errors', [$this, 'block_reset_required_app_password'], 10, 2);
        add_filter('determine_current_user', [$this, 'block_reset_required_session'], 10000);

        add_action('user_register', [$this, 'stamp_on_user_register'], 10, 1);
        add_action('profile_update', [$this, 'stamp_on_profile_update'], 20, 3);
        add_action('after_password_reset', [$this, 'stamp_on_after_password_reset'], 10, 1);
        add_action('wp_set_password', [$this, 'stamp_password_set_hook'], 10, 2);

        add_action('edit_user_profile', [$this, 'render_profile_control'], 101);
        add_action('show_user_profile', [$this, 'render_profile_control'], 101);
        add_action('wp_ajax_' . self::AJAX_ACTION, [$this, 'ajax_toggle_password_reset']);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_data'], 20);

        add_filter('user_row_actions', [$this, 'add_row_action'], 10, 2);
        add_action('admin_init', [$this, 'process_row_action']);
        add_action('admin_init', [$this, 'register_settings']);
        add_filter('option_page_capability_' . self::OPTION_GROUP, [$this, 'settings_capability']);
        add_filter('manage_users_columns', [$this, 'add_password_column']);
        add_filter('manage_users_custom_column', [$this, 'render_password_column'], 10, 3);
        add_filter('bulk_actions-users', [$this, 'add_bulk_actions']);
        add_filter('handle_bulk_actions-users', [$this, 'handle_bulk_actions'], 10, 3);
        add_filter('views_users', [$this, 'add_reset_required_view']);
        add_action('pre_get_users', [$this, 'filter_reset_required_query']);
        add_action('admin_notices', [$this, 'bulk_action_admin_notice']);
        add_filter('wp_privacy_personal_data_exporters', [$this, 'register_exporter']);
    }

    /**
     * @return string
     */
    public function settings_capability() {
        return User_History::CLEAR_HISTORY_CAPABILITY;
    }

    /**
     * @return bool
     */
    public function force_reset_is_enabled() {
        $enabled = $this->option_flag_is_enabled(get_option(self::OPTION_FORCE_ENABLED, '0'));

        return (bool) apply_filters('user_history_force_password_reset_enabled', $enabled);
    }

    /**
     * @return int Zero means password age is off.
     */
    public function get_password_max_age_days() {
        $days = (int) get_option(self::OPTION_MAX_AGE_DAYS, 0);
        $days = (int) apply_filters('user_history_password_max_age_days', $days);

        return max(0, $days);
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    public function is_reset_required($user_id) {
        return get_user_meta((int) $user_id, self::META_FORCE, true) === '1';
    }

    /**
     * @param int $changed_at Unix timestamp.
     * @param int $days       Maximum age in days.
     * @return bool
     */
    public function password_age_is_reached($changed_at, $days) {
        $changed_at = (int) $changed_at;
        $days = (int) $days;
        if ($changed_at < 1 || $days < 1) {
            return false;
        }

        $elapsed = time() - $changed_at;
        if ($elapsed < 0) {
            return false;
        }

        return intdiv($elapsed, DAY_IN_SECONDS) >= $days;
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    public function password_is_expired($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || $this->is_protected_super_admin($user_id)) {
            return false;
        }

        $days = $this->get_password_max_age_days();
        if ($days < 1) {
            return false;
        }

        return $this->password_age_is_reached($this->password_reference_timestamp($user_id), $days);
    }

    /**
     * Manual flag or password age. Super admins are never blocked here.
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function user_must_reset_password($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || $this->is_protected_super_admin($user_id)) {
            return false;
        }

        if ($this->force_reset_is_enabled() && $this->is_reset_required($user_id)) {
            return true;
        }

        return $this->password_is_expired($user_id);
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    public function current_operator_can_require_reset($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !is_user_logged_in()) {
            return false;
        }

        if ($user_id === get_current_user_id()) {
            return false;
        }

        if ($this->is_protected_super_admin($user_id)) {
            return false;
        }

        return current_user_can('edit_users') && current_user_can('edit_user', $user_id);
    }

    /**
     * @param int $user_id User ID.
     * @return true|WP_Error
     */
    public function require_password_reset($user_id) {
        $user_id = (int) $user_id;
        $user = get_userdata($user_id);
        if (!$user) {
            return new WP_Error('invalid_user', __('Invalid user.', 'user-history'));
        }

        if (!$this->force_reset_is_enabled()) {
            return new WP_Error('password_policy_off', __('Required password resets are turned off.', 'user-history'));
        }

        if (!$this->current_operator_can_require_reset($user_id)) {
            return $this->permission_error($user_id);
        }

        if ($this->is_reset_required($user_id)) {
            return true;
        }

        update_user_meta($user_id, self::META_FORCE, '1');
        $this->destroy_sessions($user_id);

        $this->plugin->record_change(
            $user_id,
            get_current_user_id(),
            'password_reset_required',
            __('Password reset required', 'user-history'),
            '',
            __('Required', 'user-history'),
            'force_password_reset'
        );

        do_action('user_history_password_reset_required', $user_id);

        return true;
    }

    /**
     * @param int $user_id User ID.
     * @return true|WP_Error
     */
    public function cancel_password_reset($user_id) {
        $user_id = (int) $user_id;
        $user = get_userdata($user_id);
        if (!$user) {
            return new WP_Error('invalid_user', __('Invalid user.', 'user-history'));
        }

        if (!$this->force_reset_is_enabled()) {
            return new WP_Error('password_policy_off', __('Required password resets are turned off.', 'user-history'));
        }

        if (!$this->current_operator_can_require_reset($user_id)) {
            return $this->permission_error($user_id);
        }

        if (!$this->is_reset_required($user_id)) {
            return true;
        }

        delete_user_meta($user_id, self::META_FORCE);

        $this->plugin->record_change(
            $user_id,
            get_current_user_id(),
            'password_reset_required',
            __('Password reset cancelled', 'user-history'),
            __('Required', 'user-history'),
            '',
            'cancel_password_reset'
        );

        do_action('user_history_password_reset_cleared', $user_id);

        return true;
    }

    /**
     * @param WP_User|WP_Error|null $user     Authenticated user or error.
     * @param string                $username Unused login. Discarded.
     * @param string                $password Unused password. Discarded.
     * @return WP_User|WP_Error|null
     */
    public function block_reset_required_auth($user, $username = '', $password = '') {
        unset($username, $password);

        if (!($user instanceof WP_User)) {
            return $user;
        }

        if ($this->user_must_reset_password((int) $user->ID)) {
            return new WP_Error('password_reset_required', $this->get_reset_message());
        }

        return $user;
    }

    /**
     * @param WP_Error $error Error object.
     * @param WP_User  $user  User object.
     */
    public function block_reset_required_app_password($error, $user) {
        if ($user instanceof WP_User && $this->user_must_reset_password((int) $user->ID)) {
            $error->add('password_reset_required', $this->get_reset_message());
        }
    }

    /**
     * @param int|false $user_id Current user ID.
     * @return int|false
     */
    public function block_reset_required_session($user_id) {
        if (!$user_id) {
            return $user_id;
        }

        if (defined('WP_CLI') && WP_CLI) {
            return $user_id;
        }

        if ($this->user_must_reset_password((int) $user_id)) {
            return false;
        }

        return $user_id;
    }

    /**
     * @param int $user_id New user ID.
     */
    public function stamp_on_user_register($user_id) {
        $this->store_password_changed_at((int) $user_id);
    }

    /**
     * Profile saves. The submitted password is only compared, then discarded.
     *
     * @param int          $user_id   User ID.
     * @param WP_User|null $old_user  Previous user.
     * @param array        $userdata  Submitted user data.
     */
    public function stamp_on_profile_update($user_id, $old_user, $userdata) {
        if (!is_array($userdata) || !isset($userdata['user_pass']) || !is_string($userdata['user_pass']) || $userdata['user_pass'] === '') {
            return;
        }

        $old_hash = '';
        if (is_object($old_user) && isset($old_user->user_pass)) {
            $old_hash = (string) $old_user->user_pass;
        }

        $submitted = (string) $userdata['user_pass'];
        if ($old_hash !== '' && hash_equals($old_hash, $submitted)) {
            return;
        }

        $this->note_password_changed((int) $user_id);
    }

    /**
     * Lost-password flow. The plaintext password argument is intentionally unused.
     *
     * @param WP_User $user User.
     */
    public function stamp_on_after_password_reset($user) {
        if ($user instanceof WP_User) {
            $this->note_password_changed((int) $user->ID);
        }
    }

    /**
     * WordPress 6.7+ password writes. The plaintext password argument is discarded.
     *
     * @param string $password Unused password.
     * @param int    $user_id  User ID.
     */
    public function stamp_password_set_hook($password, $user_id) {
        unset($password);
        $user_id = (int) $user_id;

        // Account creation also fires this hook. A brand-new account has no
        // saved password date yet, so record the date and skip expiry handling.
        if ($this->is_new_account_without_password_date($user_id)) {
            $this->store_password_changed_at($user_id);
            return;
        }

        $this->note_password_changed($user_id);
    }

    /**
     * @param string $hook Current admin page hook.
     */
    public function enqueue_admin_data($hook) {
        if (!in_array($hook, ['user-edit.php', 'profile.php'], true)) {
            return;
        }

        if (!wp_script_is('user-history-admin', 'enqueued')) {
            return;
        }

        wp_localize_script(
            'user-history-admin',
            'userHistoryPasswordData',
            [
                'ajaxUrl' => admin_url('admin-ajax.php'),
                'nonce'   => wp_create_nonce(self::NONCE_ACTION),
                'action'  => self::AJAX_ACTION,
                'i18n'    => [
                    'confirmRequire' => __('Require a password reset? They will be signed out and must use Lost your password before they can sign in.', 'user-history'),
                    'confirmCancel'  => __('Cancel the required password reset? They can sign in with their current password again.', 'user-history'),
                    'working'        => __('Working...', 'user-history'),
                    'requireLabel'   => __('Require password reset', 'user-history'),
                    'cancelLabel'    => __('Cancel required reset', 'user-history'),
                    'errorGeneric'   => __('Something went wrong. Please try again.', 'user-history'),
                ],
            ]
        );
    }

    public function ajax_toggle_password_reset() {
        check_ajax_referer(self::NONCE_ACTION, 'nonce');

        $user_id = isset($_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $action = isset($_POST['reset_action']) ? sanitize_key(wp_unslash($_POST['reset_action'])) : '';

        if (!$user_id || !in_array($action, ['require', 'cancel'], true)) {
            wp_send_json_error(['message' => __('Invalid request.', 'user-history')]);
        }

        $result = ($action === 'require')
            ? $this->require_password_reset($user_id)
            : $this->cancel_password_reset($user_id);

        if (is_wp_error($result)) {
            wp_send_json_error(['message' => $result->get_error_message()]);
        }

        wp_send_json_success(
            [
                'message'    => $action === 'require'
                    ? __('Password reset required. Existing sessions were signed out.', 'user-history')
                    : __('Required password reset cancelled.', 'user-history'),
                'isRequired' => $this->is_reset_required($user_id),
            ]
        );
    }

    /**
     * @param WP_User $user Profile user.
     */
    public function render_profile_control($user) {
        if (!($user instanceof WP_User)) {
            return;
        }

        $user_id = (int) $user->ID;
        $can_edit = is_user_logged_in()
            && current_user_can('edit_users')
            && current_user_can('edit_user', $user_id);
        $show_button = $this->force_reset_is_enabled() && $this->current_operator_can_require_reset($user_id);
        $show_age = $this->get_password_max_age_days() > 0 && $can_edit;

        if (!$show_button && !$show_age) {
            return;
        }

        $is_required = $this->is_reset_required($user_id);
        $action = $is_required ? 'cancel' : 'require';
        $label = $is_required
            ? __('Cancel required reset', 'user-history')
            : __('Require password reset', 'user-history');

        ?>
        <div class="user-history-section user-history-password-section">
            <h2><?php esc_html_e('Password reset', 'user-history'); ?></h2>
            <p class="description"><?php echo esc_html($this->profile_description($user_id)); ?></p>
            <?php if ($show_button) : ?>
                <p>
                    <button
                        type="button"
                        id="user-history-toggle-password-reset"
                        class="button <?php echo $is_required ? '' : 'user-history-password-reset-button'; ?>"
                        data-reset-action="<?php echo esc_attr($action); ?>"
                        data-user-id="<?php echo esc_attr((string) $user_id); ?>"
                    >
                        <?php echo esc_html($label); ?>
                    </button>
                    <span id="user-history-password-reset-message" class="user-history-password-reset-message" role="status"></span>
                </p>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * @param array<string,string> $actions     Row actions.
     * @param WP_User              $user_object User.
     * @return array<string,string>
     */
    public function add_row_action($actions, $user_object) {
        if (!$this->force_reset_is_enabled() || !$this->current_operator_can_require_reset((int) $user_object->ID)) {
            return $actions;
        }

        $is_required = $this->is_reset_required((int) $user_object->ID);
        $action = $is_required ? 'user_history_cancel_reset' : 'user_history_require_reset';
        $label = $is_required ? __('Cancel reset', 'user-history') : __('Require reset', 'user-history');
        $url = wp_nonce_url(
            add_query_arg(
                [
                    'action' => $action,
                    'user'   => (int) $user_object->ID,
                ],
                admin_url('users.php')
            ),
            self::NONCE_ACTION . '_' . (int) $user_object->ID
        );

        $actions[$action] = '<a href="' . esc_url($url) . '">' . esc_html($label) . '</a>';

        return $actions;
    }

    public function process_row_action() {
        global $pagenow;

        if ($pagenow !== 'users.php') {
            return;
        }

        $action = isset($_GET['action']) ? sanitize_key(wp_unslash($_GET['action'])) : '';
        if (!in_array($action, ['user_history_require_reset', 'user_history_cancel_reset'], true)) {
            return;
        }

        $user_id = isset($_GET['user']) ? (int) $_GET['user'] : 0;
        if (!$user_id) {
            return;
        }

        check_admin_referer(self::NONCE_ACTION . '_' . $user_id);

        if ($action === 'user_history_require_reset') {
            $this->require_password_reset($user_id);
        } else {
            $this->cancel_password_reset($user_id);
        }

        $redirect = wp_get_referer() ? wp_get_referer() : admin_url('users.php');
        wp_safe_redirect(remove_query_arg(['action', 'user', '_wpnonce'], $redirect));
        exit;
    }

    /**
     * @param array<string,string> $columns Users table columns.
     * @return array<string,string>
     */
    public function add_password_column($columns) {
        if (!$this->users_table_shows_password_state()) {
            return $columns;
        }

        $new_columns = [];
        foreach ((array) $columns as $key => $label) {
            $new_columns[$key] = $label;
            if ($key === 'role') {
                $new_columns['user_history_password'] = __('Password', 'user-history');
            }
        }

        if (!isset($new_columns['user_history_password'])) {
            $new_columns['user_history_password'] = __('Password', 'user-history');
        }

        return $new_columns;
    }

    /**
     * @param string $output      Current output.
     * @param string $column_name Column key.
     * @param int    $user_id     User ID.
     * @return string
     */
    public function render_password_column($output, $column_name, $user_id) {
        if ($column_name !== 'user_history_password' || !$this->users_table_shows_password_state()) {
            return $output;
        }

        if ($this->user_must_reset_password((int) $user_id)) {
            return '<span class="user-history-password-badge">' . esc_html__('Reset required', 'user-history') . '</span>';
        }

        return '&mdash;';
    }

    /**
     * @param array<string,string> $actions Bulk actions.
     * @return array<string,string>
     */
    public function add_bulk_actions($actions) {
        if (!$this->force_reset_is_enabled() || !current_user_can('edit_users')) {
            return $actions;
        }

        $actions['user_history_require_password_reset_users'] = __('Require password reset', 'user-history');
        $actions['user_history_cancel_password_reset_users'] = __('Cancel password reset', 'user-history');

        return $actions;
    }

    /**
     * @param string $redirect_url Redirect URL.
     * @param string $action       Bulk action.
     * @param int[]  $user_ids     Selected IDs.
     * @return string
     */
    public function handle_bulk_actions($redirect_url, $action, $user_ids) {
        if (!in_array($action, ['user_history_require_password_reset_users', 'user_history_cancel_password_reset_users'], true)) {
            return $redirect_url;
        }

        if (!$this->force_reset_is_enabled()) {
            return $redirect_url;
        }

        $count = 0;
        foreach ((array) $user_ids as $user_id) {
            $user_id = (int) $user_id;
            $was_required = $this->is_reset_required($user_id);
            $result = ($action === 'user_history_require_password_reset_users')
                ? $this->require_password_reset($user_id)
                : $this->cancel_password_reset($user_id);

            if ($result !== true) {
                continue;
            }

            if ($was_required !== $this->is_reset_required($user_id)) {
                $count++;
            }
        }

        return add_query_arg(
            [
                'user_history_password_action' => $action,
                'user_history_password_count'  => $count,
            ],
            $redirect_url
        );
    }

    public function bulk_action_admin_notice() {
        $action = isset($_GET['user_history_password_action']) ? sanitize_key(wp_unslash($_GET['user_history_password_action'])) : '';
        $count = isset($_GET['user_history_password_count']) ? (int) $_GET['user_history_password_count'] : 0;

        if ($action === '' || $count < 1) {
            return;
        }

        if ($action === 'user_history_require_password_reset_users') {
            $message = sprintf(
                /* translators: %d: number of users */
                _n('%d user must reset their password.', '%d users must reset their password.', $count, 'user-history'),
                $count
            );
        } elseif ($action === 'user_history_cancel_password_reset_users') {
            $message = sprintf(
                /* translators: %d: number of users */
                _n('Cancelled the required password reset for %d user.', 'Cancelled the required password reset for %d users.', $count, 'user-history'),
                $count
            );
        } else {
            return;
        }

        printf('<div class="notice notice-success is-dismissible"><p>%s</p></div>', esc_html($message));
    }

    /**
     * @param array<string,string> $views Users list views.
     * @return array<string,string>
     */
    public function add_reset_required_view($views) {
        if (!$this->force_reset_is_enabled()) {
            return $views;
        }

        $count = $this->get_reset_required_count();
        $current_filter = isset($_GET['user_history_filter']) ? sanitize_key(wp_unslash($_GET['user_history_filter'])) : '';
        $class = ($current_filter === 'password_reset') ? 'current' : '';

        $views['user_history_password_reset'] = sprintf(
            '<a href="%s" class="%s">%s <span class="count">(%d)</span></a>',
            esc_url(add_query_arg('user_history_filter', 'password_reset', admin_url('users.php'))),
            esc_attr($class),
            esc_html__('Reset required', 'user-history'),
            $count
        );

        return $views;
    }

    /**
     * @param WP_User_Query $query User query.
     */
    public function filter_reset_required_query($query) {
        global $pagenow;

        if (!is_admin() || $pagenow !== 'users.php' || !$this->force_reset_is_enabled()) {
            return;
        }

        $filter = isset($_GET['user_history_filter']) ? sanitize_key(wp_unslash($_GET['user_history_filter'])) : '';
        if ($filter !== 'password_reset') {
            return;
        }

        $query->set('meta_key', self::META_FORCE);
        $query->set('meta_value', '1');
    }

    public function register_settings() {
        register_setting(
            self::OPTION_GROUP,
            self::OPTION_FORCE_ENABLED,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_force_enabled'],
                'default'           => '0',
                'show_in_rest'      => false,
            ]
        );

        register_setting(
            self::OPTION_GROUP,
            self::OPTION_MAX_AGE_DAYS,
            [
                'type'              => 'integer',
                'sanitize_callback' => [$this, 'sanitize_max_age_days'],
                'default'           => 0,
                'show_in_rest'      => false,
            ]
        );

        register_setting(
            self::OPTION_GROUP,
            self::OPTION_MESSAGE,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_message'],
                'default'           => '',
                'show_in_rest'      => false,
            ]
        );
    }

    /**
     * @param mixed $value Raw submitted value.
     * @return string '1' or '0'. Default stays off.
     */
    public function sanitize_force_enabled($value) {
        return $this->option_flag_is_enabled($value) ? '1' : '0';
    }

    /**
     * @param mixed $value Raw submitted value.
     * @return int
     */
    public function sanitize_max_age_days($value) {
        $days = max(0, (int) $value);
        $previous = max(0, (int) get_option(self::OPTION_MAX_AGE_DAYS, 0));

        if ($days > 0 && $previous < 1) {
            update_option(self::OPTION_AGE_STARTED, (string) time());
        }

        if ($days > 0) {
            $this->refresh_operator_stamp_if_already_expired($days);
        }

        return $days;
    }

    /**
     * @param mixed $value Raw submitted value.
     * @return string
     */
    public function sanitize_message($value) {
        $message = sanitize_textarea_field(is_string($value) ? $value : '');
        if (function_exists('mb_substr')) {
            return mb_substr($message, 0, 500);
        }

        return substr($message, 0, 500);
    }

    public function render_settings_page() {
        if (!current_user_can($this->settings_capability())) {
            wp_die(esc_html__('You are not allowed to access User History settings.', 'user-history'));
        }

        $force_on = $this->option_flag_is_enabled(get_option(self::OPTION_FORCE_ENABLED, '0'));
        $days = max(0, (int) get_option(self::OPTION_MAX_AGE_DAYS, 0));
        $message = get_option(self::OPTION_MESSAGE, '');
        $flagged_users = $this->get_reset_required_users(20);

        ?>
        <div class="wrap user-history-settings">
            <h1><?php esc_html_e('Password Policy', 'user-history'); ?></h1>
            <p>
                <?php esc_html_e('Both controls stay off until you turn them on. Saving this page does not change current logins by itself, and it does not send email.', 'user-history'); ?>
            </p>
            <form action="options.php" method="post">
                <?php settings_fields(self::OPTION_GROUP); ?>
                <table class="form-table" role="presentation">
                    <tr>
                        <th scope="row"><?php esc_html_e('Require password reset', 'user-history'); ?></th>
                        <td>
                            <label>
                                <input type="hidden" name="<?php echo esc_attr(self::OPTION_FORCE_ENABLED); ?>" value="0" />
                                <input type="checkbox" name="<?php echo esc_attr(self::OPTION_FORCE_ENABLED); ?>" value="1" <?php checked($force_on); ?> />
                                <?php esc_html_e('Allow a required password reset on the user edit page and Users', 'user-history'); ?>
                            </label>
                            <p class="description">
                                <?php esc_html_e('Off until you check this. Checking it does not reset anyone. After it is on, someone who can edit that user can sign them out until they use Lost your password. You cannot require it for yourself or a multisite super admin.', 'user-history'); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="user_history_password_max_age_days"><?php esc_html_e('Password age', 'user-history'); ?></label>
                        </th>
                        <td>
                            <input
                                type="number"
                                min="0"
                                step="1"
                                class="small-text"
                                id="user_history_password_max_age_days"
                                name="<?php echo esc_attr(self::OPTION_MAX_AGE_DAYS); ?>"
                                value="<?php echo esc_attr((string) $days); ?>"
                            />
                            <p class="description">
                                <?php esc_html_e('0 means passwords do not expire. Type 1 or more days to require a reset after a password reaches that age. Accounts without a saved password date start from the day you turn this on. If a saved date is already older than this, that person must reset before the next sign-in. Your own account is given a fresh date when saving would otherwise sign you out. This does not end anyone else\'s open session until their next page load.', 'user-history'); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="user_history_password_reset_message"><?php esc_html_e('Login message', 'user-history'); ?></label>
                        </th>
                        <td>
                            <textarea
                                class="large-text"
                                rows="3"
                                id="user_history_password_reset_message"
                                name="<?php echo esc_attr(self::OPTION_MESSAGE); ?>"
                            ><?php echo esc_textarea(is_string($message) ? $message : ''); ?></textarea>
                            <p class="description">
                                <?php esc_html_e('Shown when a correct password is refused because a reset is required. Leave empty for the default Lost your password text. This plugin does not email a reset link for you.', 'user-history'); ?>
                            </p>
                        </td>
                    </tr>
                </table>
                <?php submit_button(); ?>
            </form>

            <h2><?php esc_html_e('Waiting for a reset', 'user-history'); ?></h2>
            <?php if (!$force_on) : ?>
                <p><?php esc_html_e('The require-reset switch is off, so a saved flag does not block sign-in.', 'user-history'); ?></p>
            <?php endif; ?>
            <?php if (empty($flagged_users)) : ?>
                <p><?php esc_html_e('No accounts are flagged for a password reset.', 'user-history'); ?></p>
            <?php else : ?>
                <ul class="user-history-password-reset-list">
                    <?php foreach ($flagged_users as $flagged_user) : ?>
                        <li>
                            <?php if (current_user_can('edit_user', $flagged_user->ID)) : ?>
                                <a href="<?php echo esc_url(get_edit_user_link($flagged_user->ID)); ?>">
                                    <?php echo esc_html($flagged_user->user_login); ?>
                                </a>
                            <?php else : ?>
                                <?php echo esc_html($flagged_user->user_login); ?>
                            <?php endif; ?>
                        </li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * @param array<string,array<string,mixed>> $exporters Exporters.
     * @return array<string,array<string,mixed>>
     */
    public function register_exporter($exporters) {
        $exporters['user-history-password-policy'] = [
            'exporter_friendly_name' => __('User History password policy', 'user-history'),
            'callback'               => [$this, 'export_personal_data'],
        ];

        return $exporters;
    }

    /**
     * Password dates and reset flags only. Never a password or hash.
     *
     * @param string $email_address User email.
     * @param int    $page          Unused page number.
     * @return array{data:array<int,array<string,mixed>>,done:bool}
     */
    public function export_personal_data($email_address, $page = 1) {
        unset($page);

        $user = get_user_by('email', $email_address);
        if (!$user instanceof WP_User) {
            return [
                'data' => [],
                'done' => true,
            ];
        }

        $user_id = (int) $user->ID;
        $changed_at = (int) get_user_meta($user_id, self::META_CHANGED_AT, true);
        $required = $this->is_reset_required($user_id);
        if ($changed_at < 1 && !$required) {
            return [
                'data' => [],
                'done' => true,
            ];
        }

        $data = [];
        if ($changed_at > 0) {
            $data[] = [
                'name'  => __('Password last changed', 'user-history'),
                'value' => $this->format_timestamp($changed_at),
            ];
        }
        if ($required) {
            $data[] = [
                'name'  => __('Password reset required', 'user-history'),
                'value' => __('Yes', 'user-history'),
            ];
        }

        return [
            'data' => [
                [
                    'group_id'    => 'user-history-password-policy',
                    'group_label' => __('Password policy', 'user-history'),
                    'item_id'     => 'user-history-password-policy-' . $user_id,
                    'data'        => $data,
                ],
            ],
            'done' => true,
        ];
    }

    /**
     * @return string
     */
    public function get_reset_message() {
        $message = get_option(self::OPTION_MESSAGE, '');
        if (!is_string($message) || $message === '') {
            $message = __('Your password must be reset before you can sign in. Use Lost your password on this screen.', 'user-history');
        }

        return (string) apply_filters('user_history_password_reset_message', $message);
    }

    /**
     * @param int $user_id User ID.
     * @return int
     */
    private function password_reference_timestamp($user_id) {
        $changed_at = (int) get_user_meta((int) $user_id, self::META_CHANGED_AT, true);
        if ($changed_at > 0) {
            return $changed_at;
        }

        return (int) get_option(self::OPTION_AGE_STARTED, 0);
    }

    /**
     * User creation fires the password hook before a date exists. Do not treat
     * that first write as an expired password.
     *
     * @param int $user_id User ID.
     * @return bool
     */
    private function is_new_account_without_password_date($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || (int) get_user_meta($user_id, self::META_CHANGED_AT, true) > 0) {
            return false;
        }

        $user = get_userdata($user_id);
        if (!$user || empty($user->user_registered)) {
            return false;
        }

        $registered = strtotime($user->user_registered . ' GMT');
        if (!$registered) {
            return false;
        }

        return abs(time() - (int) $registered) < 300;
    }

    /**
     * @param int $user_id User ID.
     */
    private function store_password_changed_at($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !get_userdata($user_id)) {
            return;
        }

        update_user_meta($user_id, self::META_CHANGED_AT, (string) time());
    }

    /**
     * Record a real password change without storing the password.
     *
     * @param int $user_id User ID.
     */
    private function note_password_changed($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !get_userdata($user_id)) {
            return;
        }

        $had_requirement = $this->is_reset_required($user_id);
        $was_expired = $this->password_is_expired($user_id);

        $this->store_password_changed_at($user_id);

        if ($had_requirement) {
            delete_user_meta($user_id, self::META_FORCE);
        }

        $enforced_requirement = $had_requirement && $this->force_reset_is_enabled();
        if (!$enforced_requirement && !$was_expired) {
            return;
        }

        $this->destroy_sessions($user_id);

        $this->plugin->record_change(
            $user_id,
            get_current_user_id(),
            'password_reset_required',
            __('Password reset', 'user-history'),
            $had_requirement ? __('Required', 'user-history') : __('Expired', 'user-history'),
            __('Reset', 'user-history'),
            'password_reset_completed'
        );

        do_action('user_history_password_reset_cleared', $user_id);
    }

    /**
     * @param int $user_id User ID.
     */
    private function destroy_sessions($user_id) {
        if (class_exists('WP_Session_Tokens')) {
            WP_Session_Tokens::get_instance((int) $user_id)->destroy_all();
        }
    }

    /**
     * @param int $days New maximum age.
     */
    private function refresh_operator_stamp_if_already_expired($days) {
        $user_id = get_current_user_id();
        if ($user_id < 1 || $this->is_protected_super_admin($user_id)) {
            return;
        }

        $changed_at = (int) get_user_meta($user_id, self::META_CHANGED_AT, true);
        if ($changed_at < 1) {
            $changed_at = (int) get_option(self::OPTION_AGE_STARTED, 0);
        }

        if ($this->password_age_is_reached($changed_at, $days)) {
            $this->store_password_changed_at($user_id);
        }
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    private function is_protected_super_admin($user_id) {
        return is_multisite() && is_super_admin((int) $user_id);
    }

    /**
     * @return bool
     */
    private function users_table_shows_password_state() {
        return $this->force_reset_is_enabled() || $this->get_password_max_age_days() > 0;
    }

    /**
     * @param int $user_id User ID.
     * @return WP_Error
     */
    private function permission_error($user_id) {
        if ((int) $user_id === get_current_user_id()) {
            return new WP_Error('self_reset', __('You cannot require a password reset on your own account.', 'user-history'));
        }

        if ($this->is_protected_super_admin($user_id)) {
            return new WP_Error('super_admin_reset', __('Super admins cannot be required to reset from this screen.', 'user-history'));
        }

        return new WP_Error('forbidden', __('You are not allowed to require a password reset for this user.', 'user-history'));
    }

    /**
     * @param int $user_id User ID.
     * @return string
     */
    private function profile_description($user_id) {
        if ($this->force_reset_is_enabled() && $this->is_reset_required($user_id)) {
            return __('This account must reset its password before signing in. Lost your password is the way through. No email is sent from here.', 'user-history');
        }

        if ($this->password_is_expired($user_id)) {
            return __('This password is past the age limit. The next sign-in has to use Lost your password.', 'user-history');
        }

        $days = $this->get_password_max_age_days();
        if ($days > 0) {
            $changed_at = (int) get_user_meta($user_id, self::META_CHANGED_AT, true);
            if ($changed_at > 0) {
                return sprintf(
                    /* translators: 1: day count, 2: formatted date */
                    __('Passwords expire after %1$d days. This password date is %2$s.', 'user-history'),
                    $days,
                    $this->format_timestamp($changed_at)
                );
            }

            return sprintf(
                /* translators: %d: day count */
                __('Passwords expire after %d days. This account has no saved password date yet, so it counts from the day password age was turned on.', 'user-history'),
                $days
            );
        }

        return __('Require a reset to sign this account out until they choose a new password with Lost your password.', 'user-history');
    }

    /**
     * @param int $timestamp Unix timestamp.
     * @return string
     */
    private function format_timestamp($timestamp) {
        $format = trim(get_option('date_format') . ' ' . get_option('time_format'));

        return date_i18n($format !== '' ? $format : 'Y-m-d H:i', (int) $timestamp);
    }

    /**
     * @return int
     */
    private function get_reset_required_count() {
        $users = get_users(
            [
                'meta_key'   => self::META_FORCE,
                'meta_value' => '1',
                'fields'     => 'ID',
                'number'     => -1,
            ]
        );

        return count((array) $users);
    }

    /**
     * @param int $limit Max users.
     * @return WP_User[]
     */
    private function get_reset_required_users($limit = 20) {
        return get_users(
            [
                'meta_key'   => self::META_FORCE,
                'meta_value' => '1',
                'number'     => (int) $limit,
                'orderby'    => 'ID',
                'order'      => 'DESC',
            ]
        );
    }

    /**
     * @param mixed $value Stored option or submitted flag.
     * @return bool
     */
    private function option_flag_is_enabled($value) {
        if (is_bool($value)) {
            return $value;
        }

        if (is_int($value) || is_float($value)) {
            return (int) $value === 1;
        }

        $normalized = strtolower(trim((string) $value));

        return in_array($normalized, ['1', 'true', 'yes', 'on'], true);
    }
}
