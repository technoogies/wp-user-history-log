<?php

/**
 * Optional approval queue for new registrations.
 *
 * The switch stays off until an administrator turns it on, so an update does
 * not change registration or sign-in. Public registrations then wait in this
 * queue and cannot sign in until approved. Users → Add New is not held.
 * This screen does not send welcome or role-change email.
 */

if (!defined('ABSPATH')) {
    exit;
}

class User_History_Registration_Approval {

    const OPTION_ENABLED = 'user_history_registration_approval_enabled';
    const META_STATUS = 'user_history_registration_status';
    const META_REQUESTED_AT = 'user_history_registration_requested_at';
    const STATUS_PENDING = 'pending';
    const MENU_SLUG = 'user-history-registrations';
    const OPTION_GROUP = 'user_history_registration_approval';
    const NONCE_ACTION = 'user_history_registration_decision';
    const QUEUE_LIMIT = 100;

    /**
     * @var self|null
     */
    private static $instance = null;

    /**
     * @var User_History
     */
    private $plugin;

    /**
     * True only while a public registration action is running for an account
     * that is waiting. WordPress's new-account email is skipped in that window.
     *
     * @var bool
     */
    private $hold_registration_email = false;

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

        add_action('register_new_user', [$this, 'hold_public_registration'], 1, 1);
        add_action('register_new_user', [$this, 'finish_registration_email_hold'], 999, 1);
        add_action('wpmu_activate_user', [$this, 'hold_multisite_activation'], 1, 1);
        add_action('woocommerce_created_customer', [$this, 'hold_woocommerce_customer'], 1, 1);
        add_action('woocommerce_created_customer', [$this, 'finish_registration_email_hold'], 999, 1);
        add_filter('pre_wp_mail', [$this, 'skip_held_registration_email'], 10, 1);
        add_filter('wpmu_welcome_user_notification', [$this, 'allow_multisite_welcome_email'], 10, 1);
        add_action('shutdown', [$this, 'finish_registration_email_hold'], 0);

        add_filter('authenticate', [$this, 'block_pending_auth'], 1002, 3);
        add_action('wp_authenticate_application_password_errors', [$this, 'block_pending_app_password'], 10, 2);
        add_filter('determine_current_user', [$this, 'block_pending_session'], 10001);
        add_action('set_logged_in_cookie', [$this, 'invalidate_pending_auth_cookie'], 10, 4);

        add_action('register_form', [$this, 'render_register_notice']);
        add_filter('wp_login_errors', [$this, 'filter_login_errors']);

        add_action('admin_init', [$this, 'register_settings']);
        add_action('admin_init', [$this, 'process_row_decision']);
        add_filter('option_page_capability_' . self::OPTION_GROUP, [$this, 'settings_capability']);
        add_action('admin_notices', [$this, 'render_admin_notice']);

        add_filter('manage_users_columns', [$this, 'add_registration_column']);
        add_filter('manage_users_custom_column', [$this, 'render_registration_column'], 10, 3);
        add_filter('user_row_actions', [$this, 'add_row_action'], 10, 2);
        add_filter('views_users', [$this, 'add_pending_view']);
        add_action('pre_get_users', [$this, 'filter_pending_users_query']);
        add_filter('bulk_actions-users', [$this, 'add_bulk_actions']);
        add_filter('handle_bulk_actions-users', [$this, 'handle_bulk_actions'], 10, 3);

        add_action('edit_user_profile', [$this, 'render_profile_control'], 102);
        add_action('show_user_profile', [$this, 'render_profile_control'], 102);
        add_filter('wp_privacy_personal_data_exporters', [$this, 'register_exporter']);
    }

    /**
     * @return string
     */
    public function settings_capability() {
        return User_History::CLEAR_HISTORY_CAPABILITY;
    }

    /**
     * Turning the switch on can stop new people from signing in.
     *
     * @return bool
     */
    public function current_operator_can_enable() {
        return is_user_logged_in()
            && current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)
            && current_user_can('manage_options');
    }

    /**
     * The queue lists email addresses, so it needs both caps.
     *
     * @return bool
     */
    public function current_operator_can_view() {
        return is_user_logged_in()
            && current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)
            && current_user_can('list_users');
    }

    /**
     * Approve changes whether that account can sign in.
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function current_operator_can_review($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !is_user_logged_in() || $user_id === get_current_user_id()) {
            return false;
        }

        if (is_multisite() && is_super_admin($user_id)) {
            return false;
        }

        if (!current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)) {
            return false;
        }

        if ($this->edit_matrix_denies(get_current_user_id(), $user_id)) {
            return false;
        }

        if (current_user_can('edit_users') && current_user_can('edit_user', $user_id)) {
            return true;
        }

        // On multisite, edit_user is limited to manage_network_users. A site
        // admin still manages members of this site with promote_users.
        return is_multisite()
            && is_user_member_of_blog($user_id)
            && current_user_can('promote_users');
    }

    /**
     * Deny deletes the new account. On multisite a site admin removes users
     * with remove_user, because delete_user is limited to super admins.
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function current_operator_can_deny($user_id) {
        $user_id = (int) $user_id;
        if (!$this->current_operator_can_review($user_id)) {
            return false;
        }

        if (is_multisite()) {
            return current_user_can('remove_users') && current_user_can('remove_user', $user_id);
        }

        return current_user_can('delete_users') && current_user_can('delete_user', $user_id);
    }

    /**
     * @return bool
     */
    public function is_enabled() {
        $enabled = $this->option_flag_is_enabled(get_option(self::OPTION_ENABLED, '0'));

        return (bool) apply_filters('user_history_registration_approval_enabled', $enabled);
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    public function is_pending($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1) {
            return false;
        }

        return get_user_meta($user_id, self::META_STATUS, true) === self::STATUS_PENDING;
    }

    /**
     * Public registration, multisite activation, or a WooCommerce customer.
     * Accounts created from Users → Add New are not held.
     *
     * @param int $user_id User ID.
     */
    public function hold_public_registration($user_id) {
        $this->hold_registration_email = true;
        $this->maybe_hold_new_registration($user_id);
        if (!$this->is_pending((int) $user_id)) {
            $this->hold_registration_email = false;
        }
    }

    /**
     * Multisite signup activation. The extra arguments are ignored on purpose.
     *
     * @param int $user_id User ID.
     */
    public function hold_multisite_activation($user_id) {
        $this->maybe_hold_new_registration($user_id);
    }

    /**
     * WooCommerce checkout and My Account registration.
     *
     * @param int $user_id User ID.
     */
    public function hold_woocommerce_customer($user_id) {
        $this->hold_public_registration($user_id);
    }

    /**
     * @param int $user_id Ignored. Clears the short registration window.
     */
    public function finish_registration_email_hold($user_id = 0) {
        unset($user_id);
        $this->hold_registration_email = false;
    }

    /**
     * Skip WordPress's new-account email while a waiting registration is created.
     * Lost your password and every other email stay on WordPress.
     *
     * @param mixed $short_circuit Existing short-circuit value.
     * @return mixed
     */
    public function skip_held_registration_email($short_circuit) {
        if ($this->hold_registration_email) {
            return false;
        }

        return $short_circuit;
    }

    /**
     * Stop the multisite welcome email for an account that is still waiting.
     * The first argument is returned unchanged when the account is not waiting.
     *
     * @param mixed $user_id User ID, or a value already returned by another filter.
     * @return mixed
     */
    public function allow_multisite_welcome_email($user_id) {
        $id = (int) $user_id;
        if ($id > 0 && $this->is_pending($id)) {
            return false;
        }

        return $user_id;
    }

    /**
     * @param int $user_id User ID.
     */
    public function maybe_hold_new_registration($user_id) {
        $user_id = (int) $user_id;
        if (!$this->registration_should_wait($user_id)) {
            return;
        }

        $this->mark_pending($user_id);
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    public function registration_should_wait($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !$this->is_enabled()) {
            return false;
        }

        if (defined('WP_CLI') && WP_CLI) {
            return false;
        }

        if (!get_userdata($user_id)) {
            return false;
        }

        if (is_multisite() && is_super_admin($user_id)) {
            return false;
        }

        if (is_user_logged_in() && $this->current_operator_can_add_accounts()) {
            return false;
        }

        return true;
    }

    /**
     * @param WP_User|WP_Error|null $user     Authenticated user, or an earlier error.
     * @param string                $username Unused login.
     * @return WP_User|WP_Error|null
     */
    public function block_pending_auth($user, $username = '') {
        unset($username);

        if (!($user instanceof WP_User) || !$this->login_is_blocked((int) $user->ID)) {
            return $user;
        }

        return new WP_Error('registration_pending', $this->pending_login_message());
    }

    /**
     * @param WP_Error $error Error object.
     * @param WP_User  $user  User object.
     */
    public function block_pending_app_password($error, $user) {
        if ($error instanceof WP_Error && $user instanceof WP_User && $this->login_is_blocked((int) $user->ID)) {
            $error->add('registration_pending', $this->pending_login_message());
        }
    }

    /**
     * A waiting account has no dashboard session. WP-CLI stays available.
     *
     * @param int|false $user_id Current user ID.
     * @return int|false
     */
    public function block_pending_session($user_id) {
        if (!$user_id) {
            return $user_id;
        }

        if (defined('WP_CLI') && WP_CLI) {
            return $user_id;
        }

        if ($this->login_is_blocked((int) $user_id)) {
            return false;
        }

        return $user_id;
    }

    /**
     * Drop a cookie that was just set for an account that is still waiting.
     *
     * @param string $cookie     Unused cookie value.
     * @param int    $expire     Unused expiry.
     * @param int    $expiration Unused expiration.
     * @param int    $user_id    User ID.
     */
    public function invalidate_pending_auth_cookie($cookie, $expire, $expiration, $user_id) {
        unset($cookie, $expire, $expiration);
        $user_id = (int) $user_id;
        if (!$this->login_is_blocked($user_id)) {
            return;
        }

        $this->destroy_sessions($user_id);
        if (get_current_user_id() === $user_id) {
            wp_set_current_user(0);
        }
    }

    /**
     * @param int $user_id User ID.
     * @return true|WP_Error
     */
    public function approve_user($user_id) {
        $user_id = (int) $user_id;
        $user = get_userdata($user_id);
        if (!$user) {
            return new WP_Error('invalid_user', __('That account was not found.', 'user-history'));
        }

        if (!$this->current_operator_can_review($user_id)) {
            return new WP_Error('forbidden', __('You are not allowed to approve this account.', 'user-history'));
        }

        if (!$this->is_pending($user_id)) {
            return new WP_Error('not_pending', __('This account is not waiting for approval.', 'user-history'));
        }

        delete_user_meta($user_id, self::META_STATUS);
        delete_user_meta($user_id, self::META_REQUESTED_AT);

        $this->plugin->record_change(
            $user_id,
            get_current_user_id(),
            'registration_approval',
            __('Registration', 'user-history'),
            __('Pending', 'user-history'),
            __('Approved', 'user-history'),
            'registration_approved'
        );

        do_action('user_history_registration_approved', $user_id);

        return true;
    }

    /**
     * Delete a waiting account. An account that is not waiting is left alone.
     *
     * @param int $user_id User ID.
     * @return true|WP_Error
     */
    public function deny_user($user_id) {
        $user_id = (int) $user_id;
        $user = get_userdata($user_id);
        if (!$user) {
            return new WP_Error('invalid_user', __('That account was not found.', 'user-history'));
        }

        if (!$this->current_operator_can_deny($user_id)) {
            return new WP_Error('forbidden', __('You are not allowed to deny this account.', 'user-history'));
        }

        if (!$this->is_pending($user_id)) {
            return new WP_Error('not_pending', __('This account is not waiting for approval.', 'user-history'));
        }

        if ($this->user_has_other_sites($user_id)) {
            return new WP_Error(
                'other_sites',
                __('This account is also on another site, so it was not deleted.', 'user-history')
            );
        }

        do_action('user_history_registration_denied', $user_id);
        $this->destroy_sessions($user_id);

        if (!$this->delete_pending_account($user_id)) {
            return new WP_Error('delete_failed', __('The waiting account could not be deleted.', 'user-history'));
        }

        $this->plugin->record_change(
            $user_id,
            get_current_user_id(),
            'registration_approval',
            __('Registration', 'user-history'),
            __('Pending', 'user-history'),
            __('Denied', 'user-history'),
            'registration_denied'
        );

        return true;
    }

    /**
     * @return int
     */
    public function pending_count() {
        $query = new WP_User_Query(
            [
                'meta_key'    => self::META_STATUS,
                'meta_value'  => self::STATUS_PENDING,
                'fields'      => 'ID',
                'number'      => 1,
                'count_total' => true,
                'blog_id'     => (int) get_current_blog_id(),
            ]
        );

        return (int) $query->get_total();
    }

    /**
     * Oldest waiting accounts on this site.
     *
     * @return WP_User[]
     */
    public function pending_users() {
        $users = get_users(
            [
                'meta_key'    => self::META_STATUS,
                'meta_value'  => self::STATUS_PENDING,
                'number'      => self::QUEUE_LIMIT,
                'orderby'     => 'registered',
                'order'       => 'ASC',
                'count_total' => false,
                'blog_id'     => (int) get_current_blog_id(),
            ]
        );

        return is_array($users) ? $users : [];
    }

    /**
     * @param mixed $value Submitted value.
     * @return string '1' or '0'. Default stays off.
     */
    public function sanitize_enabled($value) {
        if (!$this->current_operator_can_enable()) {
            return $this->option_flag_is_enabled(get_option(self::OPTION_ENABLED, '0')) ? '1' : '0';
        }

        return $this->option_flag_is_enabled($value) ? '1' : '0';
    }

    /**
     * Register the on/off switch. The stored default is off.
     */
    public function register_settings() {
        register_setting(
            self::OPTION_GROUP,
            self::OPTION_ENABLED,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_enabled'],
                'default'           => '0',
                'show_in_rest'      => false,
            ]
        );

        add_settings_section(
            'user_history_registration_approval_main',
            __('New registrations', 'user-history'),
            [$this, 'render_section_description'],
            self::MENU_SLUG
        );

        add_settings_field(
            self::OPTION_ENABLED,
            __('Approval', 'user-history'),
            [$this, 'render_enabled_field'],
            self::MENU_SLUG,
            'user_history_registration_approval_main'
        );
    }

    /**
     * Settings intro.
     */
    public function render_section_description() {
        echo '<p>' . esc_html__('Leave this off and registration works the way it does today. Turn it on when new people should wait for an administrator before they can sign in.', 'user-history') . '</p>';
    }

    /**
     * Enable checkbox. Off by default. Both caps are required to turn it on.
     */
    public function render_enabled_field() {
        $option_on = $this->is_enabled();
        $can_enable = $this->current_operator_can_enable();

        ?>
        <label>
            <input type="hidden" name="<?php echo esc_attr(self::OPTION_ENABLED); ?>" value="0" />
            <input
                type="checkbox"
                name="<?php echo esc_attr(self::OPTION_ENABLED); ?>"
                value="1"
                <?php checked($option_on); ?>
                <?php disabled(!$can_enable); ?>
            />
            <?php esc_html_e('Hold new registrations for approval', 'user-history'); ?>
        </label>
        <p class="description">
            <?php esc_html_e('Off by default. Turning this on requires manage_user_history and manage_options. An update does not turn it on. Users → Add New still creates an account that can sign in. This page does not send email.', 'user-history'); ?>
        </p>
        <?php
    }

    /**
     * Approval queue and the on/off switch.
     */
    public function render_page() {
        if (!$this->current_operator_can_view()) {
            wp_die(
                esc_html__('You are not allowed to view registration approvals.', 'user-history'),
                '',
                ['response' => 403]
            );
        }

        if (!function_exists('submit_button') || !function_exists('settings_fields')) {
            require_once ABSPATH . 'wp-admin/includes/template.php';
        }

        $count = $this->pending_count();
        $users = $this->pending_users();
        ?>
        <div class="wrap user-history-registrations">
            <h1><?php esc_html_e('Registrations', 'user-history'); ?></h1>
            <p><?php esc_html_e('This page is for new accounts that signed up themselves. It stays off until you check the box and save. People who already have accounts are not added to the list.', 'user-history'); ?></p>
            <p><?php esc_html_e('Approve lets that person sign in. This plugin does not email them. If they do not have a password yet, they use Lost your password on the login screen. Deny deletes that new account. It does not delete anyone who is not waiting.', 'user-history'); ?></p>
            <form action="options.php" method="post">
                <?php
                settings_fields(self::OPTION_GROUP);
                do_settings_sections(self::MENU_SLUG);
                submit_button();
                ?>
            </form>

            <h2><?php esc_html_e('Waiting for approval', 'user-history'); ?></h2>
            <?php if ($count < 1) : ?>
                <p><?php esc_html_e('No accounts are waiting.', 'user-history'); ?></p>
            <?php else : ?>
                <p>
                    <?php
                    echo esc_html(
                        sprintf(
                            /* translators: 1: number shown, 2: total waiting */
                            __('Showing %1$d of %2$d waiting accounts, oldest first.', 'user-history'),
                            count($users),
                            $count
                        )
                    );
                    ?>
                </p>
                <table class="widefat striped">
                    <thead>
                        <tr>
                            <th><?php esc_html_e('Username', 'user-history'); ?></th>
                            <th><?php esc_html_e('Email', 'user-history'); ?></th>
                            <th><?php esc_html_e('Registered', 'user-history'); ?></th>
                            <th><?php esc_html_e('Decision', 'user-history'); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($users as $user) : ?>
                            <?php $this->render_queue_row($user); ?>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * A short note on the public registration form, only while the switch is on.
     */
    public function render_register_notice() {
        if (!$this->is_enabled()) {
            return;
        }

        echo '<p class="user-history-registration-notice">' . esc_html__('An administrator has to approve your account before you can sign in.', 'user-history') . '</p>';
    }

    /**
     * Replace the "check your email" line when that email was held.
     *
     * @param mixed $errors Login errors.
     * @return mixed
     */
    public function filter_login_errors($errors) {
        if (!$this->is_enabled() || !($errors instanceof WP_Error)) {
            return $errors;
        }

        if ($errors->get_error_message('registered') === '') {
            return $errors;
        }

        $errors->remove('registered');
        $errors->add('registered', $this->pending_registration_message(), 'message');

        return $errors;
    }

    /**
     * @param array<string,string> $columns Users table columns.
     * @return array<string,string>
     */
    public function add_registration_column($columns) {
        if (!$this->queue_ui_is_active()) {
            return $columns;
        }

        $new_columns = [];
        foreach ((array) $columns as $key => $value) {
            $new_columns[$key] = $value;
            if ($key === 'role') {
                $new_columns['user_history_registration'] = __('Approval', 'user-history');
            }
        }

        if (!isset($new_columns['user_history_registration'])) {
            $new_columns['user_history_registration'] = __('Approval', 'user-history');
        }

        return $new_columns;
    }

    /**
     * @param string $output      Current output.
     * @param string $column_name Column key.
     * @param int    $user_id     User ID.
     * @return string
     */
    public function render_registration_column($output, $column_name, $user_id) {
        if ($column_name !== 'user_history_registration') {
            return $output;
        }

        if (!$this->is_pending((int) $user_id)) {
            return '&mdash;';
        }

        return '<span class="user-history-registration-badge">' . esc_html__('Pending', 'user-history') . '</span>';
    }

    /**
     * @param array<string,string> $actions     Row actions.
     * @param WP_User              $user_object User.
     * @return array<string,string>
     */
    public function add_row_action($actions, $user_object) {
        if (!$user_object instanceof WP_User || !$this->is_pending((int) $user_object->ID)) {
            return $actions;
        }

        $user_id = (int) $user_object->ID;
        if ($this->current_operator_can_review($user_id)) {
            $actions['user_history_approve_registration'] = '<a href="' . esc_url($this->decision_url($user_id, 'user_history_approve_registration')) . '">' . esc_html__('Approve', 'user-history') . '</a>';
        }

        if ($this->current_operator_can_deny($user_id)) {
            $confirm = esc_js(__('Deny this registration and delete the new account? This cannot be undone.', 'user-history'));
            $actions['user_history_deny_registration'] = '<a href="' . esc_url($this->decision_url($user_id, 'user_history_deny_registration')) . '" onclick="return confirm(\'' . $confirm . '\');">' . esc_html__('Deny', 'user-history') . '</a>';
        }

        return $actions;
    }

    /**
     * @param array<string,string> $views Users list views.
     * @return array<string,string>
     */
    public function add_pending_view($views) {
        if (!$this->queue_ui_is_active() || !current_user_can('list_users')) {
            return $views;
        }

        $count = $this->pending_count();
        $current = isset($_GET['user_history_registration']) ? sanitize_key(wp_unslash($_GET['user_history_registration'])) : '';
        $class = ($current === self::STATUS_PENDING) ? 'current' : '';
        $views['user_history_registration'] = sprintf(
            '<a href="%s" class="%s">%s <span class="count">(%d)</span></a>',
            esc_url(add_query_arg('user_history_registration', self::STATUS_PENDING, admin_url('users.php'))),
            esc_attr($class),
            esc_html__('Pending', 'user-history'),
            $count
        );

        return $views;
    }

    /**
     * @param WP_User_Query $query User query.
     */
    public function filter_pending_users_query($query) {
        if (!($query instanceof WP_User_Query) || !is_admin()) {
            return;
        }

        global $pagenow;
        if ($pagenow !== 'users.php') {
            return;
        }

        $status = isset($_GET['user_history_registration']) ? sanitize_key(wp_unslash($_GET['user_history_registration'])) : '';
        if ($status !== self::STATUS_PENDING) {
            return;
        }

        $meta_query = $query->get('meta_query');
        if (!is_array($meta_query)) {
            $meta_query = [];
        }

        $meta_query[] = [
            'key'     => self::META_STATUS,
            'value'   => self::STATUS_PENDING,
            'compare' => '=',
        ];
        $query->set('meta_query', $meta_query);
    }

    /**
     * @param array<string,string> $actions Bulk actions.
     * @return array<string,string>
     */
    public function add_bulk_actions($actions) {
        if (!$this->queue_ui_is_active() || !$this->current_operator_can_review_someone()) {
            return $actions;
        }

        $actions['user_history_approve_registrations'] = __('Approve registrations', 'user-history');
        $can_deny = is_multisite() ? current_user_can('remove_users') : current_user_can('delete_users');
        if ($can_deny) {
            $actions['user_history_deny_registrations'] = __('Deny registrations', 'user-history');
        }

        return $actions;
    }

    /**
     * @param string $redirect_url Redirect URL.
     * @param string $action       Bulk action.
     * @param int[]  $user_ids     Selected IDs.
     * @return string
     */
    public function handle_bulk_actions($redirect_url, $action, $user_ids) {
        if (!in_array($action, ['user_history_approve_registrations', 'user_history_deny_registrations'], true)) {
            return $redirect_url;
        }

        if (!$this->queue_ui_is_active()) {
            return $redirect_url;
        }

        $approve = ($action === 'user_history_approve_registrations');
        $changed = 0;
        $error_code = 'unchanged';
        $ids = array_slice(array_values(array_unique(array_map('intval', (array) $user_ids))), 0, self::QUEUE_LIMIT);

        foreach ($ids as $user_id) {
            if ($user_id < 1 || !$this->is_pending($user_id)) {
                continue;
            }

            $result = $approve ? $this->approve_user($user_id) : $this->deny_user($user_id);
            if ($result === true) {
                $changed++;
                continue;
            }

            if (is_wp_error($result)) {
                $error_code = $result->get_error_code();
            }
        }

        $notice = $changed > 0 ? ($approve ? 'approved' : 'denied') : $error_code;

        return add_query_arg(
            [
                'user_history_registration_notice' => $notice,
                'user_history_registration_count'  => $changed,
            ],
            $redirect_url
        );
    }

    /**
     * Single Approve or Deny links from Users or this page.
     */
    public function process_row_decision() {
        if (!$this->decision_request_is_in_scope()) {
            return;
        }

        if (isset($_REQUEST['users']) || isset($_REQUEST['user_ids'])) {
            return;
        }

        $action = isset($_GET['action']) ? sanitize_key(wp_unslash($_GET['action'])) : '';
        if (!in_array($action, ['user_history_approve_registration', 'user_history_deny_registration'], true)) {
            return;
        }

        $user_id = isset($_GET['user']) ? (int) $_GET['user'] : 0;
        if ($user_id < 1) {
            return;
        }

        check_admin_referer(self::NONCE_ACTION . '_' . $user_id);

        $result = ($action === 'user_history_approve_registration')
            ? $this->approve_user($user_id)
            : $this->deny_user($user_id);

        if ($result === true) {
            $notice = ($action === 'user_history_approve_registration') ? 'approved' : 'denied';
            $count = 1;
        } else {
            $notice = is_wp_error($result) ? $result->get_error_code() : 'unchanged';
            $count = 0;
        }

        $this->redirect_with_notice($notice, $count);
    }

    /**
     * @param WP_User $user Profile user.
     */
    public function render_profile_control($user) {
        if (!$user instanceof WP_User || !$this->is_pending((int) $user->ID)) {
            return;
        }

        $user_id = (int) $user->ID;
        if (!$this->current_operator_can_review($user_id)) {
            return;
        }

        ?>
        <div class="user-history-section user-history-registration-section">
            <h2><?php esc_html_e('Registration approval', 'user-history'); ?></h2>
            <p class="description"><?php esc_html_e('This person signed up and is waiting. They cannot sign in until you approve them. Approving does not send an email.', 'user-history'); ?></p>
            <p>
                <a class="button button-primary" href="<?php echo esc_url($this->decision_url($user_id, 'user_history_approve_registration')); ?>">
                    <?php esc_html_e('Approve registration', 'user-history'); ?>
                </a>
                <?php if ($this->current_operator_can_deny($user_id)) : ?>
                    <a class="button user-history-registration-deny" href="<?php echo esc_url($this->decision_url($user_id, 'user_history_deny_registration')); ?>" onclick="return confirm('<?php echo esc_js(__('Deny this registration and delete the new account? This cannot be undone.', 'user-history')); ?>');">
                        <?php esc_html_e('Deny and delete', 'user-history'); ?>
                    </a>
                <?php endif; ?>
            </p>
        </div>
        <?php
    }

    /**
     * Result notice after Approve or Deny.
     */
    public function render_admin_notice() {
        if (!$this->current_operator_can_view() || !isset($_GET['user_history_registration_notice'])) {
            return;
        }

        $code = sanitize_key(wp_unslash($_GET['user_history_registration_notice']));
        $count = isset($_GET['user_history_registration_count']) ? (int) $_GET['user_history_registration_count'] : 0;
        if ($count < 0) {
            $count = 0;
        }

        $message = $this->notice_message($code, $count);
        if ($message === '') {
            return;
        }

        $class = in_array($code, ['approved', 'denied'], true) ? 'notice-success' : 'notice-warning';
        printf(
            '<div class="notice %1$s is-dismissible"><p>%2$s</p></div>',
            esc_attr($class),
            esc_html($message)
        );
    }

    /**
     * @param array<string,array<string,mixed>> $exporters Exporters.
     * @return array<string,array<string,mixed>>
     */
    public function register_exporter($exporters) {
        $exporters['user-history-registration-approval'] = [
            'exporter_friendly_name' => __('User History registration approval', 'user-history'),
            'callback'               => [$this, 'export_personal_data'],
        ];

        return $exporters;
    }

    /**
     * Export the waiting flag only. Approved accounts add nothing here.
     *
     * @param string $email_address User email.
     * @param int    $page          Unused page number.
     * @return array{data:array<int,array<string,mixed>>,done:bool}
     */
    public function export_personal_data($email_address, $page = 1) {
        unset($page);

        $user = get_user_by('email', $email_address);
        if (!$user instanceof WP_User || !$this->is_pending((int) $user->ID)) {
            return [
                'data' => [],
                'done' => true,
            ];
        }

        $data = [
            [
                'name'  => __('Registration approval', 'user-history'),
                'value' => __('Waiting for approval', 'user-history'),
            ],
        ];
        $requested = (int) get_user_meta($user->ID, self::META_REQUESTED_AT, true);
        if ($requested > 0) {
            $data[] = [
                'name'  => __('Registration requested', 'user-history'),
                'value' => gmdate('Y-m-d H:i:s', $requested) . ' UTC',
            ];
        }

        return [
            'data' => [
                [
                    'group_id'    => 'user-history-registration-approval',
                    'group_label' => __('User History registration approval', 'user-history'),
                    'item_id'     => 'registration-approval-' . (int) $user->ID,
                    'data'        => $data,
                ],
            ],
            'done' => true,
        ];
    }

    /**
     * Menu label, with a count when someone is waiting.
     *
     * @return string
     */
    public function menu_label() {
        $label = __('Registrations', 'user-history');
        $count = $this->pending_count();
        if ($count < 1) {
            return $label;
        }

        return $label . sprintf(
            ' <span class="awaiting-mod count-%1$d"><span class="pending-count">%2$s</span></span>',
            $count,
            number_format_i18n($count)
        );
    }

    /**
     * @param int $user_id User ID.
     */
    private function mark_pending($user_id) {
        $user_id = (int) $user_id;
        if ($this->is_pending($user_id)) {
            return;
        }

        update_user_meta($user_id, self::META_STATUS, self::STATUS_PENDING);
        update_user_meta($user_id, self::META_REQUESTED_AT, (string) time());
        $this->destroy_sessions($user_id);

        $this->plugin->record_change(
            $user_id,
            get_current_user_id(),
            'registration_approval',
            __('Registration', 'user-history'),
            '',
            __('Pending', 'user-history'),
            'registration_pending',
            ['action' => 'registration_pending']
        );

        do_action('user_history_registration_pending', $user_id);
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
     * @param int $user_id User ID.
     * @return bool
     */
    private function delete_pending_account($user_id) {
        $user_id = (int) $user_id;
        if (is_multisite()) {
            if (!function_exists('wpmu_delete_user')) {
                require_once ABSPATH . 'wp-admin/includes/ms.php';
            }

            return (bool) wpmu_delete_user($user_id);
        }

        if (!function_exists('wp_delete_user')) {
            require_once ABSPATH . 'wp-admin/includes/user.php';
        }

        return (bool) wp_delete_user($user_id);
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    private function user_has_other_sites($user_id) {
        if (!is_multisite()) {
            return false;
        }

        $blogs = get_blogs_of_user((int) $user_id);
        $current = (int) get_current_blog_id();
        foreach ((array) $blogs as $blog_id => $blog) {
            unset($blog);
            if ((int) $blog_id !== $current) {
                return true;
            }
        }

        return false;
    }

    /**
     * Users list changes only after the switch is on, or while someone is still waiting.
     *
     * @return bool
     */
    private function queue_ui_is_active() {
        return $this->is_enabled() || $this->pending_count() > 0;
    }

    /**
     * @param WP_User $user Waiting user.
     */
    private function render_queue_row($user) {
        if (!$user instanceof WP_User) {
            return;
        }

        $user_id = (int) $user->ID;
        $registered = $this->format_registered($user->user_registered);
        ?>
        <tr>
            <td>
                <?php if (current_user_can('edit_user', $user_id)) : ?>
                    <a href="<?php echo esc_url(get_edit_user_link($user_id)); ?>"><?php echo esc_html($user->user_login); ?></a>
                <?php else : ?>
                    <?php echo esc_html($user->user_login); ?>
                <?php endif; ?>
            </td>
            <td><?php echo esc_html($user->user_email); ?></td>
            <td><?php echo esc_html($registered); ?></td>
            <td>
                <?php if ($this->current_operator_can_review($user_id)) : ?>
                    <a class="button button-primary" href="<?php echo esc_url($this->decision_url($user_id, 'user_history_approve_registration')); ?>"><?php esc_html_e('Approve', 'user-history'); ?></a>
                <?php endif; ?>
                <?php if ($this->current_operator_can_deny($user_id)) : ?>
                    <a class="button user-history-registration-deny" href="<?php echo esc_url($this->decision_url($user_id, 'user_history_deny_registration')); ?>" onclick="return confirm('<?php echo esc_js(__('Deny this registration and delete the new account? This cannot be undone.', 'user-history')); ?>');"><?php esc_html_e('Deny', 'user-history'); ?></a>
                <?php endif; ?>
            </td>
        </tr>
        <?php
    }

    /**
     * @param string $action  Approve or deny action.
     * @param int    $user_id User ID.
     * @return string
     */
    private function decision_url($user_id, $action) {
        return wp_nonce_url(
            add_query_arg(
                [
                    'page'   => self::MENU_SLUG,
                    'action' => $action,
                    'user'   => (int) $user_id,
                ],
                admin_url('admin.php')
            ),
            self::NONCE_ACTION . '_' . (int) $user_id
        );
    }

    /**
     * @return bool
     */
    private function decision_request_is_in_scope() {
        if (!is_admin()) {
            return false;
        }

        global $pagenow;
        $page = isset($_REQUEST['page']) ? sanitize_key(wp_unslash($_REQUEST['page'])) : '';
        if ($page === self::MENU_SLUG) {
            return true;
        }

        return $pagenow === 'users.php';
    }

    /**
     * @param string $notice Notice code.
     * @param int    $count  How many accounts changed.
     */
    private function redirect_with_notice($notice, $count) {
        $redirect = admin_url('admin.php?page=' . self::MENU_SLUG);
        $referer = wp_get_referer();
        if (is_string($referer) && $referer !== '') {
            $redirect = $referer;
        }

        $redirect = remove_query_arg(
            ['action', 'user', '_wpnonce', 'user_history_registration_notice', 'user_history_registration_count'],
            $redirect
        );
        $redirect = add_query_arg(
            [
                'user_history_registration_notice' => sanitize_key($notice),
                'user_history_registration_count'  => max(0, (int) $count),
            ],
            $redirect
        );

        wp_safe_redirect($redirect);
        exit;
    }

    /**
     * @param string $code  Notice code.
     * @param int    $count Changed accounts.
     * @return string
     */
    private function notice_message($code, $count) {
        if ($code === 'approved') {
            return sprintf(
                /* translators: %d: number of accounts approved */
                _n(
                    '%d account approved. They can sign in. This plugin did not send an email. If they need a password, they use Lost your password.',
                    '%d accounts approved. They can sign in. This plugin did not send an email. If they need a password, they use Lost your password.',
                    max(1, $count),
                    'user-history'
                ),
                max(1, $count)
            );
        }

        if ($code === 'denied') {
            return sprintf(
                /* translators: %d: number of waiting accounts deleted */
                _n(
                    '%d waiting account was deleted.',
                    '%d waiting accounts were deleted.',
                    max(1, $count),
                    'user-history'
                ),
                max(1, $count)
            );
        }

        $messages = [
            'forbidden'     => __('You are not allowed to change that account.', 'user-history'),
            'not_pending'   => __('That account is not waiting for approval.', 'user-history'),
            'other_sites'   => __('That account is also on another site, so it was not deleted.', 'user-history'),
            'invalid_user'  => __('That account was not found.', 'user-history'),
            'delete_failed' => __('The waiting account could not be deleted.', 'user-history'),
            'unchanged'     => __('No waiting account was changed.', 'user-history'),
        ];

        return isset($messages[$code]) ? $messages[$code] : '';
    }

    /**
     * @param string $mysql_gmt user_registered value.
     * @return string
     */
    private function format_registered($mysql_gmt) {
        $timestamp = strtotime((string) $mysql_gmt . ' GMT');
        if (!$timestamp) {
            return (string) $mysql_gmt;
        }

        $format = trim(get_option('date_format') . ' ' . get_option('time_format'));
        if ($format === '') {
            $format = 'Y-m-d H:i';
        }

        return wp_date($format, $timestamp);
    }

    /**
     * Users → Add New is create_users on a single site. On multisite a site
     * admin adds people with promote_users, because create_users is limited
     * to super admins unless the network allows new users.
     *
     * @return bool
     */
    private function current_operator_can_add_accounts() {
        if (current_user_can('create_users')) {
            return true;
        }

        return is_multisite() && current_user_can('promote_users');
    }

    /**
     * Whether the Users bulk menu should offer approval actions.
     *
     * @return bool
     */
    private function current_operator_can_review_someone() {
        if (!is_user_logged_in() || !current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)) {
            return false;
        }

        if (current_user_can('edit_users')) {
            return true;
        }

        return is_multisite() && current_user_can('promote_users');
    }

    /**
     * @param int $actor_id  User performing the action.
     * @param int $target_id User being approved or denied.
     * @return bool
     */
    private function edit_matrix_denies($actor_id, $target_id) {
        if (!class_exists('User_History_Edit_Matrix')) {
            return false;
        }

        return User_History_Edit_Matrix::get_instance()->denies((int) $actor_id, (int) $target_id);
    }

    /**
     * Pending meta blocks sign-in. A multisite super admin is never blocked here.
     *
     * @param int $user_id User ID.
     * @return bool
     */
    private function login_is_blocked($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !$this->is_pending($user_id)) {
            return false;
        }

        if (is_multisite() && is_super_admin($user_id)) {
            return false;
        }

        return true;
    }

    /**
     * @return string
     */
    private function pending_login_message() {
        return __('This account is waiting for an administrator to approve it.', 'user-history');
    }

    /**
     * @return string
     */
    private function pending_registration_message() {
        return __('Registration complete. An administrator has to approve your account before you can sign in.', 'user-history');
    }

    /**
     * @param mixed $value Stored or submitted flag.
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
