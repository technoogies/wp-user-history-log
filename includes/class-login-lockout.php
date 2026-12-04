<?php

/**
 * Optional login lockout after repeated failed sign-ins.
 *
 * Off until an administrator turns it on. Failed attempts for an existing
 * account are counted in a short window. Reaching the limit uses the account
 * lock: the user is signed out and cannot sign in until unlocked. Unknown
 * usernames are ignored. Passwords are never stored. A multisite super admin
 * is not locked. Login recording can stay off.
 */

if (!defined('ABSPATH')) {
    exit;
}

class User_History_Login_Lockout {

    const OPTION_ENABLED = 'user_history_login_lockout_enabled';
    const OPTION_ATTEMPTS = 'user_history_login_lockout_attempts';
    const OPTION_MINUTES = 'user_history_login_lockout_minutes';
    const META_FAILURES = 'user_history_login_failures';
    const DEFAULT_ATTEMPTS = 5;
    const DEFAULT_MINUTES = 15;

    /**
     * @var int
     */
    const MIN_ATTEMPTS = 1;

    /**
     * @var int
     */
    const MAX_ATTEMPTS = 20;

    /**
     * @var int
     */
    const MIN_MINUTES = 1;

    /**
     * @var int
     */
    const MAX_MINUTES = 1440;

    /**
     * Error codes that are not a wrong password. These do not count.
     *
     * @var array<int,string>
     */
    private static $ignored_error_codes = [
        'user_locked',
        'password_reset_required',
        'empty_username',
        'invalid_username',
    ];

    /**
     * @var self|null
     */
    private static $instance = null;

    /**
     * @var User_History
     */
    private $plugin;

    /**
     * @var bool
     */
    private $settings_registered = false;

    /**
     * @param User_History $plugin Main plugin instance.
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

        add_action('wp_login_failed', [$this, 'on_failed_login'], 10, 2);
        add_action('wp_login', [$this, 'on_login'], 10, 2);
        add_action('user_history_user_unlocked', [$this, 'on_user_unlocked']);
        add_action('admin_init', [$this, 'register_settings']);
        add_filter('wp_privacy_personal_data_erasers', [$this, 'register_eraser']);
    }

    /**
     * Lockout stays off until an administrator turns it on.
     *
     * @return bool
     */
    public function is_enabled() {
        $enabled = $this->option_flag_is_enabled(get_option(self::OPTION_ENABLED, '0'));

        /**
         * Filter whether login lockout is enforced.
         *
         * The stored option stays off until an administrator saves it.
         *
         * @param bool $enabled Whether lockout is on.
         */
        return (bool) apply_filters('user_history_login_lockout_enabled', $enabled);
    }

    /**
     * @return int
     */
    public function attempt_limit() {
        $attempts = (int) get_option(self::OPTION_ATTEMPTS, self::DEFAULT_ATTEMPTS);
        if ($attempts < self::MIN_ATTEMPTS || $attempts > self::MAX_ATTEMPTS) {
            return self::DEFAULT_ATTEMPTS;
        }

        return $attempts;
    }

    /**
     * @return int
     */
    public function window_minutes() {
        $minutes = (int) get_option(self::OPTION_MINUTES, self::DEFAULT_MINUTES);
        if ($minutes < self::MIN_MINUTES || $minutes > self::MAX_MINUTES) {
            return self::DEFAULT_MINUTES;
        }

        return $minutes;
    }

    /**
     * Changing lockout can sign administrators out. Both capabilities are required.
     *
     * @return bool
     */
    public function current_operator_can_save() {
        return current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)
            && current_user_can('manage_options');
    }

    /**
     * Count a failed sign-in for an existing account, then lock at the limit.
     *
     * @param string        $username Attempted username or email.
     * @param WP_Error|null $error    Authentication error, when WordPress provides one.
     */
    public function on_failed_login($username, $error = null) {
        if (!$this->is_enabled() || !$this->failure_should_count($error)) {
            return;
        }

        $user = $this->existing_user($username);
        if (!$user) {
            return;
        }

        $user_id = (int) $user->ID;
        if ($this->is_protected_from_lockout($user_id)) {
            return;
        }

        $lock = User_History_Lock::get_instance($this->plugin);
        if ($lock->is_user_locked($user_id)) {
            return;
        }

        $now = time();
        $recent = $this->failures_inside_window($this->stored_failures($user_id), $now, $this->window_minutes() * MINUTE_IN_SECONDS);
        $recent[] = $now;
        if (count($recent) > self::MAX_ATTEMPTS) {
            $recent = array_slice($recent, -self::MAX_ATTEMPTS);
        }

        update_user_meta($user_id, self::META_FAILURES, array_values($recent));

        if (count($recent) < $this->attempt_limit()) {
            return;
        }

        $result = $lock->lock_user_for_failed_logins($user_id);
        if ($result === true) {
            delete_user_meta($user_id, self::META_FAILURES);
        }
    }

    /**
     * A successful sign-in starts the count over.
     *
     * @param string  $user_login Username.
     * @param WP_User $user       Authenticated user.
     */
    public function on_login($user_login, $user) {
        unset($user_login);

        if ($user instanceof WP_User) {
            $this->clear_failures((int) $user->ID);
        }
    }

    /**
     * Unlocking the account starts the count over.
     *
     * @param int $user_id User ID.
     */
    public function on_user_unlocked($user_id) {
        $this->clear_failures((int) $user_id);
    }

    /**
     * Register the lockout fields on the Lock Accounts screen.
     */
    public function register_settings() {
        if ($this->settings_registered) {
            return;
        }
        $this->settings_registered = true;

        register_setting(
            User_History_Lock::OPTION_GROUP,
            self::OPTION_ENABLED,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_enabled'],
                'default'           => '0',
                'show_in_rest'      => false,
            ]
        );

        register_setting(
            User_History_Lock::OPTION_GROUP,
            self::OPTION_ATTEMPTS,
            [
                'type'              => 'integer',
                'sanitize_callback' => [$this, 'sanitize_attempts'],
                'default'           => self::DEFAULT_ATTEMPTS,
                'show_in_rest'      => false,
            ]
        );

        register_setting(
            User_History_Lock::OPTION_GROUP,
            self::OPTION_MINUTES,
            [
                'type'              => 'integer',
                'sanitize_callback' => [$this, 'sanitize_minutes'],
                'default'           => self::DEFAULT_MINUTES,
                'show_in_rest'      => false,
            ]
        );
    }

    /**
     * @param mixed $value Submitted flag.
     * @return string
     */
    public function sanitize_enabled($value) {
        if (!$this->current_operator_can_save()) {
            return $this->option_flag_is_enabled(get_option(self::OPTION_ENABLED, '0')) ? '1' : '0';
        }

        return $this->option_flag_is_enabled($value) ? '1' : '0';
    }

    /**
     * @param mixed $value Submitted attempt count.
     * @return int
     */
    public function sanitize_attempts($value) {
        if (!$this->current_operator_can_save()) {
            return $this->attempt_limit();
        }

        $attempts = (int) $value;
        if ($attempts < self::MIN_ATTEMPTS || $attempts > self::MAX_ATTEMPTS) {
            return self::DEFAULT_ATTEMPTS;
        }

        return $attempts;
    }

    /**
     * @param mixed $value Submitted window in minutes.
     * @return int
     */
    public function sanitize_minutes($value) {
        if (!$this->current_operator_can_save()) {
            return $this->window_minutes();
        }

        $minutes = (int) $value;
        if ($minutes < self::MIN_MINUTES || $minutes > self::MAX_MINUTES) {
            return self::DEFAULT_MINUTES;
        }

        return $minutes;
    }

    /**
     * Fields inside the Lock Accounts form.
     */
    public function render_settings_fields() {
        $can_save = $this->current_operator_can_save();
        $enabled = $this->option_flag_is_enabled(get_option(self::OPTION_ENABLED, '0'));

        ?>
        <tr>
            <th scope="row"><?php esc_html_e('Login lockout', 'user-history'); ?></th>
            <td>
                <label>
                    <input type="hidden" name="<?php echo esc_attr(self::OPTION_ENABLED); ?>" value="0" />
                    <input
                        type="checkbox"
                        name="<?php echo esc_attr(self::OPTION_ENABLED); ?>"
                        value="1"
                        <?php checked($enabled); ?>
                        <?php disabled(!$can_save); ?>
                    />
                    <?php esc_html_e('Lock an account after repeated failed logins', 'user-history'); ?>
                </label>
                <p class="description">
                    <?php esc_html_e('Off until you check this. An update does not change sign-in. After the number of failed logins below, within that many minutes, that account is locked and signed out. Unknown usernames are ignored, and the password is not stored. Record logins can stay off. This can lock an administrator. Another administrator can unlock them on Users, and WP-CLI still works for a locked account. A multisite super admin is not locked. Saving this needs manage_user_history and manage_options.', 'user-history'); ?>
                </p>
            </td>
        </tr>
        <tr>
            <th scope="row">
                <label for="user_history_login_lockout_attempts"><?php esc_html_e('Failed logins', 'user-history'); ?></label>
            </th>
            <td>
                <input
                    type="number"
                    min="<?php echo esc_attr((string) self::MIN_ATTEMPTS); ?>"
                    max="<?php echo esc_attr((string) self::MAX_ATTEMPTS); ?>"
                    step="1"
                    class="small-text"
                    id="user_history_login_lockout_attempts"
                    name="<?php echo esc_attr(self::OPTION_ATTEMPTS); ?>"
                    value="<?php echo esc_attr((string) $this->attempt_limit()); ?>"
                    <?php disabled(!$can_save); ?>
                />
                <p class="description">
                    <?php
                    echo esc_html(
                        sprintf(
                            /* translators: %d: default number of failed logins. */
                            __('How many failed sign-ins for an existing account lock it. The default is %d.', 'user-history'),
                            self::DEFAULT_ATTEMPTS
                        )
                    );
                    ?>
                </p>
            </td>
        </tr>
        <tr>
            <th scope="row">
                <label for="user_history_login_lockout_minutes"><?php esc_html_e('Within minutes', 'user-history'); ?></label>
            </th>
            <td>
                <input
                    type="number"
                    min="<?php echo esc_attr((string) self::MIN_MINUTES); ?>"
                    max="<?php echo esc_attr((string) self::MAX_MINUTES); ?>"
                    step="1"
                    class="small-text"
                    id="user_history_login_lockout_minutes"
                    name="<?php echo esc_attr(self::OPTION_MINUTES); ?>"
                    value="<?php echo esc_attr((string) $this->window_minutes()); ?>"
                    <?php disabled(!$can_save); ?>
                />
                <p class="description">
                    <?php
                    echo esc_html(
                        sprintf(
                            /* translators: %d: default window in minutes. */
                            __('Only failures inside this many minutes count. The default is %d. Older failures are dropped.', 'user-history'),
                            self::DEFAULT_MINUTES
                        )
                    );
                    ?>
                </p>
            </td>
        </tr>
        <?php
    }

    /**
     * @param array<string,array<string,mixed>> $erasers Erasers.
     * @return array<string,array<string,mixed>>
     */
    public function register_eraser($erasers) {
        if (!is_array($erasers)) {
            $erasers = [];
        }

        $erasers['user-history-login-lockout'] = [
            'eraser_friendly_name' => __('Login lockout attempts', 'user-history'),
            'callback'             => [$this, 'erase_personal_data'],
        ];

        return $erasers;
    }

    /**
     * Remove the failure count. The account lock and account history stay.
     *
     * @param string $email_address User email.
     * @param int    $page          Unused page number.
     * @return array{items_removed:bool,items_retained:bool,messages:array<int,string>,done:bool}
     */
    public function erase_personal_data($email_address, $page = 1) {
        unset($page);

        $user = get_user_by('email', $email_address);
        if (!$user instanceof WP_User) {
            return [
                'items_removed'  => false,
                'items_retained' => false,
                'messages'       => [],
                'done'           => true,
            ];
        }

        $user_id = (int) $user->ID;
        $existing = get_user_meta($user_id, self::META_FAILURES, false);
        $removed = false;
        if (is_array($existing) && $existing !== []) {
            delete_user_meta($user_id, self::META_FAILURES);
            $removed = true;
        }

        return [
            'items_removed'  => $removed,
            'items_retained' => false,
            'messages'       => [],
            'done'           => true,
        ];
    }

    /**
     * @param mixed $error Authentication error.
     * @return bool
     */
    private function failure_should_count($error) {
        if (!($error instanceof WP_Error)) {
            return true;
        }

        $codes = $error->get_error_codes();
        if ($codes === []) {
            return true;
        }

        foreach ($codes as $code) {
            if (!in_array($code, self::$ignored_error_codes, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param mixed $username Attempted username or email.
     * @return WP_User|null
     */
    private function existing_user($username) {
        $username = is_string($username) ? trim($username) : '';
        if ($username === '') {
            return null;
        }

        $user = get_user_by('login', $username);
        if (!$user) {
            $user = get_user_by('email', $username);
        }

        if (!$user instanceof WP_User) {
            return null;
        }

        return $user;
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    private function is_protected_from_lockout($user_id) {
        return is_multisite() && is_super_admin($user_id);
    }

    /**
     * @param int $user_id User ID.
     */
    private function clear_failures($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1) {
            return;
        }

        $existing = get_user_meta($user_id, self::META_FAILURES, false);
        if (is_array($existing) && $existing !== []) {
            delete_user_meta($user_id, self::META_FAILURES);
        }
    }

    /**
     * @param int $user_id User ID.
     * @return array<int,int>
     */
    private function stored_failures($user_id) {
        $stored = get_user_meta((int) $user_id, self::META_FAILURES, true);
        if (!is_array($stored)) {
            return [];
        }

        $clean = [];
        foreach ($stored as $stamp) {
            if (is_numeric($stamp)) {
                $clean[] = (int) $stamp;
            }
        }

        return $clean;
    }

    /**
     * @param array<int,int> $stamps          Stored timestamps.
     * @param int            $now             Current timestamp.
     * @param int            $window_seconds  Window length.
     * @return array<int,int>
     */
    private function failures_inside_window($stamps, $now, $window_seconds) {
        $cutoff = $now - $window_seconds;
        $latest = $now + MINUTE_IN_SECONDS;
        $recent = [];

        foreach ($stamps as $stamp) {
            if ($stamp >= $cutoff && $stamp <= $latest) {
                $recent[] = $stamp;
            }
        }

        return $recent;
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

        if (!is_string($value)) {
            return false;
        }

        $normalized = strtolower(trim($value));

        return in_array($normalized, ['1', 'true', 'yes', 'on'], true);
    }
}
