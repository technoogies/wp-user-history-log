<?php

/**
 * Optional welcome and role-change emails.
 *
 * Both switches stay off until an administrator turns them on. A person who
 * is still waiting for registration approval is not emailed. Approving them
 * does not send the welcome email. No password is included.
 */

if (!defined('ABSPATH')) {
    exit;
}

class User_History_Emails {

    const OPTION_WELCOME_ENABLED = 'user_history_welcome_email_enabled';
    const OPTION_WELCOME_SUBJECT = 'user_history_welcome_email_subject';
    const OPTION_WELCOME_BODY = 'user_history_welcome_email_body';
    const OPTION_ROLE_ENABLED = 'user_history_role_email_enabled';
    const OPTION_ROLE_SUBJECT = 'user_history_role_email_subject';
    const OPTION_ROLE_BODY = 'user_history_role_email_body';
    const OPTION_GROUP = 'user_history_emails';
    const MENU_SLUG = 'user-history-emails';
    const SUBJECT_LIMIT = 180;
    const BODY_LIMIT = 4000;

    /**
     * @var self|null
     */
    private static $instance = null;

    /**
     * @var array<int,bool>
     */
    private $welcome_queue = [];

    /**
     * @var array<int,array{old:array<int,string>,new:array<int,string>}>
     */
    private $role_snapshots = [];

    /**
     * Accounts that waited for approval during this request. They are not
     * emailed here, including after Approve.
     *
     * @var array<int,bool>
     */
    private $waiting_users = [];

    /**
     * @return self
     */
    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    private function __construct() {
        add_action('user_register', [$this, 'queue_welcome_email'], 20, 1);
        add_action('user_history_registration_pending', [$this, 'remember_waiting_user'], 10, 1);
        add_action('add_user_meta', [$this, 'capture_new_capabilities'], 10, 3);
        add_action('update_user_meta', [$this, 'capture_updated_capabilities'], 10, 4);
        add_action('shutdown', [$this, 'dispatch_queued_emails'], 999);

        add_action('admin_init', [$this, 'register_settings']);
        add_filter('option_page_capability_' . self::OPTION_GROUP, [$this, 'settings_capability']);
    }

    /**
     * @return string
     */
    public function settings_capability() {
        return User_History::CLEAR_HISTORY_CAPABILITY;
    }

    /**
     * Turning a switch on sends mail to accounts, so it needs both caps.
     *
     * @return bool
     */
    public function current_operator_can_save() {
        return is_user_logged_in()
            && current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)
            && current_user_can('manage_options');
    }

    /**
     * @return bool
     */
    public function welcome_is_enabled() {
        $enabled = $this->option_flag_is_enabled(get_option(self::OPTION_WELCOME_ENABLED, '0'));

        return (bool) apply_filters('user_history_welcome_email_enabled', $enabled);
    }

    /**
     * @return bool
     */
    public function role_change_is_enabled() {
        $enabled = $this->option_flag_is_enabled(get_option(self::OPTION_ROLE_ENABLED, '0'));

        return (bool) apply_filters('user_history_role_change_email_enabled', $enabled);
    }

    /**
     * @param int $user_id User ID.
     */
    public function queue_welcome_email($user_id) {
        if (!$this->welcome_is_enabled() || $this->is_cli()) {
            return;
        }

        $user_id = (int) $user_id;
        if ($user_id < 1 || $this->must_not_email($user_id)) {
            return;
        }

        $this->welcome_queue[$user_id] = true;
    }

    /**
     * A signup that is waiting is removed from this request's mail.
     *
     * @param int $user_id User ID.
     */
    public function remember_waiting_user($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1) {
            return;
        }

        $this->waiting_users[$user_id] = true;
        unset($this->welcome_queue[$user_id], $this->role_snapshots[$user_id]);
    }

    /**
     * First capabilities row for a new account. That is not a role change.
     *
     * @param int    $user_id    User ID.
     * @param string $meta_key   Meta key.
     * @param mixed  $meta_value New capabilities.
     */
    public function capture_new_capabilities($user_id, $meta_key, $meta_value) {
        if (!$this->is_capabilities_meta_key($meta_key) || !$this->role_change_is_enabled() || $this->is_cli()) {
            return;
        }

        $user_id = (int) $user_id;
        if ($user_id < 1 || $this->must_not_email($user_id)) {
            return;
        }

        if (!isset($this->role_snapshots[$user_id])) {
            $this->role_snapshots[$user_id] = [
                'old' => [],
                'new' => $this->slugs_from_caps($meta_value),
            ];
            return;
        }

        $this->role_snapshots[$user_id]['new'] = $this->slugs_from_caps($meta_value);
    }

    /**
     * Role changes land in the capabilities row, including a second role
     * added without set_role. The first old list in this request is kept.
     *
     * @param int    $meta_id    Unused meta ID.
     * @param int    $user_id    User ID.
     * @param string $meta_key   Meta key.
     * @param mixed  $meta_value New capabilities.
     */
    public function capture_updated_capabilities($meta_id, $user_id, $meta_key, $meta_value) {
        unset($meta_id);

        if (!$this->is_capabilities_meta_key($meta_key) || !$this->role_change_is_enabled() || $this->is_cli()) {
            return;
        }

        $user_id = (int) $user_id;
        if ($user_id < 1 || $this->must_not_email($user_id)) {
            return;
        }

        $new_roles = $this->slugs_from_caps($meta_value);
        if (!isset($this->role_snapshots[$user_id])) {
            $this->role_snapshots[$user_id] = [
                'old' => $this->slugs_from_caps(get_user_meta($user_id, $meta_key, true)),
                'new' => $new_roles,
            ];
            return;
        }

        $this->role_snapshots[$user_id]['new'] = $new_roles;
    }

    /**
     * Send anything still queued. Waiting accounts are skipped again here.
     */
    public function dispatch_queued_emails() {
        $welcome_ids = array_keys($this->welcome_queue);
        $snapshots = $this->role_snapshots;
        $this->welcome_queue = [];
        $this->role_snapshots = [];

        if (!$this->is_cli()) {
            foreach ($welcome_ids as $user_id) {
                $this->send_welcome((int) $user_id);
            }

            foreach ($snapshots as $user_id => $snapshot) {
                if (is_array($snapshot)) {
                    $this->send_role_change((int) $user_id, $snapshot);
                }
            }
        }

        $this->waiting_users = [];
    }

    public function register_settings() {
        $flag = [
            'type'         => 'string',
            'default'      => '0',
            'show_in_rest' => false,
        ];

        register_setting(
            self::OPTION_GROUP,
            self::OPTION_WELCOME_ENABLED,
            $flag + ['sanitize_callback' => [$this, 'sanitize_welcome_enabled']]
        );
        register_setting(
            self::OPTION_GROUP,
            self::OPTION_ROLE_ENABLED,
            $flag + ['sanitize_callback' => [$this, 'sanitize_role_enabled']]
        );
        register_setting(
            self::OPTION_GROUP,
            self::OPTION_WELCOME_SUBJECT,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_welcome_subject'],
                'default'           => '',
                'show_in_rest'      => false,
            ]
        );
        register_setting(
            self::OPTION_GROUP,
            self::OPTION_WELCOME_BODY,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_welcome_body'],
                'default'           => '',
                'show_in_rest'      => false,
            ]
        );
        register_setting(
            self::OPTION_GROUP,
            self::OPTION_ROLE_SUBJECT,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_role_subject'],
                'default'           => '',
                'show_in_rest'      => false,
            ]
        );
        register_setting(
            self::OPTION_GROUP,
            self::OPTION_ROLE_BODY,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_role_body'],
                'default'           => '',
                'show_in_rest'      => false,
            ]
        );
    }

    /**
     * @param mixed $value Submitted flag.
     * @return string
     */
    public function sanitize_welcome_enabled($value) {
        return $this->sanitize_enabled_flag($value, self::OPTION_WELCOME_ENABLED);
    }

    /**
     * @param mixed $value Submitted flag.
     * @return string
     */
    public function sanitize_role_enabled($value) {
        return $this->sanitize_enabled_flag($value, self::OPTION_ROLE_ENABLED);
    }

    /**
     * @param mixed $value Submitted subject.
     * @return string
     */
    public function sanitize_welcome_subject($value) {
        return $this->sanitize_saved_template($value, self::OPTION_WELCOME_SUBJECT, true);
    }

    /**
     * @param mixed $value Submitted body.
     * @return string
     */
    public function sanitize_welcome_body($value) {
        return $this->sanitize_saved_template($value, self::OPTION_WELCOME_BODY, false);
    }

    /**
     * @param mixed $value Submitted subject.
     * @return string
     */
    public function sanitize_role_subject($value) {
        return $this->sanitize_saved_template($value, self::OPTION_ROLE_SUBJECT, true);
    }

    /**
     * @param mixed $value Submitted body.
     * @return string
     */
    public function sanitize_role_body($value) {
        return $this->sanitize_saved_template($value, self::OPTION_ROLE_BODY, false);
    }

    public function render_settings_page() {
        if (!current_user_can($this->settings_capability())) {
            wp_die(esc_html__('You are not allowed to access User History settings.', 'user-history'));
        }

        $can_save = $this->current_operator_can_save();
        $welcome_on = $this->option_flag_is_enabled(get_option(self::OPTION_WELCOME_ENABLED, '0'));
        $role_on = $this->option_flag_is_enabled(get_option(self::OPTION_ROLE_ENABLED, '0'));

        ?>
        <div class="wrap user-history-settings">
            <h1><?php esc_html_e('Emails', 'user-history'); ?></h1>
            <p>
                <?php esc_html_e('Both emails stay off until you turn them on. Saving this page does not send a message. An update does not turn either one on. No password is included.', 'user-history'); ?>
            </p>
            <?php if (!$can_save) : ?>
                <p>
                    <?php esc_html_e('Turning these on requires manage_user_history and manage_options.', 'user-history'); ?>
                </p>
            <?php endif; ?>
            <form action="options.php" method="post">
                <?php settings_fields(self::OPTION_GROUP); ?>
                <table class="form-table" role="presentation">
                    <tr>
                        <th scope="row"><?php esc_html_e('Welcome email', 'user-history'); ?></th>
                        <td>
                            <input type="hidden" name="<?php echo esc_attr(self::OPTION_WELCOME_ENABLED); ?>" value="0" />
                            <label>
                                <input type="checkbox" name="<?php echo esc_attr(self::OPTION_WELCOME_ENABLED); ?>" value="1" <?php checked($welcome_on); ?> <?php disabled(!$can_save); ?> />
                                <?php esc_html_e('Send a welcome email when a new account is created and is not waiting for approval', 'user-history'); ?>
                            </label>
                            <p class="description">
                                <?php esc_html_e('Off until you check this. Someone who is still waiting on Registrations is not emailed. Approving them on that screen does not send this welcome email. Users → Add New can receive it, because that account is not held. This does not replace the new-account email WordPress already sends. WP-CLI does not send it.', 'user-history'); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="user_history_welcome_email_subject"><?php esc_html_e('Welcome subject', 'user-history'); ?></label>
                        </th>
                        <td>
                            <input type="text" class="large-text" id="user_history_welcome_email_subject" name="<?php echo esc_attr(self::OPTION_WELCOME_SUBJECT); ?>" value="<?php echo esc_attr($this->stored_template(self::OPTION_WELCOME_SUBJECT, $this->default_welcome_subject())); ?>" maxlength="<?php echo esc_attr((string) self::SUBJECT_LIMIT); ?>" <?php disabled(!$can_save); ?> />
                            <p class="description">
                                <?php esc_html_e('Placeholders: {site_name}, {user_login}, {display_name}, {user_email}, {roles}, {login_url}. Leave the subject and message empty to use the text shown here.', 'user-history'); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="user_history_welcome_email_body"><?php esc_html_e('Welcome message', 'user-history'); ?></label>
                        </th>
                        <td>
                            <textarea class="large-text" rows="8" id="user_history_welcome_email_body" name="<?php echo esc_attr(self::OPTION_WELCOME_BODY); ?>" <?php disabled(!$can_save); ?>><?php echo esc_textarea($this->stored_template(self::OPTION_WELCOME_BODY, $this->default_welcome_body())); ?></textarea>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('Role-change email', 'user-history'); ?></th>
                        <td>
                            <input type="hidden" name="<?php echo esc_attr(self::OPTION_ROLE_ENABLED); ?>" value="0" />
                            <label>
                                <input type="checkbox" name="<?php echo esc_attr(self::OPTION_ROLE_ENABLED); ?>" value="1" <?php checked($role_on); ?> <?php disabled(!$can_save); ?> />
                                <?php esc_html_e('Send an email when the role on an existing account changes', 'user-history'); ?>
                            </label>
                            <p class="description">
                                <?php esc_html_e('Off until you check this. The first role on a new account is not a change. An account that is still waiting for approval is not emailed. The message goes to that person and names the old and new roles. A second role added on the same account is included. WP-CLI does not send it.', 'user-history'); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="user_history_role_email_subject"><?php esc_html_e('Role-change subject', 'user-history'); ?></label>
                        </th>
                        <td>
                            <input type="text" class="large-text" id="user_history_role_email_subject" name="<?php echo esc_attr(self::OPTION_ROLE_SUBJECT); ?>" value="<?php echo esc_attr($this->stored_template(self::OPTION_ROLE_SUBJECT, $this->default_role_subject())); ?>" maxlength="<?php echo esc_attr((string) self::SUBJECT_LIMIT); ?>" <?php disabled(!$can_save); ?> />
                            <p class="description">
                                <?php esc_html_e('Placeholders: {site_name}, {user_login}, {display_name}, {user_email}, {old_roles}, {new_roles}, {login_url}.', 'user-history'); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="user_history_role_email_body"><?php esc_html_e('Role-change message', 'user-history'); ?></label>
                        </th>
                        <td>
                            <textarea class="large-text" rows="8" id="user_history_role_email_body" name="<?php echo esc_attr(self::OPTION_ROLE_BODY); ?>" <?php disabled(!$can_save); ?>><?php echo esc_textarea($this->stored_template(self::OPTION_ROLE_BODY, $this->default_role_body())); ?></textarea>
                        </td>
                    </tr>
                </table>
                <?php submit_button(); ?>
            </form>
        </div>
        <?php
    }

    /**
     * @return string
     */
    public function default_welcome_subject() {
        return '[{site_name}] Your account is ready';
    }

    /**
     * @return string
     */
    public function default_welcome_body() {
        return "Hello {display_name},\n\nYour account on {site_name} is ready.\nUsername: {user_login}\n\nYou can sign in at {login_url}.\n";
    }

    /**
     * @return string
     */
    public function default_role_subject() {
        return '[{site_name}] Your role changed';
    }

    /**
     * @return string
     */
    public function default_role_body() {
        return "Hello {display_name},\n\nYour role on {site_name} changed from {old_roles} to {new_roles}.\n\nYou can sign in at {login_url}.\n";
    }

    /**
     * @param int $user_id User ID.
     */
    private function send_welcome($user_id) {
        if (!$this->welcome_is_enabled() || $this->must_not_email($user_id)) {
            return;
        }

        $user = get_userdata($user_id);
        if (!$user instanceof WP_User) {
            return;
        }

        $pairs = $this->common_pairs($user);
        $pairs['{roles}'] = $this->role_list_label($this->current_role_slugs($user_id));
        $this->deliver(
            $user,
            $this->template_or_default(self::OPTION_WELCOME_SUBJECT, $this->default_welcome_subject()),
            $this->template_or_default(self::OPTION_WELCOME_BODY, $this->default_welcome_body()),
            $pairs
        );
    }

    /**
     * @param int                                          $user_id  User ID.
     * @param array{old?:array<int,string>,new?:array<int,string>} $snapshot Role slugs.
     */
    private function send_role_change($user_id, array $snapshot) {
        if (!$this->role_change_is_enabled() || $this->must_not_email($user_id)) {
            return;
        }

        $old = isset($snapshot['old']) ? $snapshot['old'] : [];
        $new = isset($snapshot['new']) ? $snapshot['new'] : [];
        if ($old === [] || $old === $new) {
            return;
        }

        $user = get_userdata($user_id);
        if (!$user instanceof WP_User) {
            return;
        }

        $pairs = $this->common_pairs($user);
        $pairs['{old_roles}'] = $this->role_list_label($old);
        $pairs['{new_roles}'] = $this->role_list_label($new);
        $this->deliver(
            $user,
            $this->template_or_default(self::OPTION_ROLE_SUBJECT, $this->default_role_subject()),
            $this->template_or_default(self::OPTION_ROLE_BODY, $this->default_role_body()),
            $pairs
        );
    }

    /**
     * @param WP_User              $user    Recipient.
     * @param string               $subject Template subject.
     * @param string               $body    Template body.
     * @param array<string,string> $pairs   Placeholder values.
     */
    private function deliver($user, $subject, $body, array $pairs) {
        $to = sanitize_email($user->user_email);
        if (!is_email($to)) {
            return;
        }

        $subject = $this->subject_line(strtr($subject, $pairs));
        $message = strtr($body, $pairs);
        $message = str_replace(["\r\n", "\r"], "\n", $message);
        $message = $this->limit_text($message, self::BODY_LIMIT);
        if ($subject === '' || trim($message) === '') {
            return;
        }

        wp_mail($to, $subject, $message);
    }

    /**
     * @param WP_User $user User.
     * @return array<string,string>
     */
    private function common_pairs($user) {
        $display = $user->display_name !== '' ? $user->display_name : $user->user_login;

        return [
            '{site_name}'    => $this->plain_value(get_bloginfo('name')),
            '{user_login}'   => $this->plain_value($user->user_login),
            '{display_name}' => $this->plain_value($display),
            '{user_email}'   => $this->plain_value($user->user_email),
            '{login_url}'    => $this->plain_value(wp_login_url()),
        ];
    }

    /**
     * @param string $subject Filled subject.
     * @return string
     */
    private function subject_line($subject) {
        $subject = str_replace(["\r", "\n"], ' ', (string) $subject);
        $subject = preg_replace('/\s+/', ' ', $subject);
        if (!is_string($subject)) {
            return '';
        }

        return $this->limit_text(trim($subject), self::SUBJECT_LIMIT);
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    private function must_not_email($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1) {
            return true;
        }

        if (!empty($this->waiting_users[$user_id]) || $this->user_is_waiting($user_id)) {
            $this->waiting_users[$user_id] = true;
            return true;
        }

        return false;
    }

    /**
     * @param int $user_id User ID.
     * @return bool
     */
    private function user_is_waiting($user_id) {
        if (!class_exists('User_History_Registration_Approval')) {
            return false;
        }

        return User_History_Registration_Approval::get_instance()->is_pending($user_id);
    }

    /**
     * @param mixed $meta_key Meta key.
     * @return bool
     */
    private function is_capabilities_meta_key($meta_key) {
        return is_string($meta_key) && $meta_key === $this->capabilities_meta_key();
    }

    /**
     * @return string
     */
    private function capabilities_meta_key() {
        global $wpdb;

        return $wpdb->get_blog_prefix() . 'capabilities';
    }

    /**
     * @param int $user_id User ID.
     * @return array<int,string>
     */
    private function current_role_slugs($user_id) {
        return $this->slugs_from_caps(get_user_meta($user_id, $this->capabilities_meta_key(), true));
    }

    /**
     * @param mixed $caps Stored capabilities.
     * @return array<int,string>
     */
    private function slugs_from_caps($caps) {
        if (is_string($caps)) {
            $caps = maybe_unserialize($caps);
        }

        if (!is_array($caps)) {
            return [];
        }

        $known = [];
        $roles = wp_roles();
        if ($roles instanceof WP_Roles) {
            $known = array_keys($roles->roles);
        }

        $slugs = [];
        foreach ($caps as $key => $granted) {
            if (!$granted) {
                continue;
            }

            $slug = sanitize_key((string) $key);
            if ($slug === '' || !in_array($slug, $known, true)) {
                continue;
            }

            $slugs[$slug] = $slug;
        }

        $slugs = array_values($slugs);
        sort($slugs);

        return $slugs;
    }

    /**
     * @param array<int,string> $slugs Role slugs.
     * @return string
     */
    private function role_list_label(array $slugs) {
        if (!$slugs) {
            return __('None', 'user-history');
        }

        $labels = [];
        foreach ($slugs as $slug) {
            $labels[] = $this->role_label($slug);
        }

        return implode(', ', $labels);
    }

    /**
     * @param string $slug Role slug.
     * @return string
     */
    private function role_label($slug) {
        $roles = wp_roles();
        if ($roles instanceof WP_Roles && isset($roles->roles[$slug]['name'])) {
            return $this->plain_value(translate_user_role($roles->roles[$slug]['name']));
        }

        return $this->plain_value($slug);
    }

    /**
     * @param string $option  Option name.
     * @param string $default Built-in template.
     * @return string
     */
    private function template_or_default($option, $default) {
        $stored = get_option($option, '');
        if (!is_string($stored) || trim($stored) === '') {
            return $default;
        }

        return $stored;
    }

    /**
     * @param string $option  Option name.
     * @param string $default Text to show when nothing is saved.
     * @return string
     */
    private function stored_template($option, $default) {
        return $this->template_or_default($option, $default);
    }

    /**
     * @param mixed  $value     Submitted flag.
     * @param string $option    Option name.
     * @return string
     */
    private function sanitize_enabled_flag($value, $option) {
        if (!$this->current_operator_can_save()) {
            return $this->option_flag_is_enabled(get_option($option, '0')) ? '1' : '0';
        }

        return $this->option_flag_is_enabled($value) ? '1' : '0';
    }

    /**
     * @param mixed  $value      Submitted template.
     * @param string $option     Option name.
     * @param bool   $single_line Subject fields cannot contain line breaks.
     * @return string
     */
    private function sanitize_saved_template($value, $option, $single_line) {
        if (!$this->current_operator_can_save()) {
            $current = get_option($option, '');
            return is_string($current) ? $current : '';
        }

        $text = sanitize_textarea_field(is_string($value) ? $value : '');
        if ($single_line) {
            $text = str_replace(["\r\n", "\r", "\n"], ' ', $text);
            $collapsed = preg_replace('/\s+/', ' ', $text);
            $text = is_string($collapsed) ? trim($collapsed) : trim($text);
            return $this->limit_text($text, self::SUBJECT_LIMIT);
        }

        return $this->limit_text($text, self::BODY_LIMIT);
    }

    /**
     * @param mixed $value Raw value.
     * @return string
     */
    private function plain_value($value) {
        $text = sanitize_text_field((string) $value);
        $text = str_replace(["\r", "\n"], ' ', $text);
        $text = preg_replace('/\s+/', ' ', $text);
        if (!is_string($text)) {
            return '';
        }

        return trim($text);
    }

    /**
     * @param string $text Text.
     * @param int    $max  Maximum length.
     * @return string
     */
    private function limit_text($text, $max) {
        $max = (int) $max;
        if ($max < 1) {
            return '';
        }

        if (function_exists('mb_substr')) {
            return mb_substr($text, 0, $max);
        }

        return substr($text, 0, $max);
    }

    /**
     * @return bool
     */
    private function is_cli() {
        return defined('WP_CLI') && WP_CLI;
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
