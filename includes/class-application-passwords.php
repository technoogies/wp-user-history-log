<?php

/**
 * List and revoke WordPress application passwords on the Sessions tab.
 *
 * Uses WP_Application_Passwords. This screen does not create a password,
 * change the account password, or add an on/off switch.
 */

if (!defined('ABSPATH')) {
    exit;
}

class User_History_Application_Passwords {

    const REVOKE_ACTION = 'user_history_revoke_application_password';
    const REVOKE_NONCE = 'user_history_revoke_application_password';
    const FIELD_NAME = 'application_password';

    /**
     * @var self|null
     */
    private static $instance = null;

    /**
     * @var User_History
     */
    private $plugin;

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

        add_action('wp_ajax_' . self::REVOKE_ACTION, [$this, 'ajax_revoke']);
    }

    /**
     * People who can already manage users, and who can edit this account.
     *
     * edit_user follows the who-can-edit-whom matrix when that matrix is on.
     * A person who can edit only their own nicename does not pass edit_users.
     *
     * @param int $user_id Account being viewed.
     * @return bool
     */
    public function current_operator_can_manage($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !is_user_logged_in()) {
            return false;
        }

        return current_user_can('edit_users') && current_user_can('edit_user', $user_id);
    }

    /**
     * Application passwords with the secret removed, newest first.
     *
     * @param int $user_id Account that owns the passwords.
     * @return array<int,array{uuid:string,name:string,created:int,last_used:int,last_ip:string}>
     */
    public function public_items($user_id) {
        $user_id = (int) $user_id;
        if ($user_id < 1 || !class_exists('WP_Application_Passwords')) {
            return [];
        }

        $stored = WP_Application_Passwords::get_user_application_passwords($user_id);
        if (!is_array($stored)) {
            return [];
        }

        $items = [];
        foreach ($stored as $item) {
            $public = $this->public_item($item);
            if ($public !== null) {
                $items[] = $public;
            }
        }

        usort(
            $items,
            static function ($left, $right) {
                if ($left['created'] === $right['created']) {
                    return strcmp($right['uuid'], $left['uuid']);
                }

                return ($left['created'] < $right['created']) ? 1 : -1;
            }
        );

        return $items;
    }

    /**
     * Sessions-tab inventory. Empty when this operator cannot manage the account.
     *
     * @param WP_User|mixed $user Profile user.
     * @return string
     */
    public function render_for_user($user) {
        $user_id = ($user instanceof WP_User) ? (int) $user->ID : 0;
        if (!$this->current_operator_can_manage($user_id)) {
            return '';
        }

        $items = $this->public_items($user_id);

        $output = '<div class="user-history-app-passwords" id="user-history-app-passwords">';
        $output .= '<h3>' . esc_html__('Application Passwords', 'user-history') . '</h3>';
        $output .= '<p class="description">';
        $output .= esc_html__(
            'These are the WordPress application passwords already on this account. Revoke removes that password. This screen does not create a new one, and it does not change the account password.',
            'user-history'
        );
        $output .= '</p>';
        $output .= '<table class="widefat user-history-table user-history-app-passwords-table">';
        $output .= '<thead><tr>';
        $output .= '<th class="column-name">' . esc_html__('Name', 'user-history') . '</th>';
        $output .= '<th class="column-date">' . esc_html__('Created', 'user-history') . '</th>';
        $output .= '<th class="column-used">' . esc_html__('Last Used', 'user-history') . '</th>';
        $output .= '<th class="column-ip">' . esc_html__('Last IP', 'user-history') . '</th>';
        $output .= '<th class="column-revoke">' . esc_html__('Revoke', 'user-history') . '</th>';
        $output .= '</tr></thead>';
        $output .= '<tbody id="user-history-app-passwords-rows">';

        if ($items === []) {
            $output .= '<tr><td colspan="5"><p class="user-history-empty">';
            $output .= esc_html__('No application passwords.', 'user-history');
            $output .= '</p></td></tr>';
        } else {
            foreach ($items as $item) {
                $output .= $this->render_row($user_id, $item);
            }
        }

        $output .= '</tbody></table>';
        $output .= '<p class="user-history-actions">';
        $output .= '<span id="user-history-app-passwords-message" class="user-history-lock-message" role="status"></span>';
        $output .= '</p></div>';

        return $output;
    }

    /**
     * @param int   $user_id Account that owns the password.
     * @param string $uuid   WordPress application-password UUID.
     * @return true|WP_Error
     */
    public function revoke($user_id, $uuid) {
        $user_id = (int) $user_id;
        if (!$this->current_operator_can_manage($user_id)) {
            return new WP_Error(
                'forbidden',
                __('You are not allowed to revoke application passwords for this account.', 'user-history')
            );
        }

        if (!get_userdata($user_id)) {
            return new WP_Error('invalid_user', __('Invalid user.', 'user-history'));
        }

        if (!class_exists('WP_Application_Passwords')) {
            return new WP_Error(
                'unavailable',
                __('Application passwords are not available.', 'user-history')
            );
        }

        $item = $this->find_stored_item($user_id, $uuid);
        if ($item === null) {
            return new WP_Error(
                'not_found',
                __('That application password could not be found.', 'user-history')
            );
        }

        $stored_uuid = (string) $item['uuid'];
        $name = $this->item_name($item);
        unset($item);

        $deleted = WP_Application_Passwords::delete_application_password($user_id, $stored_uuid);
        if (is_wp_error($deleted) || $deleted !== true || $this->find_stored_item($user_id, $stored_uuid) !== null) {
            return new WP_Error(
                'revoke_failed',
                __('That application password could not be revoked.', 'user-history')
            );
        }

        $this->plugin->record_change(
            $user_id,
            get_current_user_id(),
            self::FIELD_NAME,
            __('Application Password', 'user-history'),
            $name,
            __('Revoked', 'user-history'),
            'delete',
            ['action' => 'application_password_revoke']
        );

        return true;
    }

    public function ajax_revoke() {
        check_ajax_referer(self::REVOKE_NONCE, 'nonce');

        $user_id = isset($_POST['user_id']) ? (int) $_POST['user_id'] : 0;
        $uuid = isset($_POST['uuid']) ? wp_unslash($_POST['uuid']) : '';
        if (!is_string($uuid)) {
            $uuid = '';
        }

        $result = $this->revoke($user_id, $uuid);
        if (is_wp_error($result)) {
            wp_send_json_error(['message' => $result->get_error_message()]);
        }

        wp_send_json_success(
            [
                'message'   => __('Application password revoked.', 'user-history'),
                'remaining' => count($this->public_items($user_id)),
            ]
        );
    }

    /**
     * @param mixed $item Raw application-password record from WordPress.
     * @return array{uuid:string,name:string,created:int,last_used:int,last_ip:string}|null
     */
    private function public_item($item) {
        if (!is_array($item) || empty($item['uuid']) || !is_string($item['uuid'])) {
            return null;
        }

        $uuid = strtolower(trim($item['uuid']));
        if (!wp_is_uuid($uuid)) {
            return null;
        }

        $last_ip = '';
        if (isset($item['last_ip']) && is_string($item['last_ip'])) {
            $last_ip = sanitize_text_field($item['last_ip']);
        }

        return [
            'uuid'      => $uuid,
            'name'      => $this->item_name($item),
            'created'   => isset($item['created']) ? (int) $item['created'] : 0,
            'last_used' => isset($item['last_used']) ? (int) $item['last_used'] : 0,
            'last_ip'   => $last_ip,
        ];
    }

    /**
     * @param array<string,mixed> $item Stored record. The password hash is ignored.
     * @return string
     */
    private function item_name($item) {
        if (!isset($item['name']) || !is_string($item['name'])) {
            return '';
        }

        $name = sanitize_text_field($item['name']);
        if (function_exists('mb_substr')) {
            return mb_substr($name, 0, 255, 'UTF-8');
        }

        return substr($name, 0, 255);
    }

    /**
     * @param int    $user_id Account that owns the password.
     * @param string $uuid    Submitted or stored UUID.
     * @return array<string,mixed>|null Stored record, including WordPress's hash, for the revoke step only.
     */
    private function find_stored_item($user_id, $uuid) {
        $wanted = is_string($uuid) ? strtolower(trim($uuid)) : '';
        if ($wanted === '' || !wp_is_uuid($wanted) || !class_exists('WP_Application_Passwords')) {
            return null;
        }

        $stored = WP_Application_Passwords::get_user_application_passwords((int) $user_id);
        if (!is_array($stored)) {
            return null;
        }

        foreach ($stored as $item) {
            if (!is_array($item) || empty($item['uuid']) || !is_string($item['uuid'])) {
                continue;
            }

            $candidate = strtolower(trim($item['uuid']));
            if (!wp_is_uuid($candidate) || strlen($candidate) !== strlen($wanted)) {
                continue;
            }

            if (hash_equals($candidate, $wanted)) {
                return $item;
            }
        }

        return null;
    }

    /**
     * @param int                                                                 $user_id Account that owns the password.
     * @param array{uuid:string,name:string,created:int,last_used:int,last_ip:string} $item    Public record.
     * @return string
     */
    private function render_row($user_id, $item) {
        $output = '<tr class="user-history-app-password">';
        $output .= '<td class="column-name">';
        $output .= $item['name'] !== '' ? esc_html($item['name']) : '&mdash;';
        $output .= '</td>';
        $output .= '<td class="column-date">' . $this->format_timestamp($item['created']) . '</td>';
        $output .= '<td class="column-used">' . $this->format_timestamp($item['last_used']) . '</td>';
        $output .= '<td class="column-ip">';
        $output .= $item['last_ip'] !== '' ? esc_html($item['last_ip']) : '&mdash;';
        $output .= '</td>';
        $output .= '<td class="column-revoke">';
        $output .= '<button type="button" class="button button-link-delete user-history-revoke-app-password"';
        $output .= ' data-user-id="' . esc_attr((string) (int) $user_id) . '"';
        $output .= ' data-uuid="' . esc_attr($item['uuid']) . '">';
        $output .= esc_html__('Revoke', 'user-history');
        $output .= '</button></td></tr>';

        return $output;
    }

    /**
     * @param int $timestamp Unix time, or 0 when WordPress has no time.
     * @return string
     */
    private function format_timestamp($timestamp) {
        $timestamp = (int) $timestamp;
        if ($timestamp < 1) {
            return '&mdash;';
        }

        return esc_html(
            date_i18n(
                get_option('date_format') . ' ' . get_option('time_format'),
                $timestamp
            )
        );
    }
}
