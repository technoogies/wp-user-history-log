<?php

/**
 * Read-only inactive-user report.
 *
 * Uses the last-login stamp from User History → Users. It does not record
 * logins, send email, lock accounts, or store a site-wide on/off switch.
 */

if (!defined('ABSPATH')) {
    exit;
}

class User_History_Inactive_Users {

    const MENU_SLUG = 'user-history-inactive';
    const DEFAULT_DAYS = 90;
    const MIN_DAYS = 1;
    const MAX_DAYS = 3650;

    /**
     * @var self|null
     */
    private static $instance = null;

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
    }

    /**
     * People who can open User History and list users.
     *
     * @return bool
     */
    public function current_operator_can_view() {
        if (!is_user_logged_in()) {
            return false;
        }

        return current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)
            && current_user_can('list_users');
    }

    /**
     * Days from the report form. A missing or unreadable value stays at the default.
     *
     * @return int
     */
    public function requested_days() {
        if (!isset($_GET['days'])) {
            return self::DEFAULT_DAYS;
        }

        return $this->sanitize_days(wp_unslash($_GET['days']));
    }

    /**
     * Keep the day count inside 1–3650. This is a view filter, not a saved setting.
     *
     * @param mixed $raw Requested days.
     * @return int
     */
    public function sanitize_days($raw) {
        if (is_array($raw) || is_object($raw)) {
            return self::DEFAULT_DAYS;
        }

        $raw = trim((string) $raw);
        if ($raw === '' || !preg_match('/^-?\d+$/', $raw)) {
            return self::DEFAULT_DAYS;
        }

        $days = (int) $raw;
        if ($days < self::MIN_DAYS) {
            return self::MIN_DAYS;
        }

        if ($days > self::MAX_DAYS) {
            return self::MAX_DAYS;
        }

        return $days;
    }

    /**
     * Accounts on this site with no last-login stamp, or a stamp at least $days old.
     *
     * @param int|null $days Day threshold. Null reads the current request.
     * @param int|null $now  Unix time used for the cutoff. Null uses the current time.
     * @return array{days:int,now:int,rows:array<int,array<string,mixed>>}
     */
    public function report($days = null, $now = null) {
        if (null === $days) {
            $days = $this->requested_days();
        } else {
            $days = $this->sanitize_days($days);
        }

        $now = null === $now ? time() : (int) $now;
        if ($now < 0) {
            $now = 0;
        }

        $rows = User_History_User_Directory::get_instance()->query_site_users();

        return [
            'days' => $days,
            'now'  => $now,
            'rows' => $this->filter_inactive_rows($rows, $days, $now),
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $rows User rows from query_site_users().
     * @param int                            $days Day threshold.
     * @param int                            $now  Unix time.
     * @return array<int,array<string,mixed>>
     */
    public function filter_inactive_rows(array $rows, $days, $now) {
        $days = (int) $days;
        $now = (int) $now;
        $cutoff = $now - ($days * DAY_IN_SECONDS);
        $inactive = [];

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }

            $last_login = isset($row['last_login']) ? (int) $row['last_login'] : 0;
            if ($last_login > 0 && $last_login > $cutoff) {
                continue;
            }

            $row['days_idle'] = $last_login > 0 ? (int) floor(($now - $last_login) / DAY_IN_SECONDS) : 0;
            $inactive[] = $row;
        }

        usort(
            $inactive,
            static function ($left, $right) {
                $left_login = isset($left['last_login']) ? (int) $left['last_login'] : 0;
                $right_login = isset($right['last_login']) ? (int) $right['last_login'] : 0;
                $left_never = $left_login < 1;
                $right_never = $right_login < 1;

                if ($left_never !== $right_never) {
                    return $left_never ? -1 : 1;
                }

                if ($left_login !== $right_login) {
                    return ($left_login < $right_login) ? -1 : 1;
                }

                $left_name = isset($left['username']) ? (string) $left['username'] : '';
                $right_name = isset($right['username']) ? (string) $right['username'] : '';

                return strcasecmp($left_name, $right_name);
            }
        );

        return $inactive;
    }

    /**
     * Read-only report. The day count only changes this list.
     */
    public function render_page() {
        if (!$this->current_operator_can_view()) {
            wp_die(
                esc_html__('You are not allowed to view inactive users.', 'user-history'),
                '',
                ['response' => 403]
            );
        }

        $days = $this->requested_days();
        $report = $this->report($days);
        $directory = User_History_User_Directory::get_instance();
        $count = count($report['rows']);
        ?>
        <div class="wrap user-history-inactive">
            <h1><?php esc_html_e('Inactive users', 'user-history'); ?></h1>
            <p><?php esc_html_e('This page only looks. It does not change sign-in, lock, email, or disable any account. There is no on/off switch.', 'user-history'); ?></p>
            <p>
                <?php esc_html_e('It lists accounts on this site whose last login is at least this many days ago, and accounts with no last-login time. Last login is the same stamp as the Users column. A successful login saves that time even when login recording is off. Never means there is no stamp yet.', 'user-history'); ?>
            </p>
            <p class="description">
                <?php esc_html_e('People who can manage users open this report. You need manage_user_history and list_users.', 'user-history'); ?>
            </p>

            <form method="get" action="<?php echo esc_url(admin_url('admin.php')); ?>">
                <input type="hidden" name="page" value="<?php echo esc_attr(self::MENU_SLUG); ?>" />
                <label for="user-history-inactive-days">
                    <?php esc_html_e('Show accounts inactive for at least', 'user-history'); ?>
                </label>
                <input
                    type="number"
                    id="user-history-inactive-days"
                    name="days"
                    min="<?php echo esc_attr((string) self::MIN_DAYS); ?>"
                    max="<?php echo esc_attr((string) self::MAX_DAYS); ?>"
                    value="<?php echo esc_attr((string) $days); ?>"
                />
                <?php esc_html_e('days', 'user-history'); ?>
                <button type="submit" class="button"><?php esc_html_e('Show', 'user-history'); ?></button>
            </form>

            <p>
                <?php
                echo esc_html(
                    sprintf(
                        _n(
                            '%1$s account has not signed in for %2$s days, or has no last-login time.',
                            '%1$s accounts have not signed in for %2$s days, or have no last-login time.',
                            $count,
                            'user-history'
                        ),
                        number_format_i18n($count),
                        number_format_i18n($days)
                    )
                );
                ?>
            </p>

            <?php $this->render_rows($report['rows'], $directory); ?>
        </div>
        <?php
    }

    /**
     * Site-timezone date for the Registered column.
     *
     * @param string $registered user_registered, stored in GMT.
     * @return string
     */
    public function format_registered_for_display($registered) {
        $registered = trim((string) $registered);
        if ($registered === '' || $registered === '0000-00-00 00:00:00') {
            return '';
        }

        $timestamp = strtotime($registered . ' GMT');
        if (!$timestamp) {
            return $registered;
        }

        $format = trim((string) get_option('date_format'));
        if ($format === '') {
            $format = 'Y-m-d';
        }

        return wp_date($format, $timestamp);
    }

    /**
     * @param array<int,array<string,mixed>> $rows      Inactive rows.
     * @param User_History_User_Directory    $directory Last-login display helper.
     */
    private function render_rows(array $rows, $directory) {
        if ($rows === []) {
            echo '<p>' . esc_html__('None.', 'user-history') . '</p>';
            return;
        }

        echo '<table class="widefat striped"><thead><tr>';
        echo '<th>' . esc_html__('ID', 'user-history') . '</th>';
        echo '<th>' . esc_html__('Username', 'user-history') . '</th>';
        echo '<th>' . esc_html__('Email', 'user-history') . '</th>';
        echo '<th>' . esc_html__('Display name', 'user-history') . '</th>';
        echo '<th>' . esc_html__('Roles', 'user-history') . '</th>';
        echo '<th>' . esc_html__('Registered', 'user-history') . '</th>';
        echo '<th>' . esc_html__('Last login', 'user-history') . '</th>';
        echo '<th>' . esc_html__('Days since last login', 'user-history') . '</th>';
        echo '</tr></thead><tbody>';

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $this->render_user_row($row, $directory);
        }

        echo '</tbody></table>';
    }

    /**
     * @param array<string,mixed>         $user_row  Inactive user row.
     * @param User_History_User_Directory $directory Last-login display helper.
     */
    private function render_user_row(array $user_row, $directory) {
        $user_id = isset($user_row['id']) ? (int) $user_row['id'] : 0;
        $username = isset($user_row['username']) ? (string) $user_row['username'] : '';
        $email = isset($user_row['email']) ? (string) $user_row['email'] : '';
        $display_name = isset($user_row['display_name']) ? (string) $user_row['display_name'] : '';
        $roles = isset($user_row['roles']) ? (string) $user_row['roles'] : '';
        $registered = isset($user_row['registered']) ? (string) $user_row['registered'] : '';
        $last_login = isset($user_row['last_login']) ? (int) $user_row['last_login'] : 0;
        $days_idle = isset($user_row['days_idle']) ? (int) $user_row['days_idle'] : 0;
        $edit_link = ($user_id > 0 && current_user_can('edit_user', $user_id)) ? get_edit_user_link($user_id) : '';
        $idle_label = $last_login > 0 ? number_format_i18n($days_idle) : __('Never', 'user-history');

        echo '<tr>';
        echo '<td>' . esc_html((string) $user_id) . '</td>';
        echo '<td>';
        if (is_string($edit_link) && $edit_link !== '') {
            echo '<a href="' . esc_url($edit_link) . '">' . esc_html($username) . '</a>';
        } else {
            echo esc_html($username);
        }
        echo '</td>';
        echo '<td>' . esc_html($email) . '</td>';
        echo '<td>' . esc_html($display_name) . '</td>';
        echo '<td>' . esc_html($roles) . '</td>';
        echo '<td>' . esc_html($this->format_registered_for_display($registered)) . '</td>';
        echo '<td>' . esc_html($directory->format_last_login_for_display($last_login)) . '</td>';
        echo '<td>' . esc_html($idle_label) . '</td>';
        echo '</tr>';
    }
}
