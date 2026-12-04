<?php

final class LoginLockoutTest extends WP_UnitTestCase
{
    private User_History_Lock $lock;

    private User_History_Login_Lockout $lockout;

    protected function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->markTestSkipped('Single-site compatibility test.');
        }

        $plugin = User_History::get_instance();
        $plugin->activate();
        $this->lock = User_History_Lock::get_instance($plugin);
        $this->lockout = User_History_Login_Lockout::get_instance($plugin);
        $this->resetLockout();
    }

    protected function tearDown(): void
    {
        $this->resetLockout();
        remove_all_filters('user_history_login_lockout_enabled');
        $_POST = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_lockout_is_off_and_failed_logins_do_not_change_sign_in(): void
    {
        $user_id = self::factory()->user->create(['role' => 'subscriber']);
        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);

        $this->assertFalse($this->lockout->is_enabled());
        $this->assertSame('0', (string) get_option(User_History_Login_Lockout::OPTION_ENABLED, '0'));
        $this->assertSame(5, $this->lockout->attempt_limit());
        $this->assertSame(15, $this->lockout->window_minutes());
        $this->assertSame(0, (int) get_option('user_history_retention_days', 0));
        $this->assertFalse(User_History_Login_Tracker::get_instance()->is_enabled());
        $this->assertFalse(User_History_Password_Policy::get_instance()->force_reset_is_enabled());
        $this->assertSame(0, User_History_Password_Policy::get_instance()->get_password_max_age_days());
        $this->assertNotFalse(has_action('wp_login_failed', [$this->lockout, 'on_failed_login']));

        $secret = 'lockout-secret-must-not-be-stored';
        for ($attempt = 0; $attempt < 6; $attempt++) {
            $this->lockout->on_failed_login(
                $user->user_login,
                new WP_Error('incorrect_password', $secret)
            );
        }

        $this->assertFalse($this->lock->is_user_locked($user_id));
        $this->assertSame('', get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));
        $this->assertSame([], $this->rows($user_id, 'lock'));
        $this->assertSame([], $this->rows($user_id, 'login_failed'));
        $this->assertStringNotContainsString($secret, wp_json_encode(get_user_meta($user_id)));
    }

    public function test_existing_account_locks_after_configured_failures_and_unknown_names_do_not(): void
    {
        $this->enableLockout(3, 15);
        $user_id = self::factory()->user->create(
            [
                'role'       => 'subscriber',
                'user_email' => 'lockout.subscriber@example.com',
            ]
        );
        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);

        $sessions = WP_Session_Tokens::get_instance($user_id);
        $sessions->create(time() + DAY_IN_SECONDS);
        $this->assertNotSame([], $sessions->get_all());

        $secret = 'still-not-stored';
        $this->lockout->on_failed_login($user->user_login, new WP_Error('incorrect_password', $secret));
        $this->lockout->on_failed_login($user->user_email, new WP_Error('incorrect_password', $secret));

        $this->assertFalse($this->lock->is_user_locked($user_id));
        $stored = get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true);
        $this->assertIsArray($stored);
        $this->assertCount(2, $stored);
        foreach ($stored as $stamp) {
            $this->assertIsInt($stamp);
        }
        $this->assertStringNotContainsString($secret, (string) wp_json_encode($stored));
        $this->assertStringNotContainsString($user->user_pass, (string) wp_json_encode($stored));
        $this->assertNotSame([], $sessions->get_all());

        $this->lockout->on_failed_login('missing-lockout-user', new WP_Error('incorrect_password', $secret));
        $this->assertFalse($this->lock->is_user_locked($user_id));
        $this->assertCount(2, get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));

        $this->lockout->on_failed_login($user->user_email, new WP_Error('incorrect_password', $secret));

        $this->assertTrue($this->lock->is_user_locked($user_id));
        $this->assertSame([], $sessions->get_all());
        $this->assertSame('', get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));
        $this->assertSame([], $this->rows($user_id, 'login_failed'));

        $locks = $this->rows($user_id, 'lock');
        $this->assertCount(1, $locks);
        $this->assertSame('account_locked', $locks[0]['field_name']);
        $this->assertSame('Locked after failed logins', $locks[0]['new_value']);
        $this->assertSame('0', (string) $locks[0]['changed_by']);
        $this->assertStringNotContainsString($secret, (string) $locks[0]['new_value']);

        $blocked = $this->lock->block_locked_user_auth($user, $user->user_login, $secret);
        $this->assertInstanceOf(WP_Error::class, $blocked);
        $this->assertSame('user_locked', $blocked->get_error_code());

        $error = new WP_Error();
        $this->lock->block_locked_user_app_password($error, $user);
        $this->assertSame('user_locked', $error->get_error_code());

        $this->lockout->on_failed_login($user->user_login, new WP_Error('incorrect_password', $secret));
        $this->assertCount(1, $this->rows($user_id, 'lock'));
    }

    public function test_success_unlock_and_old_failures_reset_the_count(): void
    {
        $this->enableLockout(3, 15);
        $user_id = self::factory()->user->create(['role' => 'author']);
        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);

        $this->failLogin($user);
        $this->failLogin($user);
        $this->lockout->on_login($user->user_login, $user);
        $this->assertSame('', get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));

        $this->failLogin($user);
        $this->failLogin($user);
        $this->assertFalse($this->lock->is_user_locked($user_id));

        update_user_meta(
            $user_id,
            User_History_Login_Lockout::META_FAILURES,
            [time() - (2 * HOUR_IN_SECONDS)]
        );
        $this->enableLockout(2, 15);
        $this->failLogin($user);
        $this->assertFalse($this->lock->is_user_locked($user_id));
        $recent = get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true);
        $this->assertCount(1, $recent);
        $this->assertGreaterThan(time() - MINUTE_IN_SECONDS, $recent[0]);

        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $this->failLogin($user);
        $this->assertTrue($this->lock->is_user_locked($user_id));

        update_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, [time()]);
        wp_set_current_user($administrator);
        $this->assertTrue($this->lock->unlock_user($user_id));
        $this->assertFalse($this->lock->is_user_locked($user_id));
        $this->assertSame('', get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));
    }

    public function test_password_reset_errors_do_not_count_and_erasure_keeps_the_lock(): void
    {
        $this->enableLockout(1, 15);
        $user_id = self::factory()->user->create(
            [
                'role'       => 'subscriber',
                'user_email' => 'lockout.erase@example.com',
            ]
        );
        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);

        $this->lockout->on_failed_login(
            $user->user_login,
            new WP_Error('password_reset_required', 'Use Lost your password.')
        );
        $this->lockout->on_failed_login(
            $user->user_login,
            new WP_Error('empty_username', 'Empty')
        );
        $this->assertFalse($this->lock->is_user_locked($user_id));
        $this->assertSame('', get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));

        update_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, [time()]);
        $erased = $this->lockout->erase_personal_data($user->user_email);
        $this->assertTrue($erased['items_removed']);
        $this->assertFalse($erased['items_retained']);
        $this->assertSame('', get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));
        $this->assertFalse($this->lock->is_user_locked($user_id));

        $this->failLogin($user);
        $this->assertTrue($this->lock->is_user_locked($user_id));
        $locks = $this->rows($user_id, 'lock');
        update_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, [time()]);
        $erased_again = $this->lockout->erase_personal_data($user->user_email);
        $this->assertTrue($erased_again['items_removed']);
        $this->assertTrue($this->lock->is_user_locked($user_id));
        $this->assertSame('1', get_user_meta($user_id, User_History_Lock::META_KEY, true));
        $this->assertSame($locks, $this->rows($user_id, 'lock'));
        $this->assertSame('', get_user_meta($user_id, User_History_Login_Lockout::META_FAILURES, true));
    }

    public function test_settings_reject_a_zero_limit_and_require_both_capabilities(): void
    {
        $editor = self::factory()->user->create(['role' => 'editor']);
        $editor_user = get_userdata($editor);
        $this->assertInstanceOf(WP_User::class, $editor_user);
        $editor_user->add_cap(User_History::CLEAR_HISTORY_CAPABILITY);
        wp_set_current_user($editor);

        $this->assertFalse($this->lockout->current_operator_can_save());
        $this->assertSame('0', $this->lockout->sanitize_enabled('1'));
        $this->assertSame(5, $this->lockout->sanitize_attempts(1));
        $this->assertSame(15, $this->lockout->sanitize_minutes(1));

        $administrator = self::factory()->user->create(['role' => 'administrator']);
        wp_set_current_user($administrator);
        $this->assertTrue($this->lockout->current_operator_can_save());
        $this->assertSame('1', $this->lockout->sanitize_enabled('yes'));
        $this->assertSame('0', $this->lockout->sanitize_enabled('0'));
        $this->assertSame(5, $this->lockout->sanitize_attempts(0));
        $this->assertSame(5, $this->lockout->sanitize_attempts(100));
        $this->assertSame(3, $this->lockout->sanitize_attempts(3));
        $this->assertSame(15, $this->lockout->sanitize_minutes(0));
        $this->assertSame(15, $this->lockout->sanitize_minutes(5000));
        $this->assertSame(30, $this->lockout->sanitize_minutes(30));

        $this->lock->register_lock_settings();
        $this->lockout->register_settings();
        if (!function_exists('settings_fields')) {
            require_once ABSPATH . 'wp-admin/includes/template.php';
        }

        ob_start();
        $this->lock->render_settings_page();
        $html = ob_get_clean();

        $this->assertStringContainsString('Login lockout', $html);
        $this->assertStringContainsString('Off until you check this', $html);
        $this->assertStringContainsString('name="user_history_login_lockout_attempts"', $html);
        $this->assertStringContainsString('value="5"', $html);
        $this->assertStringContainsString('value="15"', $html);
        $this->assertDoesNotMatchRegularExpression(
            '/name="user_history_login_lockout_enabled" value="1"[^>]*checked=/',
            $html
        );
    }

    private function enableLockout(int $attempts, int $minutes): void
    {
        update_option(User_History_Login_Lockout::OPTION_ENABLED, '1');
        update_option(User_History_Login_Lockout::OPTION_ATTEMPTS, $attempts);
        update_option(User_History_Login_Lockout::OPTION_MINUTES, $minutes);
    }

    private function failLogin(WP_User $user): void
    {
        $this->lockout->on_failed_login(
            $user->user_login,
            new WP_Error('incorrect_password', 'The password is not stored.')
        );
    }

    private function resetLockout(): void
    {
        delete_option(User_History_Login_Lockout::OPTION_ENABLED);
        delete_option(User_History_Login_Lockout::OPTION_ATTEMPTS);
        delete_option(User_History_Login_Lockout::OPTION_MINUTES);
    }

    /**
     * @return array<int,array<string,string>>
     */
    private function rows(int $user_id, string $change_type): array
    {
        global $wpdb;

        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT field_name, change_type, new_value, changed_by FROM ' . $wpdb->prefix . User_History::TABLE_NAME . ' WHERE user_id = %d AND change_type = %s ORDER BY id ASC',
                $user_id,
                $change_type
            ),
            ARRAY_A
        );

        return is_array($rows) ? $rows : [];
    }
}
