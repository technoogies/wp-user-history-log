<?php

final class PasswordPolicyTest extends WP_Ajax_UnitTestCase
{
    private User_History_Password_Policy $policy;

    protected function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->markTestSkipped('Single-site compatibility test.');
        }

        User_History::get_instance()->activate();
        $this->policy = User_History_Password_Policy::get_instance();
        $this->resetPolicyOptions();
    }

    protected function tearDown(): void
    {
        $this->resetPolicyOptions();
        $_POST = [];
        $_GET = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_update_does_not_change_sign_in_until_an_admin_turns_a_control_on(): void
    {
        $subject = $this->createSubject();
        update_user_meta($subject, User_History_Password_Policy::META_FORCE, '1');
        update_user_meta(
            $subject,
            User_History_Password_Policy::META_CHANGED_AT,
            (string) (time() - (400 * DAY_IN_SECONDS))
        );

        $this->assertFalse($this->policy->force_reset_is_enabled());
        $this->assertSame(0, $this->policy->get_password_max_age_days());
        $this->assertFalse($this->policy->user_must_reset_password($subject));
        $this->assertSame($subject, $this->policy->block_reset_required_session($subject));

        $user = get_userdata($subject);
        $authenticated = wp_authenticate($user->user_login, 'subject-known-password');
        $this->assertInstanceOf(WP_User::class, $authenticated);

        $columns = $this->policy->add_password_column(['role' => 'Role']);
        $this->assertArrayNotHasKey('user_history_password', $columns);
        $this->assertSame([], $this->policy->add_row_action([], $user));
        $this->assertSame(0, (int) get_option('user_history_retention_days', 0));
    }

    public function test_required_reset_blocks_sign_in_sessions_and_application_passwords_without_storing_the_password(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        wp_set_current_user($administrator);
        update_option(User_History_Password_Policy::OPTION_FORCE_ENABLED, '1');

        $tokens = WP_Session_Tokens::get_instance($subject);
        $tokens->create(time() + HOUR_IN_SECONDS);
        $this->assertNotEmpty($tokens->get_all());

        $result = $this->policy->require_password_reset($subject);

        $this->assertTrue($result);
        $this->assertTrue($this->policy->is_reset_required($subject));
        $this->assertSame([], $tokens->get_all());
        $this->assertFalse($this->policy->block_reset_required_session($subject));

        $user = get_userdata($subject);
        $wrong = wp_authenticate($user->user_login, 'not-the-password');
        $this->assertInstanceOf(WP_Error::class, $wrong);
        $this->assertNotSame('password_reset_required', $wrong->get_error_code());

        $blocked = wp_authenticate($user->user_login, 'subject-known-password');
        $this->assertInstanceOf(WP_Error::class, $blocked);
        $this->assertSame('password_reset_required', $blocked->get_error_code());
        $this->assertStringContainsString('Lost your password', $blocked->get_error_message());

        $error = new WP_Error();
        $this->policy->block_reset_required_app_password($error, $user);
        $this->assertSame('password_reset_required', $error->get_error_code());

        $this->assertHistoryHasNoSecret($subject, 'subject-known-password');
        $rows = $this->historyRows($subject);
        $this->assertSame('force_password_reset', $rows[count($rows) - 1]['change_type']);
        $this->assertSame('', $rows[count($rows) - 1]['search_tokens']);
    }

    public function test_lost_password_still_clears_the_requirement_and_stores_no_password(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        wp_set_current_user($administrator);
        update_option(User_History_Password_Policy::OPTION_FORCE_ENABLED, '1');
        $this->policy->require_password_reset($subject);

        $user = get_userdata($subject);
        $retrieved = retrieve_password($user->user_login);
        if (is_wp_error($retrieved)) {
            $this->assertNotSame('password_reset_required', $retrieved->get_error_code());
        } else {
            $this->assertTrue($retrieved);
        }

        $secret = 'UHLPOLICYSECRET88';
        reset_password(get_userdata($subject), $secret);

        $this->assertFalse($this->policy->is_reset_required($subject));
        $this->assertGreaterThan(time() - 120, (int) get_user_meta($subject, User_History_Password_Policy::META_CHANGED_AT, true));

        $authenticated = wp_authenticate($user->user_login, $secret);
        $this->assertInstanceOf(WP_User::class, $authenticated);
        $this->assertHistoryHasNoSecret($subject, $secret);
        $this->assertMetaHasNoSecret($subject, $secret);

        $completed = $this->historyRows($subject);
        $types = array_column($completed, 'change_type');
        $this->assertContains('password_reset_completed', $types);
    }

    public function test_profile_password_change_still_logs_an_empty_password_event(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        wp_set_current_user($administrator);
        $secret = 'Temporary-Test-Password-42!';

        $result = wp_update_user(
            [
                'ID'        => $subject,
                'user_pass' => $secret,
            ]
        );

        $this->assertSame($subject, $result);
        $this->assertHistoryHasNoSecret($subject, $secret);

        $entry = $this->latestFieldRow($subject, 'user_pass');
        $this->assertNotNull($entry);
        $this->assertSame('', $entry['old_value']);
        $this->assertSame('', $entry['new_value']);
    }

    public function test_operator_cannot_require_a_reset_for_themselves_or_when_the_switch_is_off(): void
    {
        $administrator = self::factory()->user->create(
            [
                'role'      => 'administrator',
                'user_pass' => 'admin-known-password',
            ]
        );
        $subject = $this->createSubject();
        wp_set_current_user($administrator);

        $off = $this->policy->require_password_reset($subject);
        $this->assertInstanceOf(WP_Error::class, $off);
        $this->assertSame('password_policy_off', $off->get_error_code());
        $this->assertFalse($this->policy->is_reset_required($subject));

        update_option(User_History_Password_Policy::OPTION_FORCE_ENABLED, '1');
        $self = $this->policy->require_password_reset($administrator);
        $this->assertInstanceOf(WP_Error::class, $self);
        $this->assertSame('self_reset', $self->get_error_code());
        $this->assertFalse($this->policy->is_reset_required($administrator));
    }

    public function test_editor_without_edit_user_cannot_require_a_reset_via_ajax(): void
    {
        $editor = self::factory()->user->create(['role' => 'editor']);
        $editor_user = get_userdata($editor);
        $editor_user->add_cap('edit_users');
        $subject = $this->createSubject();
        update_option(User_History_Password_Policy::OPTION_FORCE_ENABLED, '1');

        $deny = static function ($caps, $cap, $user_id, $args) use ($subject) {
            if ($cap === 'edit_user' && isset($args[0]) && (int) $args[0] === $subject) {
                return ['do_not_allow'];
            }

            return $caps;
        };
        add_filter('map_meta_cap', $deny, 10, 4);

        wp_set_current_user($editor);
        $this->assertFalse($this->policy->current_operator_can_require_reset($subject));
        $response = $this->toggleReset($subject, 'require');
        remove_filter('map_meta_cap', $deny, 10);

        $this->assertFalse($response['success']);
        $this->assertFalse($this->policy->is_reset_required($subject));
    }

    public function test_bulk_require_skips_users_the_operator_cannot_edit(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        $blocked = $this->createSubject();
        wp_set_current_user($administrator);
        update_option(User_History_Password_Policy::OPTION_FORCE_ENABLED, '1');

        $deny = static function ($caps, $cap, $user_id, $args) use ($blocked) {
            if ($cap === 'edit_user' && isset($args[0]) && (int) $args[0] === $blocked) {
                return ['do_not_allow'];
            }

            return $caps;
        };
        add_filter('map_meta_cap', $deny, 10, 4);

        $redirect = $this->policy->handle_bulk_actions(
            admin_url('users.php'),
            'user_history_require_password_reset_users',
            [$subject, $blocked]
        );
        remove_filter('map_meta_cap', $deny, 10);

        $this->assertTrue($this->policy->is_reset_required($subject));
        $this->assertFalse($this->policy->is_reset_required($blocked));
        $this->assertStringContainsString('user_history_password_count=1', $redirect);
    }

    public function test_password_age_uses_a_saved_date_and_does_not_expire_a_missing_date_today(): void
    {
        $subject = $this->createSubject();
        update_option(User_History_Password_Policy::OPTION_MAX_AGE_DAYS, 30);

        delete_user_meta($subject, User_History_Password_Policy::META_CHANGED_AT);
        $this->assertFalse($this->policy->password_is_expired($subject));

        update_option(User_History_Password_Policy::OPTION_AGE_STARTED, (string) time());
        $this->assertFalse($this->policy->password_is_expired($subject));

        update_option(
            User_History_Password_Policy::OPTION_AGE_STARTED,
            (string) (time() - (40 * DAY_IN_SECONDS))
        );
        $this->assertTrue($this->policy->password_is_expired($subject));

        update_user_meta(
            $subject,
            User_History_Password_Policy::META_CHANGED_AT,
            (string) (time() - (30 * DAY_IN_SECONDS) + 120)
        );
        $this->assertFalse($this->policy->password_is_expired($subject));

        update_user_meta(
            $subject,
            User_History_Password_Policy::META_CHANGED_AT,
            (string) (time() - (30 * DAY_IN_SECONDS))
        );
        $this->assertTrue($this->policy->password_is_expired($subject));
        $this->assertFalse($this->policy->block_reset_required_session($subject));

        $user = get_userdata($subject);
        $blocked = wp_authenticate($user->user_login, 'subject-known-password');
        $this->assertInstanceOf(WP_Error::class, $blocked);
        $this->assertSame('password_reset_required', $blocked->get_error_code());
    }

    public function test_turning_password_age_on_refreshes_only_the_operator_when_they_would_be_expired(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        $old = (string) (time() - (40 * DAY_IN_SECONDS));
        update_user_meta($administrator, User_History_Password_Policy::META_CHANGED_AT, $old);
        update_user_meta($subject, User_History_Password_Policy::META_CHANGED_AT, $old);
        wp_set_current_user($administrator);

        $saved = $this->policy->sanitize_max_age_days(10);

        $this->assertSame(10, $saved);
        $this->assertGreaterThan(time() - 120, (int) get_option(User_History_Password_Policy::OPTION_AGE_STARTED, 0));
        $this->assertGreaterThan(
            time() - 120,
            (int) get_user_meta($administrator, User_History_Password_Policy::META_CHANGED_AT, true)
        );
        $this->assertSame($old, (string) get_user_meta($subject, User_History_Password_Policy::META_CHANGED_AT, true));
        update_option(User_History_Password_Policy::OPTION_MAX_AGE_DAYS, 10);
        $this->assertFalse($this->policy->password_is_expired($administrator));
        $this->assertTrue($this->policy->password_is_expired($subject));
        $epoch = (string) get_option(User_History_Password_Policy::OPTION_AGE_STARTED);
        $this->assertSame(20, $this->policy->sanitize_max_age_days(20));
        $this->assertSame($epoch, (string) get_option(User_History_Password_Policy::OPTION_AGE_STARTED));
    }

    public function test_new_accounts_get_a_password_date_and_are_not_expired_immediately(): void
    {
        update_option(User_History_Password_Policy::OPTION_MAX_AGE_DAYS, 30);
        update_option(
            User_History_Password_Policy::OPTION_AGE_STARTED,
            (string) (time() - (100 * DAY_IN_SECONDS))
        );

        $subject = $this->createSubject();

        $this->assertGreaterThan(time() - 120, (int) get_user_meta($subject, User_History_Password_Policy::META_CHANGED_AT, true));
        $this->assertFalse($this->policy->password_is_expired($subject));

        $types = array_column($this->historyRows($subject), 'change_type');
        $this->assertNotContains('password_reset_completed', $types);
        $this->assertHistoryHasNoSecret($subject, 'subject-known-password');
    }

    public function test_users_screen_stays_quiet_until_a_control_is_on_and_then_shows_reset_required(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        wp_set_current_user($administrator);

        $this->assertArrayNotHasKey('user_history_password_reset', $this->policy->add_reset_required_view([]));
        $this->assertSame(
            ['role' => 'Role'],
            $this->policy->add_password_column(['role' => 'Role'])
        );

        update_option(User_History_Password_Policy::OPTION_FORCE_ENABLED, '1');
        $this->policy->require_password_reset($subject);

        $columns = $this->policy->add_password_column(['role' => 'Role']);
        $this->assertSame('Password', $columns['user_history_password']);
        $this->assertStringContainsString(
            'Reset required',
            wp_strip_all_tags($this->policy->render_password_column('', 'user_history_password', $subject))
        );

        $actions = $this->policy->add_row_action([], get_userdata($subject));
        $this->assertArrayHasKey('user_history_cancel_reset', $actions);
        $self_actions = $this->policy->add_row_action([], get_userdata($administrator));
        $this->assertArrayNotHasKey('user_history_require_reset', $self_actions);

        $views = $this->policy->add_reset_required_view([]);
        $this->assertStringContainsString('Reset required', $views['user_history_password_reset']);
        $this->assertStringContainsString('(1)', $views['user_history_password_reset']);

        ob_start();
        $this->policy->render_profile_control(get_userdata($subject));
        $html = ob_get_clean();
        $this->assertStringContainsString('user-history-toggle-password-reset', $html);
        $this->assertStringNotContainsString('subject-known-password', $html);
    }

    public function test_export_includes_the_date_and_not_a_password_and_erasure_is_not_registered_here(): void
    {
        $subject = $this->createSubject();
        $user = get_userdata($subject);
        update_user_meta($subject, User_History_Password_Policy::META_FORCE, '1');

        $export = $this->policy->export_personal_data($user->user_email);
        $encoded = wp_json_encode($export);

        $this->assertStringContainsString('Password last changed', $encoded);
        $this->assertStringContainsString('Yes', $encoded);
        $this->assertStringNotContainsString('subject-known-password', $encoded);
        $this->assertStringNotContainsString('wp_privacy_personal_data_erasers', file_get_contents(dirname(__DIR__, 2) . '/includes/class-password-policy.php'));
    }

    public function test_zero_days_turns_age_enforcement_back_off(): void
    {
        $subject = $this->createSubject();
        update_option(User_History_Password_Policy::OPTION_MAX_AGE_DAYS, 1);
        update_user_meta(
            $subject,
            User_History_Password_Policy::META_CHANGED_AT,
            (string) (time() - (3 * DAY_IN_SECONDS))
        );
        $this->assertTrue($this->policy->password_is_expired($subject));

        update_option(User_History_Password_Policy::OPTION_MAX_AGE_DAYS, 0);
        $this->assertFalse($this->policy->password_is_expired($subject));
        $this->assertSame($subject, $this->policy->block_reset_required_session($subject));
    }

    /**
     * @return array{0:int,1:int}
     */
    private function createAdministratorAndSubject(): array
    {
        $administrator = self::factory()->user->create(
            [
                'role'      => 'administrator',
                'user_pass' => 'admin-known-password',
            ]
        );

        return [$administrator, $this->createSubject()];
    }

    private function createSubject(): int
    {
        return (int) self::factory()->user->create(
            [
                'role'      => 'subscriber',
                'user_pass' => 'subject-known-password',
            ]
        );
    }

    private function toggleReset($user_id, $action): array
    {
        $_POST = [
            'action'       => 'user_history_toggle_password_reset',
            'nonce'        => wp_create_nonce('user_history_password_reset'),
            'user_id'      => (int) $user_id,
            'reset_action' => $action,
        ];

        try {
            $this->_handleAjax('user_history_toggle_password_reset');
        } catch (WPAjaxDieContinueException $exception) {
            unset($exception);
        }

        $response = json_decode($this->_last_response, true);
        $this->assertIsArray($response);

        return $response;
    }

    private function resetPolicyOptions(): void
    {
        delete_option(User_History_Password_Policy::OPTION_FORCE_ENABLED);
        delete_option(User_History_Password_Policy::OPTION_MAX_AGE_DAYS);
        delete_option(User_History_Password_Policy::OPTION_AGE_STARTED);
        delete_option(User_History_Password_Policy::OPTION_MESSAGE);
    }

    private function historyRows($user_id): array
    {
        global $wpdb;

        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT field_name, old_value, new_value, change_type, search_tokens FROM ' . $wpdb->prefix . User_History::TABLE_NAME . ' WHERE user_id = %d ORDER BY id ASC',
                (int) $user_id
            ),
            ARRAY_A
        );

        return is_array($rows) ? $rows : [];
    }

    private function latestFieldRow($user_id, $field_name): ?array
    {
        $match = null;
        foreach ($this->historyRows($user_id) as $row) {
            if ($row['field_name'] === $field_name) {
                $match = $row;
            }
        }

        return $match;
    }

    private function assertHistoryHasNoSecret($user_id, $secret): void
    {
        foreach ($this->historyRows($user_id) as $row) {
            $this->assertStringNotContainsString($secret, (string) $row['old_value']);
            $this->assertStringNotContainsString($secret, (string) $row['new_value']);
            $this->assertStringNotContainsString($secret, (string) $row['search_tokens']);
        }
    }

    private function assertMetaHasNoSecret($user_id, $secret): void
    {
        global $wpdb;

        $values = $wpdb->get_col(
            $wpdb->prepare(
                "SELECT meta_value FROM {$wpdb->usermeta} WHERE user_id = %d",
                (int) $user_id
            )
        );

        foreach ((array) $values as $value) {
            $this->assertStringNotContainsString($secret, (string) $value);
        }
    }
}
