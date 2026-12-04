<?php

final class RegistrationApprovalTest extends WP_UnitTestCase
{
    private User_History_Registration_Approval $approval;

    protected function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->markTestSkipped('Single-site compatibility test.');
        }

        User_History::get_instance()->activate();
        $this->approval = User_History_Registration_Approval::get_instance();
        $this->resetApproval();
    }

    protected function tearDown(): void
    {
        $this->approval->finish_registration_email_hold();
        $this->resetApproval();
        remove_all_filters('user_history_registration_approval_enabled');
        $_POST = [];
        $_GET = [];
        $_REQUEST = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_update_does_not_change_registration_or_sign_in(): void
    {
        update_option('users_can_register', '1');
        $existing = $this->createAccount('existing', 'existing-secret');

        $this->assertFalse($this->approval->is_enabled());
        $this->assertSame('0', (string) get_option(User_History_Registration_Approval::OPTION_ENABLED, '0'));
        $this->assertSame('1', (string) get_option('users_can_register'));
        $this->assertSame(0, (int) get_option('user_history_retention_days', 0));
        $this->assertFalse(get_option('user_history_edit_matrix_enabled'));

        $columns = $this->approval->add_registration_column(['role' => 'Role']);
        $this->assertArrayNotHasKey('user_history_registration', $columns);
        $this->assertSame(
            ['delete' => 'Delete'],
            $this->approval->add_bulk_actions(['delete' => 'Delete'])
        );

        $user = get_userdata($existing);
        $this->assertInstanceOf(WP_User::class, wp_authenticate($user->user_login, 'existing-secret'));
        $this->assertFalse($this->approval->is_pending($existing));

        wp_set_current_user(0);
        $inserted = $this->createAccount('plaininsert', 'plain-secret');
        $this->assertFalse($this->approval->is_pending($inserted));
        $inserted_user = get_userdata($inserted);
        $this->assertInstanceOf(WP_User::class, wp_authenticate($inserted_user->user_login, 'plain-secret'));
    }

    public function test_public_registration_waits_and_core_mail_is_held(): void
    {
        $administrator = $this->createAdministrator();
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        update_option('users_can_register', '1');
        wp_set_current_user(0);
        $this->resetMail();

        $user_id = $this->registerPublicUser('publicwait', 'publicwait@example.com');

        $this->assertTrue($this->approval->is_pending($user_id));
        $this->assertGreaterThan(0, (int) get_user_meta($user_id, User_History_Registration_Approval::META_REQUESTED_AT, true));
        $this->assertNotSame('publicwait', get_userdata($user_id)->user_nicename);
        $this->assertFalse($this->sentMailContains('publicwait@example.com'));

        $wrong = wp_authenticate('publicwait', 'not-the-password');
        $this->assertInstanceOf(WP_Error::class, $wrong);
        $this->assertNotSame('registration_pending', $wrong->get_error_code());

        $secret = 'UHLPENDINGSECRET88';
        wp_set_password($secret, $user_id);
        $blocked = wp_authenticate('publicwait', $secret);
        $this->assertInstanceOf(WP_Error::class, $blocked);
        $this->assertSame('registration_pending', $blocked->get_error_code());
        $this->assertStringContainsString('waiting for an administrator', $blocked->get_error_message());

        $error = new WP_Error();
        $this->approval->block_pending_app_password($error, get_userdata($user_id));
        $this->assertSame('registration_pending', $error->get_error_code());

        $tokens = WP_Session_Tokens::get_instance($user_id);
        $tokens->create(time() + HOUR_IN_SECONDS);
        $this->assertFalse($this->approval->block_pending_session($user_id));
        $this->approval->invalidate_pending_auth_cookie('cookie', time(), time() + 60, $user_id);
        $this->assertSame([], $tokens->get_all());

        $this->assertHistoryHasNoSecret($user_id, $secret);
        $pending_row = $this->latestFieldRow($user_id, 'registration_approval');
        $this->assertNotNull($pending_row);
        $this->assertSame('registration_pending', $pending_row['change_type']);
        $this->assertSame('', $pending_row['search_tokens']);

        wp_set_current_user($administrator);
        $approved = $this->approval->approve_user($user_id);
        $this->assertTrue($approved);
        $this->assertFalse($this->approval->is_pending($user_id));
        $this->assertInstanceOf(WP_User::class, wp_authenticate('publicwait', $secret));
        $this->assertHistoryHasNoSecret($user_id, $secret);

        $errors = new WP_Error();
        $errors->add('registered', 'Registration complete. Please check your email.', 'message');
        $filtered = $this->approval->filter_login_errors($errors);
        $this->assertStringNotContainsString('check your email', strtolower($filtered->get_error_message('registered')));
        $this->assertStringContainsString('approve', strtolower($filtered->get_error_message('registered')));
    }

    public function test_feature_off_still_sends_the_wordpress_new_account_email(): void
    {
        update_option('users_can_register', '1');
        wp_set_current_user(0);
        $this->resetMail();

        $user_id = $this->registerPublicUser('mailon', 'mailon@example.com');

        $this->assertFalse($this->approval->is_pending($user_id));
        $this->assertTrue($this->sentMailContains('mailon@example.com'));

        $errors = new WP_Error();
        $errors->add('registered', 'Registration complete. Please check your email.', 'message');
        $filtered = $this->approval->filter_login_errors($errors);
        $this->assertSame(
            'Registration complete. Please check your email.',
            $filtered->get_error_message('registered')
        );
    }

    public function test_admin_and_plain_inserts_are_not_held_when_the_switch_is_on(): void
    {
        $administrator = $this->createAdministrator();
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        update_option('users_can_register', '1');

        wp_set_current_user($administrator);
        $added = $this->registerPublicUser('adminmade', 'adminmade@example.com');
        $this->assertFalse($this->approval->is_pending($added));

        wp_set_current_user(0);
        $inserted = $this->createAccount('notaregistration', 'insert-secret');
        $this->assertFalse($this->approval->is_pending($inserted));
        $inserted_user = get_userdata($inserted);
        $this->assertInstanceOf(WP_User::class, wp_authenticate($inserted_user->user_login, 'insert-secret'));

        $subscriber = (int) self::factory()->user->create(['role' => 'subscriber']);
        wp_set_current_user($subscriber);
        $subscriber_made = $this->registerPublicUser('submade', 'submade@example.com');
        $this->assertTrue($this->approval->is_pending($subscriber_made));
    }

    public function test_woocommerce_registration_is_held_and_a_saved_matrix_is_left_alone(): void
    {
        $saved = [
            'administrator' => ['subscriber'],
        ];
        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '0');
        update_option(User_History_Edit_Matrix::OPTION_MATRIX, $saved);
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        wp_set_current_user(0);

        $user_id = $this->createAccount('shopper', 'shop-secret');
        $this->assertFalse($this->approval->is_pending($user_id));
        do_action('woocommerce_created_customer', $user_id);

        $this->assertTrue($this->approval->is_pending($user_id));
        $this->assertSame('0', (string) get_option(User_History_Edit_Matrix::OPTION_ENABLED, '0'));
        $this->assertSame($saved, get_option(User_History_Edit_Matrix::OPTION_MATRIX));
        $this->assertSame(0, (int) get_option('user_history_retention_days', 0));
    }

    public function test_deny_deletes_only_a_waiting_account_and_respects_the_edit_matrix(): void
    {
        $administrator = $this->createAdministrator();
        $editor = (int) self::factory()->user->create(['role' => 'editor']);
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        update_option('users_can_register', '1');
        wp_set_current_user(0);

        $waiting = $this->registerPublicUser('denyme', 'denyme@example.com');
        $kept = $this->createAccount('keepme', 'keep-secret');
        wp_set_current_user($administrator);

        $columns = $this->approval->add_registration_column(['role' => 'Role']);
        $this->assertArrayHasKey('user_history_registration', $columns);
        $this->assertStringContainsString('Pending', $this->approval->render_registration_column('', 'user_history_registration', $waiting));
        $actions = $this->approval->add_row_action([], get_userdata($waiting));
        $this->assertArrayHasKey('user_history_approve_registration', $actions);
        $this->assertArrayHasKey('user_history_deny_registration', $actions);

        $not_pending = $this->approval->deny_user($kept);
        $this->assertInstanceOf(WP_Error::class, $not_pending);
        $this->assertSame('not_pending', $not_pending->get_error_code());
        $this->assertInstanceOf(WP_User::class, get_userdata($kept));

        wp_set_current_user($editor);
        $editor_denied = $this->approval->deny_user($waiting);
        $this->assertInstanceOf(WP_Error::class, $editor_denied);
        $this->assertSame('forbidden', $editor_denied->get_error_code());
        $this->assertInstanceOf(WP_User::class, get_userdata($waiting));

        $editor_user = get_userdata($editor);
        $editor_user->add_cap('list_users');
        $editor_user->add_cap('edit_users');
        $editor_user->add_cap(User_History::CLEAR_HISTORY_CAPABILITY);
        // wp_set_current_user() keeps the existing object when the ID is unchanged.
        wp_set_current_user(0);
        wp_set_current_user($editor);
        $editor_approved = $this->approval->approve_user($waiting);
        $this->assertTrue($editor_approved);
        $this->assertFalse($editor_user->has_cap('delete_users'));

        update_user_meta($waiting, User_History_Registration_Approval::META_STATUS, User_History_Registration_Approval::STATUS_PENDING);
        $editor_denied_again = $this->approval->deny_user($waiting);
        $this->assertInstanceOf(WP_Error::class, $editor_denied_again);
        $this->assertSame('forbidden', $editor_denied_again->get_error_code());

        $this->enableMatrixWithoutSubscribers();
        wp_set_current_user($administrator);
        $matrix_blocked = $this->approval->approve_user($waiting);
        $this->assertInstanceOf(WP_Error::class, $matrix_blocked);
        $this->assertSame('forbidden', $matrix_blocked->get_error_code());
        $this->assertTrue($this->approval->is_pending($waiting));

        delete_option(User_History_Edit_Matrix::OPTION_ENABLED);
        delete_option(User_History_Edit_Matrix::OPTION_MATRIX);
        $denied = $this->approval->deny_user($waiting);
        $this->assertTrue($denied);
        $this->assertFalse(get_userdata($waiting));
        $this->assertInstanceOf(WP_User::class, get_userdata($kept));

        $rows = $this->historyRows($waiting);
        $types = array_column($rows, 'change_type');
        $this->assertContains('registration_denied', $types);
    }

    public function test_turning_the_switch_off_leaves_someone_already_waiting_blocked_until_approved(): void
    {
        [$administrator, $user_id] = $this->createWaitingAccount('stillwaiting', 'still-secret');
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '0');

        $blocked = wp_authenticate('stillwaiting', 'still-secret');
        $this->assertInstanceOf(WP_Error::class, $blocked);
        $this->assertSame('registration_pending', $blocked->get_error_code());
        $this->assertArrayHasKey(
            'user_history_registration',
            $this->approval->add_registration_column(['role' => 'Role'])
        );

        wp_set_current_user($administrator);
        $this->assertTrue($this->approval->approve_user($user_id));
        $this->assertInstanceOf(WP_User::class, wp_authenticate('stillwaiting', 'still-secret'));
        $this->assertArrayNotHasKey(
            'user_history_registration',
            $this->approval->add_registration_column(['role' => 'Role'])
        );
    }

    public function test_only_an_admin_can_turn_the_switch_on_and_the_page_starts_unchecked(): void
    {
        $administrator = $this->createAdministrator();
        $subscriber = (int) self::factory()->user->create(['role' => 'subscriber']);

        wp_set_current_user($subscriber);
        $this->assertFalse($this->approval->current_operator_can_enable());
        $this->assertFalse($this->approval->current_operator_can_view());
        $this->assertSame('0', $this->approval->sanitize_enabled('1'));

        wp_set_current_user($administrator);
        $this->assertTrue($this->approval->current_operator_can_enable());
        $this->assertSame('1', $this->approval->sanitize_enabled('yes'));
        $this->assertSame('0', $this->approval->sanitize_enabled('0'));

        $this->approval->register_settings();
        ob_start();
        $this->approval->render_page();
        $html = ob_get_clean();

        $this->assertStringContainsString('Hold new registrations for approval', $html);
        $this->assertStringContainsString('No accounts are waiting.', $html);
        $this->assertStringContainsString('name="user_history_registration_approval_enabled"', $html);
        $this->assertStringNotContainsString("checked='checked'", $html);
        $this->assertStringNotContainsString('checked="checked"', $html);
    }

    public function test_personal_data_export_includes_only_a_waiting_account(): void
    {
        [$administrator, $waiting] = $this->createWaitingAccount('exportwait', 'export-secret');
        unset($administrator);
        $waiting_user = get_userdata($waiting);
        $export = $this->approval->export_personal_data($waiting_user->user_email);
        $this->assertNotEmpty($export['data']);
        $this->assertSame('Waiting for approval', $export['data'][0]['data'][0]['value']);

        wp_set_current_user($this->createAdministrator());
        $this->assertTrue($this->approval->approve_user($waiting));
        $cleared = $this->approval->export_personal_data($waiting_user->user_email);
        $this->assertSame([], $cleared['data']);
    }

    private function resetApproval(): void
    {
        delete_option(User_History_Registration_Approval::OPTION_ENABLED);
        delete_option(User_History_Edit_Matrix::OPTION_ENABLED);
        delete_option(User_History_Edit_Matrix::OPTION_MATRIX);
    }

    private function createAdministrator(): int
    {
        return (int) self::factory()->user->create(['role' => 'administrator']);
    }

    private function createAccount(string $login, string $secret): int
    {
        $user_id = wp_insert_user(
            [
                'user_login' => $login,
                'user_email' => $login . '@example.com',
                'user_pass'  => $secret,
                'role'       => 'subscriber',
            ]
        );
        $this->assertIsInt($user_id);
        $this->assertGreaterThan(0, $user_id);

        return (int) $user_id;
    }

    /**
     * @return array{0:int,1:int}
     */
    private function createWaitingAccount(string $login, string $secret): array
    {
        $administrator = $this->createAdministrator();
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        update_option('users_can_register', '1');
        wp_set_current_user(0);
        $user_id = $this->registerPublicUser($login, $login . '@example.com');
        wp_set_password($secret, $user_id);

        return [$administrator, $user_id];
    }

    private function registerPublicUser(string $login, string $email): int
    {
        $user_id = register_new_user($login, $email);
        if (is_wp_error($user_id)) {
            $this->fail($user_id->get_error_message());
        }

        return (int) $user_id;
    }

    private function enableMatrixWithoutSubscribers(): void
    {
        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '1');
        update_option(
            User_History_Edit_Matrix::OPTION_MATRIX,
            [
                'administrator' => ['administrator', 'editor', 'author', 'contributor'],
                'editor'        => [],
                'author'        => [],
                'contributor'   => [],
                'subscriber'    => [],
            ]
        );
    }

    private function resetMail(): void
    {
        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }
    }

    private function sentMailContains(string $needle): bool
    {
        if (!function_exists('tests_retrieve_phpmailer_instance')) {
            $this->fail('PHPMailer test double is unavailable.');
        }

        $sent = tests_retrieve_phpmailer_instance()->get_sent();
        $encoded = wp_json_encode($sent);

        return is_string($encoded) && strpos($encoded, $needle) !== false;
    }

    private function historyRows(int $user_id): array
    {
        global $wpdb;

        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT field_name, old_value, new_value, change_type, search_tokens FROM ' . $wpdb->prefix . User_History::TABLE_NAME . ' WHERE user_id = %d ORDER BY id ASC',
                $user_id
            ),
            ARRAY_A
        );

        return is_array($rows) ? $rows : [];
    }

    private function latestFieldRow(int $user_id, string $field_name): ?array
    {
        $match = null;
        foreach ($this->historyRows($user_id) as $row) {
            if ($row['field_name'] === $field_name) {
                $match = $row;
            }
        }

        return $match;
    }

    private function assertHistoryHasNoSecret(int $user_id, string $secret): void
    {
        foreach ($this->historyRows($user_id) as $row) {
            $this->assertStringNotContainsString($secret, (string) $row['old_value']);
            $this->assertStringNotContainsString($secret, (string) $row['new_value']);
            $this->assertStringNotContainsString($secret, (string) $row['search_tokens']);
        }
    }
}
