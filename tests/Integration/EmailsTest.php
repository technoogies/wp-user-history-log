<?php

final class EmailsTest extends WP_UnitTestCase
{
    private User_History_Emails $emails;

    /** @var mixed */
    private $users_can_register;

    protected function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->markTestSkipped('Single-site compatibility test.');
        }

        User_History::get_instance()->activate();
        $this->emails = User_History_Emails::get_instance();
        $this->users_can_register = get_option('users_can_register');
        $this->resetEmails();
        $this->resetMail();
    }

    protected function tearDown(): void
    {
        $this->resetEmails();
        $this->emails->dispatch_queued_emails();
        update_option('users_can_register', $this->users_can_register);
        $_POST = [];
        $_GET = [];
        wp_set_current_user(0);
        $this->resetMail();
        parent::tearDown();
    }

    public function test_update_does_not_send_mail_until_an_admin_turns_a_switch_on(): void
    {
        $this->assertFalse($this->emails->welcome_is_enabled());
        $this->assertFalse($this->emails->role_change_is_enabled());
        $this->assertNotFalse(has_action('shutdown', [$this->emails, 'dispatch_queued_emails']));

        $user_id = $this->insertAccount('quietuser', 'quietuser@example.com', 'UHLEMAILSECRET88');
        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);
        $user->set_role('editor');
        $this->emails->dispatch_queued_emails();

        $this->assertSame([], $this->sentMessages());
        $this->assertSame(0, (int) get_option('user_history_retention_days', 0));
        $this->assertFalse(User_History_Registration_Approval::get_instance()->is_enabled());
        $this->assertStringNotContainsString('UHLEMAILSECRET88', (string) wp_json_encode($this->sentMessages()));
    }

    public function test_welcome_email_goes_to_a_new_account_that_is_not_waiting(): void
    {
        $administrator = $this->createAdministrator();
        update_option(User_History_Emails::OPTION_WELCOME_ENABLED, '1');
        update_option(User_History_Emails::OPTION_WELCOME_SUBJECT, '{display_name}');
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');

        wp_set_current_user($administrator);
        $user_id = $this->insertAccount('welcomeperson', 'welcomeperson@example.com', 'UHLEMAILSECRET88', 'Welcome Person');
        $this->assertFalse(User_History_Registration_Approval::get_instance()->is_pending($user_id));

        global $wpdb;
        $wpdb->update($wpdb->users, ['display_name' => "Ann\nLee"], ['ID' => $user_id]);
        clean_user_cache($user_id);
        $this->resetMail();
        $this->emails->dispatch_queued_emails();

        $messages = $this->sentMessages();
        $this->assertCount(1, $messages);
        $this->assertSame('Ann Lee', $messages[0]['subject']);
        $this->assertStringNotContainsString("\n", $messages[0]['subject']);
        $this->assertStringContainsString('welcomeperson', $messages[0]['body']);
        $this->assertStringContainsString('wp-login.php', $messages[0]['body']);
        $this->assertStringContainsString('welcomeperson@example.com', $messages[0]['to']);
        $this->assertStringNotContainsString('UHLEMAILSECRET88', $messages[0]['body']);
        $this->assertStringNotContainsString('UHLEMAILSECRET88', $messages[0]['subject']);

        $this->resetMail();
        add_filter('user_history_welcome_email_enabled', '__return_false');
        $this->insertAccount('filteredout', 'filteredout@example.com', 'UHLEMAILSECRET88');
        $this->emails->dispatch_queued_emails();
        remove_filter('user_history_welcome_email_enabled', '__return_false');
        $this->assertSame([], $this->sentMessages());
    }

    public function test_waiting_signup_and_approval_do_not_send_welcome(): void
    {
        $administrator = $this->createAdministrator();
        update_option(User_History_Emails::OPTION_WELCOME_ENABLED, '1');
        update_option(User_History_Emails::OPTION_ROLE_ENABLED, '1');
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        update_option('users_can_register', '1');
        wp_set_current_user(0);
        $this->resetMail();

        $user_id = $this->registerPublicAccount('publicwait', 'publicwait@example.com');
        $approval = User_History_Registration_Approval::get_instance();
        $this->assertTrue($approval->is_pending($user_id));

        $waiting = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $waiting);
        $waiting->set_role('editor');
        $this->emails->dispatch_queued_emails();
        $this->assertSame([], $this->sentMessages());
        $this->assertStringNotContainsString('publicwait@example.com', (string) wp_json_encode($this->sentMessages()));

        wp_set_current_user($administrator);
        $this->resetMail();
        $approved = $approval->approve_user($user_id);
        $this->assertTrue($approved);
        $this->assertFalse($approval->is_pending($user_id));
        $this->emails->dispatch_queued_emails();
        $this->assertSame([], $this->sentMessages());

        wp_set_current_user(0);
        $this->resetMail();
        $woo_id = $this->insertAccount('woowait', 'woowait@example.com', 'UHLEMAILSECRET88');
        do_action('woocommerce_created_customer', $woo_id);
        $this->assertTrue($approval->is_pending($woo_id));
        $this->emails->dispatch_queued_emails();
        $this->assertSame([], $this->sentMessages());

        wp_set_current_user($administrator);
        $this->assertTrue($approval->approve_user($woo_id));
        $this->emails->dispatch_queued_emails();
        $this->assertSame([], $this->sentMessages());
    }

    public function test_role_change_email_names_old_and_new_roles_and_skips_the_first_role(): void
    {
        update_option(User_History_Emails::OPTION_ROLE_ENABLED, '1');
        update_option(User_History_Emails::OPTION_ROLE_SUBJECT, 'ROLE {old_roles}');
        update_option(User_History_Emails::OPTION_ROLE_BODY, 'NOW {new_roles}');

        $user_id = $this->insertAccount('roleperson', 'roleperson@example.com', 'UHLEMAILSECRET88', 'Role Person');
        $this->emails->dispatch_queued_emails();
        $this->assertSame([], $this->sentMessages());

        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);
        $user->set_role('subscriber');
        $this->emails->dispatch_queued_emails();
        $this->assertSame([], $this->sentMessages());

        $user = get_userdata($user_id);
        $user->set_role('editor');
        $this->emails->dispatch_queued_emails();

        $messages = $this->sentMessages();
        $this->assertCount(1, $messages);
        $this->assertSame('ROLE Subscriber', $messages[0]['subject']);
        $this->assertStringContainsString('NOW Editor', $messages[0]['body']);
        $this->assertStringContainsString('roleperson@example.com', $messages[0]['to']);
        $this->assertStringNotContainsString('UHLEMAILSECRET88', $messages[0]['body']);
        $this->assertStringNotContainsString("\n", $messages[0]['subject']);

        $this->resetMail();
        $user = get_userdata($user_id);
        $user->add_role('author');
        $this->emails->dispatch_queued_emails();
        $added = $this->sentMessages();
        $this->assertCount(1, $added);
        $this->assertStringContainsString('Editor', $added[0]['subject']);
        $this->assertStringContainsString('Author', $added[0]['body']);
        $this->assertStringContainsString('Editor', $added[0]['body']);
    }

    public function test_only_an_admin_can_turn_the_switches_on_and_the_page_starts_unchecked(): void
    {
        $administrator = $this->createAdministrator();
        $editor = (int) self::factory()->user->create(['role' => 'editor']);
        $editor_user = get_userdata($editor);
        $this->assertInstanceOf(WP_User::class, $editor_user);
        $editor_user->add_cap(User_History::CLEAR_HISTORY_CAPABILITY);

        wp_set_current_user($editor);
        $this->assertFalse($this->emails->current_operator_can_save());
        $this->assertSame('0', $this->emails->sanitize_welcome_enabled('1'));
        $this->assertSame('0', $this->emails->sanitize_role_enabled('1'));
        update_option(User_History_Emails::OPTION_WELCOME_SUBJECT, 'Kept subject');
        $this->assertSame('Kept subject', $this->emails->sanitize_welcome_subject("Hijacked\nsubject"));

        wp_set_current_user($administrator);
        $this->assertTrue($this->emails->current_operator_can_save());
        $this->assertSame('1', $this->emails->sanitize_welcome_enabled('1'));
        $this->assertSame('0', $this->emails->sanitize_welcome_enabled('0'));
        $this->assertSame('Hello there', $this->emails->sanitize_welcome_subject("Hello\nthere"));
        $body = $this->emails->sanitize_welcome_body("Line one\nLine two");
        $this->assertStringContainsString('Line one', $body);
        $this->assertStringContainsString('Line two', $body);

        if (!function_exists('submit_button')) {
            require_once ABSPATH . 'wp-admin/includes/template.php';
        }

        delete_option(User_History_Emails::OPTION_WELCOME_ENABLED);
        delete_option(User_History_Emails::OPTION_ROLE_ENABLED);
        ob_start();
        $this->emails->render_settings_page();
        $html = ob_get_clean();
        $this->assertIsString($html);
        $this->assertStringContainsString('user_history_welcome_email_enabled', $html);
        $this->assertStringContainsString('user_history_role_email_enabled', $html);
        $this->assertStringContainsString('{old_roles}', $html);
        $this->assertStringContainsString('Your account on {site_name} is ready.', $html);
        $this->assertStringNotContainsString('checked=', $html);
    }

    private function resetEmails(): void
    {
        delete_option(User_History_Emails::OPTION_WELCOME_ENABLED);
        delete_option(User_History_Emails::OPTION_WELCOME_SUBJECT);
        delete_option(User_History_Emails::OPTION_WELCOME_BODY);
        delete_option(User_History_Emails::OPTION_ROLE_ENABLED);
        delete_option(User_History_Emails::OPTION_ROLE_SUBJECT);
        delete_option(User_History_Emails::OPTION_ROLE_BODY);
        delete_option(User_History_Registration_Approval::OPTION_ENABLED);
        remove_filter('user_history_welcome_email_enabled', '__return_false');
    }

    private function createAdministrator(): int
    {
        return (int) self::factory()->user->create(['role' => 'administrator']);
    }

    private function insertAccount(string $login, string $email, string $secret, string $display = ''): int
    {
        $user_id = wp_insert_user(
            [
                'user_login'   => $login,
                'user_email'   => $email,
                'user_pass'    => $secret,
                'display_name' => $display !== '' ? $display : $login,
                'role'         => 'subscriber',
            ]
        );
        if (is_wp_error($user_id)) {
            $this->fail($user_id->get_error_message());
        }

        return (int) $user_id;
    }

    private function registerPublicAccount(string $login, string $email): int
    {
        $user_id = register_new_user($login, $email);
        if (is_wp_error($user_id)) {
            $this->fail($user_id->get_error_message());
        }

        return (int) $user_id;
    }

    private function resetMail(): void
    {
        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }
    }

    /**
     * @return array<int,array{subject:string,body:string,to:string}>
     */
    private function sentMessages(): array
    {
        if (!function_exists('tests_retrieve_phpmailer_instance')) {
            $this->fail('PHPMailer test double is unavailable.');
        }

        $mailer = tests_retrieve_phpmailer_instance();
        $sent = (is_object($mailer) && isset($mailer->mock_sent) && is_array($mailer->mock_sent))
            ? $mailer->mock_sent
            : [];

        $messages = [];
        foreach ($sent as $item) {
            if (!is_array($item)) {
                continue;
            }

            $messages[] = [
                'subject' => isset($item['subject']) ? (string) $item['subject'] : '',
                'body'    => isset($item['body']) ? (string) $item['body'] : '',
                'to'      => isset($item['to']) ? (string) wp_json_encode($item['to']) : '',
            ];
        }

        return $messages;
    }
}
