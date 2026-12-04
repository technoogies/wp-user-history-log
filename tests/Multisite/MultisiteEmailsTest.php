<?php

final class MultisiteEmailsTest extends WP_UnitTestCase
{
    private User_History_Emails $emails;

    protected function setUp(): void
    {
        parent::setUp();

        if (!is_multisite()) {
            $this->markTestSkipped('Requires the WordPress multisite test bootstrap.');
        }

        User_History::get_instance()->activate();
        $this->emails = User_History_Emails::get_instance();
        $this->resetEmails();
        wp_set_current_user(0);
    }

    protected function tearDown(): void
    {
        while (ms_is_switched()) {
            restore_current_blog();
        }

        $this->resetEmails();
        $this->emails->dispatch_queued_emails();
        wp_set_current_user(0);
        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }
        parent::tearDown();
    }

    public function test_subsite_welcome_uses_that_site_and_a_waiting_activation_is_not_emailed(): void
    {
        $site_id = (int) self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();
        $administrator = (int) self::factory()->user->create(['role' => 'administrator']);
        grant_super_admin($administrator);
        update_option('blogname', 'Harbor Emails');
        update_option(User_History_Emails::OPTION_WELCOME_ENABLED, '1');
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }

        $open_id = $this->insertAccount('harboropen', 'harboropen@example.com', 'UHLEMAILSECRET88');
        $this->assertFalse(User_History_Registration_Approval::get_instance()->is_pending($open_id));
        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }
        $this->emails->dispatch_queued_emails();

        $open = $this->sentMessages();
        $this->assertCount(1, $open);
        $this->assertStringContainsString('Harbor Emails', $open[0]['subject']);
        $this->assertStringContainsString('harboropen', $open[0]['body']);
        $this->assertStringNotContainsString('UHLEMAILSECRET88', $open[0]['body']);

        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }
        wp_set_current_user(0);
        $waiting_id = $this->insertAccount('harborwait', 'harborwait@example.com', 'UHLEMAILSECRET88');
        do_action('wpmu_activate_user', $waiting_id, 'UHLEMAILSECRET88', []);
        $approval = User_History_Registration_Approval::get_instance();
        $this->assertTrue($approval->is_pending($waiting_id));
        $this->assertFalse($approval->allow_multisite_welcome_email($waiting_id));
        $this->emails->dispatch_queued_emails();

        $welcome = wpmu_welcome_user_notification($waiting_id, 'UHLEMAILSECRET88', []);
        $this->assertFalse($welcome);
        $encoded = (string) wp_json_encode($this->sentMessages());
        $this->assertStringNotContainsString('harborwait@example.com', $encoded);
        $this->assertStringNotContainsString('UHLEMAILSECRET88', $encoded);

        wp_set_current_user($administrator);
        $this->assertTrue($approval->approve_user($waiting_id));
        $this->emails->dispatch_queued_emails();
        $after = (string) wp_json_encode($this->sentMessages());
        $this->assertStringNotContainsString('harborwait@example.com', $after);
        $this->assertStringNotContainsString('UHLEMAILSECRET88', $after);
    }

    public function test_role_change_on_a_subsite_names_that_site(): void
    {
        $site_id = (int) self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();
        update_option('blogname', 'Harbor Roles');
        update_option(User_History_Emails::OPTION_ROLE_ENABLED, '1');
        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }

        $user_id = $this->insertAccount('harborrole', 'harborrole@example.com', 'UHLEMAILSECRET88');
        $this->emails->dispatch_queued_emails();
        $this->assertSame([], $this->sentMessages());

        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);
        $user->set_role('editor');
        $this->emails->dispatch_queued_emails();

        $messages = $this->sentMessages();
        $this->assertCount(1, $messages);
        $this->assertStringContainsString('Harbor Roles', $messages[0]['subject']);
        $this->assertStringContainsString('Subscriber', $messages[0]['body']);
        $this->assertStringContainsString('Editor', $messages[0]['body']);
        $this->assertStringNotContainsString('UHLEMAILSECRET88', $messages[0]['body']);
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
    }

    private function insertAccount(string $login, string $email, string $secret): int
    {
        $user_id = wp_insert_user(
            [
                'user_login' => $login,
                'user_email' => $email,
                'user_pass'  => $secret,
                'role'       => 'subscriber',
            ]
        );
        if (is_wp_error($user_id)) {
            $this->fail($user_id->get_error_message());
        }

        return (int) $user_id;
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
