<?php

final class MultisiteRegistrationApprovalTest extends WP_UnitTestCase
{
    private User_History_Registration_Approval $approval;

    protected function setUp(): void
    {
        parent::setUp();

        if (!is_multisite()) {
            $this->markTestSkipped('Requires the WordPress multisite test bootstrap.');
        }

        User_History::get_instance()->activate();
        $this->approval = User_History_Registration_Approval::get_instance();
        delete_option(User_History_Registration_Approval::OPTION_ENABLED);
        wp_set_current_user(0);
    }

    protected function tearDown(): void
    {
        while (ms_is_switched()) {
            restore_current_blog();
        }

        $this->approval->finish_registration_email_hold();
        delete_option(User_History_Registration_Approval::OPTION_ENABLED);
        $_GET = [];
        $_REQUEST = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_multisite_activation_stays_open_until_the_switch_is_on(): void
    {
        $user_id = (int) self::factory()->user->create(['role' => 'subscriber']);
        wp_set_current_user(0);
        do_action('wpmu_activate_user', $user_id, 'UHLPENDINGSECRET88', []);

        $this->assertFalse($this->approval->is_pending($user_id));
        $this->assertSame($user_id, $this->approval->allow_multisite_welcome_email($user_id));
        $this->assertMetaHasNoSecret($user_id, 'UHLPENDINGSECRET88');
    }

    public function test_activation_waits_on_this_site_and_a_super_admin_does_not(): void
    {
        $site_id = (int) self::factory()->blog->create();
        $outsider = (int) self::factory()->user->create(['role' => 'subscriber']);
        switch_to_blog($site_id);
        User_History::get_instance()->activate();
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');

        $local = (int) self::factory()->user->create(['role' => 'subscriber']);
        add_user_to_blog($site_id, $local, 'subscriber');
        wp_set_current_user(0);
        do_action('wpmu_activate_user', $local, 'UHLPENDINGSECRET88', []);

        $super = (int) self::factory()->user->create(['role' => 'administrator']);
        grant_super_admin($super);
        $this->approval->maybe_hold_new_registration($super);

        $ids = array_map('intval', wp_list_pluck($this->approval->pending_users(), 'ID'));
        $this->assertContains($local, $ids);
        $this->assertNotContains($outsider, $ids);
        $this->assertNotContains($super, $ids);
        $this->assertTrue($this->approval->is_pending($local));
        $this->assertFalse($this->approval->is_pending($super));
        $this->assertFalse($this->approval->allow_multisite_welcome_email($local));
        $this->assertMetaHasNoSecret($local, 'UHLPENDINGSECRET88');

        if (function_exists('reset_phpmailer_instance')) {
            reset_phpmailer_instance();
        }
        $welcome = wpmu_welcome_user_notification($local, 'UHLPENDINGSECRET88', []);
        $this->assertFalse($welcome);
        if (function_exists('tests_retrieve_phpmailer_instance')) {
            $encoded = wp_json_encode(tests_retrieve_phpmailer_instance()->get_sent());
            $this->assertIsString($encoded);
            $this->assertStringNotContainsString('UHLPENDINGSECRET88', $encoded);
        }

        $admin = (int) self::factory()->user->create(['role' => 'administrator']);
        add_user_to_blog($site_id, $admin, 'administrator');
        wp_set_current_user($admin);
        $added = (int) self::factory()->user->create(['role' => 'subscriber']);
        add_user_to_blog($site_id, $added, 'subscriber');
        do_action('wpmu_activate_user', $added, '', []);
        $this->assertFalse($this->approval->is_pending($added));

        wp_set_current_user(0);
        $this->assertTrue($this->approval->approve_user($local) instanceof WP_Error);
        wp_set_current_user($admin);
        $this->assertTrue($this->approval->approve_user($local));
        $this->assertFalse($this->approval->is_pending($local));
    }

    public function test_deny_does_not_delete_an_account_that_is_on_another_site(): void
    {
        $main_id = (int) get_current_blog_id();
        $user_id = (int) self::factory()->user->create(['role' => 'subscriber']);
        add_user_to_blog($main_id, $user_id, 'subscriber');
        $site_id = (int) self::factory()->blog->create();
        add_user_to_blog($site_id, $user_id, 'subscriber');
        switch_to_blog($site_id);
        User_History::get_instance()->activate();
        update_option(User_History_Registration_Approval::OPTION_ENABLED, '1');
        wp_set_current_user(0);
        do_action('wpmu_activate_user', $user_id, '', []);

        $admin = (int) self::factory()->user->create(['role' => 'administrator']);
        add_user_to_blog($site_id, $admin, 'administrator');
        wp_set_current_user($admin);

        $result = $this->approval->deny_user($user_id);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('other_sites', $result->get_error_code());
        $this->assertInstanceOf(WP_User::class, get_userdata($user_id));
        $this->assertTrue($this->approval->is_pending($user_id));

        wp_set_current_user(0);
        $local_only = (int) self::factory()->user->create(['role' => 'subscriber']);
        add_user_to_blog($site_id, $local_only, 'subscriber');
        foreach (array_keys((array) get_blogs_of_user($local_only)) as $blog_id) {
            if ((int) $blog_id !== $site_id) {
                remove_user_from_blog($local_only, (int) $blog_id);
            }
        }
        do_action('wpmu_activate_user', $local_only, '', []);
        $this->assertTrue($this->approval->is_pending($local_only));

        wp_set_current_user($admin);
        $deleted = $this->approval->deny_user($local_only);
        $this->assertTrue($deleted);
        $this->assertFalse(get_userdata($local_only));
        $this->assertInstanceOf(WP_User::class, get_userdata($user_id));
    }

    private function assertMetaHasNoSecret(int $user_id, string $secret): void
    {
        global $wpdb;

        $values = $wpdb->get_col(
            $wpdb->prepare(
                "SELECT meta_value FROM {$wpdb->usermeta} WHERE user_id = %d",
                $user_id
            )
        );

        foreach ((array) $values as $value) {
            $this->assertStringNotContainsString($secret, (string) $value);
        }
    }
}
