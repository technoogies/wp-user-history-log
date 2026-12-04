<?php

final class MultisiteLoginLockoutTest extends WP_UnitTestCase
{
    /** @var int */
    private $super_admin_id = 0;

    protected function setUp(): void
    {
        parent::setUp();

        if (!is_multisite()) {
            $this->markTestSkipped('Requires the WordPress multisite test bootstrap.');
        }

        User_History::get_instance()->activate();
    }

    protected function tearDown(): void
    {
        if ($this->super_admin_id > 0 && function_exists('revoke_super_admin')) {
            revoke_super_admin($this->super_admin_id);
        }

        while (ms_is_switched()) {
            restore_current_blog();
        }

        remove_all_filters('user_history_login_lockout_enabled');
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_failed_logins_lock_a_subscriber_but_not_a_super_admin(): void
    {
        $site_id = self::factory()->blog->create();
        switch_to_blog($site_id);
        $plugin = User_History::get_instance();
        $plugin->activate();

        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        $super = self::factory()->user->create(['role' => 'administrator']);
        add_user_to_blog($site_id, $subscriber, 'subscriber');
        add_user_to_blog($site_id, $super, 'administrator');
        $this->super_admin_id = (int) $super;
        grant_super_admin($this->super_admin_id);

        update_option(User_History_Login_Lockout::OPTION_ENABLED, '1');
        update_option(User_History_Login_Lockout::OPTION_ATTEMPTS, 1);
        update_option(User_History_Login_Lockout::OPTION_MINUTES, 15);

        $lock = User_History_Lock::get_instance($plugin);
        $lockout = User_History_Login_Lockout::get_instance($plugin);
        $subscriber_user = get_userdata($subscriber);
        $super_user = get_userdata($super);
        $this->assertInstanceOf(WP_User::class, $subscriber_user);
        $this->assertInstanceOf(WP_User::class, $super_user);
        $this->assertTrue(is_super_admin($super));

        $lockout->on_failed_login(
            $subscriber_user->user_login,
            new WP_Error('incorrect_password', 'no')
        );
        $this->assertTrue($lock->is_user_locked($subscriber));

        $result = $lock->lock_user_for_failed_logins($super);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('super_admin_lock', $result->get_error_code());

        $lockout->on_failed_login(
            $super_user->user_login,
            new WP_Error('incorrect_password', 'no')
        );
        $this->assertFalse($lock->is_user_locked($super));
        $this->assertSame('', get_user_meta($super, User_History_Login_Lockout::META_FAILURES, true));
        $this->assertTrue($lock->is_user_locked($subscriber));
    }
}
