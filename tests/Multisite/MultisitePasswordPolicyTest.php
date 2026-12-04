<?php

final class MultisitePasswordPolicyTest extends WP_Ajax_UnitTestCase
{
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
        while (ms_is_switched()) {
            restore_current_blog();
        }

        $_POST = [];
        $_GET = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_super_admin_cannot_be_forced_and_password_age_does_not_block_them(): void
    {
        $site_id = self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();

        $operator = self::factory()->user->create(['role' => 'administrator']);
        $super = self::factory()->user->create(['role' => 'administrator']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        grant_super_admin($super);
        add_user_to_blog($site_id, $operator, 'administrator');
        add_user_to_blog($site_id, $super, 'administrator');
        add_user_to_blog($site_id, $subscriber, 'subscriber');

        $old = (string) (time() - (40 * DAY_IN_SECONDS));
        update_user_meta($super, User_History_Password_Policy::META_CHANGED_AT, $old);
        update_user_meta($subscriber, User_History_Password_Policy::META_CHANGED_AT, $old);
        update_user_meta($super, User_History_Password_Policy::META_FORCE, '1');
        update_option(User_History_Password_Policy::OPTION_FORCE_ENABLED, '1');
        update_option(User_History_Password_Policy::OPTION_MAX_AGE_DAYS, 1);

        wp_set_current_user($operator);
        $policy = User_History_Password_Policy::get_instance();

        $this->assertTrue(is_super_admin($super));
        $this->assertFalse($policy->current_operator_can_require_reset($super));

        $result = $policy->require_password_reset($super);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('super_admin_reset', $result->get_error_code());
        $this->assertFalse($policy->user_must_reset_password($super));
        $this->assertFalse($policy->password_is_expired($super));
        $this->assertSame($super, $policy->block_reset_required_session($super));

        $this->assertTrue($policy->password_is_expired($subscriber));
        $this->assertFalse($policy->block_reset_required_session($subscriber));
    }
}
