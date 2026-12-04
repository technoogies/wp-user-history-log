<?php

final class MultisiteInactiveUsersTest extends WP_UnitTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        if (!is_multisite()) {
            $this->markTestSkipped('Requires the WordPress multisite test bootstrap.');
        }

        $_GET = [];
        $_REQUEST = [];
        wp_set_current_user(0);
    }

    protected function tearDown(): void
    {
        while (ms_is_switched()) {
            restore_current_blog();
        }

        $_GET = [];
        $_REQUEST = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_inactive_report_stays_on_the_current_site(): void
    {
        $outsider = (int) self::factory()->user->create(['role' => 'subscriber']);
        $site_id = (int) self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();

        $local_old = (int) self::factory()->user->create(['role' => 'subscriber']);
        $local_recent = (int) self::factory()->user->create(['role' => 'subscriber']);
        add_user_to_blog($site_id, $local_old, 'subscriber');
        add_user_to_blog($site_id, $local_recent, 'subscriber');

        $now = 1700000000;
        $cutoff = $now - (90 * DAY_IN_SECONDS);
        update_user_meta($outsider, User_History_User_Directory::META_LAST_LOGIN, '1000');
        update_user_meta($local_old, User_History_User_Directory::META_LAST_LOGIN, (string) $cutoff);
        update_user_meta($local_recent, User_History_User_Directory::META_LAST_LOGIN, (string) $now);

        $report = User_History_Inactive_Users::get_instance()->report(90, $now);
        $ids = array_map('intval', array_column($report['rows'], 'id'));

        $this->assertContains($local_old, $ids);
        $this->assertNotContains($local_recent, $ids);
        $this->assertNotContains($outsider, $ids);
    }

    public function test_subsite_account_editor_cannot_open_the_report(): void
    {
        $site_id = (int) self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();

        $editor = (int) self::factory()->user->create(['role' => 'editor']);
        add_user_to_blog($site_id, $editor, 'editor');
        $editor_user = get_userdata($editor);
        $this->assertInstanceOf(WP_User::class, $editor_user);
        $editor_user->add_cap('list_users');
        $editor_user->add_cap('edit_users');

        wp_set_current_user($editor);
        $report = User_History_Inactive_Users::get_instance();

        $this->assertFalse(current_user_can(User_History::CLEAR_HISTORY_CAPABILITY));
        $this->assertFalse($report->current_operator_can_view());
    }

    public function test_subsite_administrator_can_open_the_report(): void
    {
        $site_id = (int) self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();

        $admin = (int) self::factory()->user->create(['role' => 'administrator']);
        add_user_to_blog($site_id, $admin, 'administrator');
        wp_set_current_user($admin);

        $this->assertTrue(current_user_can('list_users'));
        $this->assertTrue(current_user_can(User_History::CLEAR_HISTORY_CAPABILITY));
        $this->assertTrue(User_History_Inactive_Users::get_instance()->current_operator_can_view());
    }
}
