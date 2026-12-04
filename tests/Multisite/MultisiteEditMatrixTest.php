<?php

final class MultisiteEditMatrixTest extends WP_UnitTestCase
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

        $_POST = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_subsite_matrix_limits_account_editors_but_not_super_admins_or_own_nicenames(): void
    {
        $site_id = self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();

        add_role(
            'account_manager',
            'Account Manager',
            [
                'read'       => true,
                'list_users' => true,
                'edit_users' => true,
            ]
        );

        $manager = self::factory()->user->create(['role' => 'account_manager']);
        $author = self::factory()->user->create(['role' => 'author']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        $super_admin = self::factory()->user->create(['role' => 'administrator']);
        add_user_to_blog($site_id, $manager, 'account_manager');
        add_user_to_blog($site_id, $author, 'author');
        add_user_to_blog($site_id, $subscriber, 'subscriber');
        add_user_to_blog($site_id, $super_admin, 'administrator');

        $manager_user = get_userdata($manager);
        $manager_user->add_cap('manage_network_users');
        $this->super_admin_id = (int) $super_admin;
        grant_super_admin($this->super_admin_id);

        $this->pinNicename($manager, 'ms-matrix-manager');
        $this->pinNicename($author, 'ms-matrix-author');
        $this->pinNicename($subscriber, 'ms-matrix-subscriber');

        $matrix = User_History_Edit_Matrix::get_instance();
        delete_option(User_History_Edit_Matrix::OPTION_ENABLED);
        delete_option(User_History_Edit_Matrix::OPTION_MATRIX);
        wp_set_current_user($manager);
        $this->assertFalse($matrix->is_enabled());
        $this->assertFalse($matrix->pair_is_checked('account_manager', 'subscriber'));
        $this->assertFalse($matrix->pair_is_checked('administrator', 'author'));
        $this->assertFalse(get_option(User_History_Edit_Matrix::OPTION_MATRIX, false));
        $this->assertTrue(current_user_can('edit_users'));
        $this->assertTrue(current_user_can('edit_user', $subscriber));

        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '1');
        update_option(
            User_History_Edit_Matrix::OPTION_MATRIX,
            [
                'account_manager' => ['author'],
                'administrator'   => ['administrator'],
                'author'          => ['author'],
                'subscriber'      => [],
            ]
        );

        $this->assertFalse(is_super_admin($manager));
        $this->assertTrue(current_user_can('edit_user', $author));
        $this->assertFalse(current_user_can('edit_user', $subscriber));
        $this->assertTrue($this->canChangeNicename($author));
        $this->assertFalse($this->canChangeNicename($subscriber));
        $this->assertTrue($this->canChangeNicename($manager));

        $_POST['user_nicename'] = 'ms-manager-author';
        $errors = new WP_Error();
        User_History::get_instance()->validate_nicename_submission($errors, true, get_userdata($author));
        $this->assertEmpty($errors->get_error_codes());
        User_History::get_instance()->save_nicename_field($author);
        $this->assertSame('ms-manager-author', get_userdata($author)->user_nicename);

        $_POST['user_nicename'] = 'ms-manager-subscriber';
        User_History::get_instance()->save_nicename_field($subscriber);
        $this->assertSame('ms-matrix-subscriber', get_userdata($subscriber)->user_nicename);

        wp_set_current_user($subscriber);
        $this->assertTrue($this->canChangeNicename($subscriber));
        $_POST['user_nicename'] = 'ms-subscriber-self';
        $errors = new WP_Error();
        User_History::get_instance()->validate_nicename_submission($errors, true, get_userdata($subscriber));
        $this->assertEmpty($errors->get_error_codes());
        User_History::get_instance()->save_nicename_field($subscriber);
        $this->assertSame('ms-subscriber-self', get_userdata($subscriber)->user_nicename);
        $this->assertSame('subscriber', get_userdata($subscriber)->roles[0]);

        wp_set_current_user($super_admin);
        $this->assertTrue(is_super_admin($super_admin));
        $this->assertFalse($matrix->denies($super_admin, $subscriber));
        $this->assertTrue(current_user_can('edit_user', $subscriber));

        remove_role('account_manager');
        restore_current_blog();
        $this->assertFalse($matrix->is_enabled());
    }

    private function canChangeNicename($user_id): bool
    {
        $method = new ReflectionMethod(User_History::class, 'current_operator_can_change_nicename');
        $method->setAccessible(true);

        return (bool) $method->invoke(User_History::get_instance(), (int) $user_id);
    }

    private function pinNicename(int $user_id, string $nicename): void
    {
        global $wpdb;

        $wpdb->update(
            $wpdb->users,
            ['user_nicename' => $nicename],
            ['ID' => $user_id],
            ['%s'],
            ['%d']
        );
        clean_user_cache($user_id);
    }
}
