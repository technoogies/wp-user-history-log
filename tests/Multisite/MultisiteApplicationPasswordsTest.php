<?php

final class MultisiteApplicationPasswordsTest extends WP_UnitTestCase
{
    private const SECRET_HASH = 'uh-ms-app-hash-do-not-render-44aa';

    /** @var int */
    private $super_admin_id = 0;

    protected function setUp(): void
    {
        parent::setUp();

        if (!is_multisite()) {
            $this->markTestSkipped('Requires the WordPress multisite test bootstrap.');
        }

        if (!class_exists('WP_Application_Passwords')) {
            $this->markTestSkipped('WordPress application passwords are required.');
        }

        User_History::get_instance()->activate();
    }

    protected function tearDown(): void
    {
        if ($this->super_admin_id > 0 && function_exists('revoke_super_admin')) {
            revoke_super_admin($this->super_admin_id);
            $this->super_admin_id = 0;
        }

        while (ms_is_switched()) {
            restore_current_blog();
        }

        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_subsite_administrator_cannot_list_or_revoke_and_subscriber_keeps_nicename_edits(): void
    {
        $site_id = (int) self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();

        $admin = (int) self::factory()->user->create(['role' => 'administrator']);
        $subscriber = (int) self::factory()->user->create(['role' => 'subscriber']);
        add_user_to_blog($site_id, $admin, 'administrator');
        add_user_to_blog($site_id, $subscriber, 'subscriber');
        if (is_super_admin($admin)) {
            revoke_super_admin($admin);
        }

        $uuid = $this->storeApplicationPassword($subscriber, 'Subsite reader', self::SECRET_HASH);
        $inventory = User_History_Application_Passwords::get_instance(User_History::get_instance());

        wp_set_current_user($subscriber);
        $this->assertFalse($inventory->current_operator_can_manage($subscriber));
        $this->assertSame('', $inventory->render_for_user(get_userdata($subscriber)));
        $this->assertTrue($this->canChangeNicename($subscriber));
        $this->assertSame(self::SECRET_HASH, $this->storedPassword($subscriber, $uuid));

        wp_set_current_user($admin);
        $this->assertFalse(current_user_can('edit_users'));
        $this->assertFalse($inventory->current_operator_can_manage($subscriber));
        $this->assertSame('', $inventory->render_for_user(get_userdata($subscriber)));
        $this->assertTrue(is_wp_error($inventory->revoke($subscriber, $uuid)));
        $this->assertSame(self::SECRET_HASH, $this->storedPassword($subscriber, $uuid));

        restore_current_blog();
    }

    public function test_super_admin_can_revoke_without_showing_or_changing_the_account_password(): void
    {
        $site_id = (int) self::factory()->blog->create();
        switch_to_blog($site_id);
        User_History::get_instance()->activate();

        $super = (int) self::factory()->user->create(['role' => 'administrator']);
        $subscriber = (int) self::factory()->user->create(['role' => 'subscriber']);
        grant_super_admin($super);
        $this->super_admin_id = $super;
        add_user_to_blog($site_id, $super, 'administrator');
        add_user_to_blog($site_id, $subscriber, 'subscriber');

        $uuid = $this->storeApplicationPassword($subscriber, 'Network reader', self::SECRET_HASH);
        $account_password = get_userdata($subscriber)->user_pass;
        $inventory = User_History_Application_Passwords::get_instance(User_History::get_instance());

        wp_set_current_user($super);
        $html = $inventory->render_for_user(get_userdata($subscriber));

        $this->assertTrue($inventory->current_operator_can_manage($subscriber));
        $this->assertStringContainsString('Network reader', $html);
        $this->assertStringNotContainsString(self::SECRET_HASH, $html);
        $this->assertTrue($inventory->revoke($subscriber, $uuid));
        $this->assertSame('', $this->storedPassword($subscriber, $uuid));
        $this->assertSame($account_password, get_userdata($subscriber)->user_pass);

        restore_current_blog();
    }

    private function storeApplicationPassword($user_id, $name, $hash): string
    {
        $uuid = wp_generate_uuid4();
        update_user_meta(
            $user_id,
            WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS,
            [
                [
                    'uuid'      => $uuid,
                    'app_id'    => '',
                    'name'      => $name,
                    'password'  => $hash,
                    'created'   => time(),
                    'last_used' => null,
                    'last_ip'   => null,
                ],
            ]
        );

        return $uuid;
    }

    private function storedPassword($user_id, $uuid): string
    {
        $items = get_user_meta($user_id, WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, true);
        foreach ((array) $items as $item) {
            if (is_array($item) && isset($item['uuid']) && (string) $item['uuid'] === (string) $uuid) {
                return isset($item['password']) ? (string) $item['password'] : '';
            }
        }

        return '';
    }

    private function canChangeNicename($user_id): bool
    {
        $method = new ReflectionMethod(User_History::class, 'current_operator_can_change_nicename');
        $method->setAccessible(true);

        return (bool) $method->invoke(User_History::get_instance(), (int) $user_id);
    }
}
