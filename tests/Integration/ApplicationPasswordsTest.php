<?php

final class ApplicationPasswordsTest extends WP_Ajax_UnitTestCase
{
    private const SECRET_HASH = 'uh-app-hash-do-not-render-9f3a7c2e';

    private User_History $plugin;

    private User_History_Application_Passwords $inventory;

    protected function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->markTestSkipped('Single-site compatibility test.');
        }

        if (!class_exists('WP_Application_Passwords')) {
            $this->markTestSkipped('WordPress application passwords are required.');
        }

        $this->plugin = User_History::get_instance();
        $this->plugin->activate();
        $this->inventory = User_History_Application_Passwords::get_instance($this->plugin);
        delete_option(User_History_Edit_Matrix::OPTION_ENABLED);
        delete_option(User_History_Edit_Matrix::OPTION_MATRIX);
    }

    protected function tearDown(): void
    {
        $_POST = [];
        $_GET = [];
        remove_role('account_manager');
        remove_all_filters('wp_is_application_passwords_available');
        delete_option(User_History_Edit_Matrix::OPTION_ENABLED);
        delete_option(User_History_Edit_Matrix::OPTION_MATRIX);
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_sessions_tab_lists_existing_passwords_without_the_secret(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        $uuid = $this->storeApplicationPassword(
            $subject,
            'Warehouse "iPad" & Co',
            self::SECRET_HASH,
            time() - DAY_IN_SECONDS,
            time() - HOUR_IN_SECONDS,
            '198.51.100.20'
        );

        wp_set_current_user($administrator);
        $before = get_user_meta($subject, WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, true);
        $items = $this->inventory->public_items($subject);
        $html = $this->inventory->render_for_user(get_userdata($subject));
        $sessions = User_History_Login_Tracker::get_instance($this->plugin)->render_sessions_tab(get_userdata($subject), []);
        $after = get_user_meta($subject, WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, true);

        $this->assertSame($before, $after);
        $this->assertCount(1, $items);
        $this->assertSame($uuid, $items[0]['uuid']);
        $this->assertSame('Warehouse "iPad" & Co', $items[0]['name']);
        $this->assertSame('198.51.100.20', $items[0]['last_ip']);
        $this->assertArrayNotHasKey('password', $items[0]);
        $this->assertStringContainsString('Application Passwords', $html);
        $this->assertStringContainsString('does not create a new one', $html);
        $this->assertStringContainsString('Warehouse &quot;iPad&quot; &amp; Co', $html);
        $this->assertStringContainsString('198.51.100.20', $html);
        $this->assertStringContainsString('data-uuid="' . $uuid . '"', $html);
        $this->assertStringContainsString('user-history-revoke-app-password', $html);
        $this->assertStringContainsString('type="button"', $html);
        $this->assertStringNotContainsString(self::SECRET_HASH, $html);
        $this->assertStringNotContainsString('ipinfo.io', $html);
        $this->assertStringContainsString('id="user-history-app-passwords"', $sessions);
        $this->assertStringNotContainsString(self::SECRET_HASH, $sessions);
        $this->assertSame(0, (int) get_option('user_history_retention_days', 0));
    }

    public function test_listing_still_works_when_wordpress_will_not_create_passwords(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        $this->storeApplicationPassword($subject, 'Existing reader', self::SECRET_HASH, time(), 0, '');
        add_filter('wp_is_application_passwords_available', '__return_false');

        wp_set_current_user($administrator);
        $html = $this->inventory->render_for_user(get_userdata($subject));

        $this->assertStringContainsString('Existing reader', $html);
        $this->assertStringNotContainsString(self::SECRET_HASH, $html);
        $this->assertFalse(wp_is_application_passwords_available());
    }

    public function test_subscriber_does_not_see_or_revoke_passwords_and_can_still_edit_own_nicename(): void
    {
        [$administrator, $subject] = $this->createAdministratorAndSubject();
        unset($administrator);
        $uuid = $this->storeApplicationPassword($subject, 'Phone backup', self::SECRET_HASH, time(), time(), '203.0.113.10');
        $nicename = get_userdata($subject)->user_nicename;

        wp_set_current_user($subject);
        $html = User_History_Login_Tracker::get_instance($this->plugin)->render_sessions_tab(get_userdata($subject), []);

        $this->assertFalse($this->inventory->current_operator_can_manage($subject));
        $this->assertSame('', $this->inventory->render_for_user(get_userdata($subject)));
        $this->assertStringNotContainsString('Application Passwords', $html);
        $this->assertStringNotContainsString('Phone backup', $html);
        $this->assertStringNotContainsString(self::SECRET_HASH, $html);
        $this->assertTrue($this->canChangeNicename($subject));

        $response = $this->revokeOverAjax($subject, $uuid);
        $this->assertFalse($response['success']);
        $this->assertSame(self::SECRET_HASH, $this->storedPassword($subject, $uuid));
        $this->assertSame($nicename, get_userdata($subject)->user_nicename);
    }

    public function test_revoke_removes_one_password_and_records_the_name_without_the_secret(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $subject = self::factory()->user->create(
            [
                'role'       => 'subscriber',
                'user_pass'  => 'subject-account-password',
                'user_email' => 'app-password-subject@example.com',
            ]
        );
        $account_password = get_userdata($subject)->user_pass;
        $keep = $this->storeApplicationPassword($subject, 'Nightly sync', 'uh-app-hash-keep-bbbbbbbb', time() - 50, 0, '');
        $drop = $this->storeApplicationPassword($subject, 'Warehouse iPad', self::SECRET_HASH, time(), time() - 10, '198.51.100.21');

        wp_set_current_user($administrator);
        $result = $this->inventory->revoke($subject, strtoupper($drop));

        $this->assertTrue($result);
        $this->assertSame('', $this->storedPassword($subject, $drop));
        $this->assertSame('uh-app-hash-keep-bbbbbbbb', $this->storedPassword($subject, $keep));
        $this->assertSame($account_password, get_userdata($subject)->user_pass);
        $this->assertSame('app-password-subject@example.com', get_userdata($subject)->user_email);

        $rows = $this->historyRows($subject);
        $this->assertCount(1, $rows);
        $this->assertSame('application_password', $rows[0]['field_name']);
        $this->assertSame('delete', $rows[0]['change_type']);
        $this->assertSame((string) $administrator, (string) $rows[0]['changed_by']);
        $this->assertSame('', $rows[0]['search_tokens']);
        $this->assertStringNotContainsString('Warehouse iPad', $rows[0]['old_value']);
        $this->assertStringNotContainsString(self::SECRET_HASH, $rows[0]['old_value']);
        $this->assertStringNotContainsString(self::SECRET_HASH, $rows[0]['new_value']);
        $this->assertStringNotContainsString(self::SECRET_HASH, (string) $rows[0]['changed_by_details']);

        $entry = (object) $rows[0];
        $this->assertSame('Warehouse iPad', $this->plugin->get_history_row_display_value($entry, 'old'));
        $this->assertSame('Revoked', $this->plugin->get_history_row_display_value($entry, 'new'));

        $this->openUsersScreen();
        $this->assertNotContains($subject, $this->searchUserIds('Warehouse iPad'));
        $this->assertNotContains($subject, $this->searchUserIds(self::SECRET_HASH));

        $response = $this->revokeOverAjax($subject, $keep);
        $this->assertTrue($response['success']);
        $this->assertSame(0, $response['data']['remaining']);
        $this->assertSame([], $this->inventory->public_items($subject));
        $this->assertStringContainsString('No application passwords.', $this->inventory->render_for_user(get_userdata($subject)));
    }

    public function test_invalid_or_unauthorized_revoke_leaves_the_password_in_place(): void
    {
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
        $subject = self::factory()->user->create(['role' => 'subscriber']);
        $uuid = $this->storeApplicationPassword($subject, 'Register app', self::SECRET_HASH, time(), 0, '192.0.2.15');

        wp_set_current_user($manager);
        $this->assertTrue(is_wp_error($this->inventory->revoke($subject, 'not-a-uuid')));
        $this->assertTrue(is_wp_error($this->inventory->revoke($subject, wp_generate_uuid4())));
        $this->assertSame(self::SECRET_HASH, $this->storedPassword($subject, $uuid));

        wp_set_current_user($author);
        $this->assertFalse($this->inventory->current_operator_can_manage($subject));
        $this->assertSame('', $this->inventory->render_for_user(get_userdata($subject)));
        $denied = $this->revokeOverAjax($subject, $uuid);
        $this->assertFalse($denied['success']);
        $this->assertSame(self::SECRET_HASH, $this->storedPassword($subject, $uuid));

        wp_set_current_user($manager);
        $_POST = [
            'nonce'   => 'not-a-nonce',
            'user_id' => $subject,
            'uuid'    => $uuid,
        ];
        try {
            $this->_handleAjax(User_History_Application_Passwords::REVOKE_ACTION);
            $decoded = json_decode($this->_last_response, true);
            $this->assertTrue(!is_array($decoded) || empty($decoded['success']));
        } catch (WPAjaxDieStopException $exception) {
            $this->assertStringContainsString('1', $exception->getMessage());
        } catch (WPAjaxDieContinueException $exception) {
            $decoded = json_decode($this->_last_response, true);
            $this->assertTrue(!is_array($decoded) || empty($decoded['success']));
        }
        $this->assertSame(self::SECRET_HASH, $this->storedPassword($subject, $uuid));

        $allowed = $this->revokeOverAjax($subject, $uuid);
        $this->assertTrue($allowed['success']);
        $this->assertSame('', $this->storedPassword($subject, $uuid));
    }

    public function test_enabled_edit_matrix_blocks_listing_and_revoke(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        $uuid = $this->storeApplicationPassword($subscriber, 'Matrix secret app', self::SECRET_HASH, time(), 0, '');

        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '1');
        update_option(
            User_History_Edit_Matrix::OPTION_MATRIX,
            [
                'administrator' => ['administrator', 'editor'],
                'editor'        => [],
                'author'        => [],
                'contributor'   => [],
                'subscriber'    => [],
            ]
        );

        wp_set_current_user($administrator);
        $this->assertFalse(current_user_can('edit_user', $subscriber));
        $this->assertSame('', $this->inventory->render_for_user(get_userdata($subscriber)));
        $this->assertStringNotContainsString(
            'Matrix secret app',
            User_History_Login_Tracker::get_instance($this->plugin)->render_sessions_tab(get_userdata($subscriber), [])
        );

        $blocked = $this->revokeOverAjax($subscriber, $uuid);
        $this->assertFalse($blocked['success']);
        $this->assertSame(self::SECRET_HASH, $this->storedPassword($subscriber, $uuid));
        $this->assertSame([], $this->historyRows($subscriber));

        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '0');
        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertStringContainsString('Matrix secret app', $this->inventory->render_for_user(get_userdata($subscriber)));
        $this->assertTrue($this->inventory->revoke($subscriber, $uuid));
        $this->assertSame('', $this->storedPassword($subscriber, $uuid));
    }

    /**
     * @return array{0:int,1:int}
     */
    private function createAdministratorAndSubject(): array
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $subject = self::factory()->user->create(['role' => 'subscriber']);

        return [$administrator, $subject];
    }

    private function storeApplicationPassword($user_id, $name, $hash, $created, $last_used, $last_ip): string
    {
        $uuid = wp_generate_uuid4();
        $existing = get_user_meta($user_id, WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, true);
        if (!is_array($existing)) {
            $existing = [];
        }

        $existing[] = [
            'uuid'      => $uuid,
            'app_id'    => '',
            'name'      => $name,
            'password'  => $hash,
            'created'   => (int) $created,
            'last_used' => $last_used ? (int) $last_used : null,
            'last_ip'   => $last_ip !== '' ? $last_ip : null,
        ];
        update_user_meta($user_id, WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, $existing);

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

    private function historyRows($user_id): array
    {
        global $wpdb;

        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT field_name, old_value, new_value, change_type, search_tokens, changed_by, changed_by_details FROM ' . $wpdb->prefix . User_History::TABLE_NAME . ' WHERE user_id = %d AND field_name = %s ORDER BY id ASC',
                (int) $user_id,
                'application_password'
            ),
            ARRAY_A
        );

        return is_array($rows) ? $rows : [];
    }

    private function revokeOverAjax($user_id, $uuid): array
    {
        $this->_last_response = '';
        $_POST = [
            'action'  => User_History_Application_Passwords::REVOKE_ACTION,
            'nonce'   => wp_create_nonce(User_History_Application_Passwords::REVOKE_NONCE),
            'user_id' => (int) $user_id,
            'uuid'    => (string) $uuid,
        ];

        try {
            $this->_handleAjax(User_History_Application_Passwords::REVOKE_ACTION);
        } catch (WPAjaxDieContinueException $exception) {
            unset($exception);
        }

        $response = json_decode($this->_last_response, true);
        $this->assertIsArray($response);

        return $response;
    }

    private function canChangeNicename($user_id): bool
    {
        $method = new ReflectionMethod(User_History::class, 'current_operator_can_change_nicename');
        $method->setAccessible(true);

        return (bool) $method->invoke($this->plugin, (int) $user_id);
    }

    private function searchUserIds($term): array
    {
        $query = new WP_User_Query(
            [
                'search'         => '*' . $term . '*',
                'search_columns' => ['user_email'],
                'fields'         => 'ID',
                'number'         => 100,
                'count_total'    => false,
            ]
        );

        return array_map('intval', (array) $query->get_results());
    }

    private function openUsersScreen(): void
    {
        require_once ABSPATH . 'wp-admin/includes/class-wp-screen.php';
        require_once ABSPATH . 'wp-admin/includes/screen.php';

        set_current_screen('users');
        $GLOBALS['pagenow'] = 'users.php';
    }
}
