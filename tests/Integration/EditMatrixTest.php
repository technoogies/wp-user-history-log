<?php

final class EditMatrixTest extends WP_UnitTestCase
{
    private User_History $plugin;

    private User_History_Edit_Matrix $matrix;

    protected function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->markTestSkipped('Single-site compatibility test.');
        }

        $this->plugin = User_History::get_instance();
        $this->plugin->activate();
        $this->matrix = User_History_Edit_Matrix::get_instance();
        $this->resetMatrix();
    }

    protected function tearDown(): void
    {
        $this->resetMatrix();
        remove_role('account_manager');
        remove_role('matrix_new');
        remove_all_filters('user_history_edit_matrix_denies');
        $_POST = [];
        wp_set_current_user(0);
        if (function_exists('set_current_screen')) {
            set_current_screen('front');
        }
        parent::tearDown();
    }

    public function test_matrix_is_off_and_keeps_wordpress_editing_until_an_admin_changes_it(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        wp_set_current_user($administrator);

        $this->assertFalse($this->matrix->is_enabled());
        $this->assertSame('0', (string) get_option(User_History_Edit_Matrix::OPTION_ENABLED, '0'));
        $this->assertFalse($this->matrix->denies($administrator, $subscriber));
        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertTrue(current_user_can('delete_user', $subscriber));
        $this->assertTrue($this->matrix->user_may_edit($administrator, $subscriber));
        $this->assertSame(0, (int) get_option('user_history_retention_days', 0));

        update_option(
            User_History_Edit_Matrix::OPTION_MATRIX,
            [
                'administrator' => ['administrator', 'editor'],
            ]
        );

        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertFalse($this->matrix->pair_is_checked('administrator', 'subscriber'));
    }

    public function test_profile_and_users_screens_follow_an_enabled_matrix(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $author = self::factory()->user->create(['role' => 'author']);
        $subscriber = self::factory()->user->create(
            [
                'role'          => 'subscriber',
                'user_nicename' => 'matrix-subscriber',
                'user_email'    => 'matrix.subscriber@example.com',
            ]
        );
        $this->pinNicename($administrator, 'matrix-admin');
        $this->pinNicename($author, 'matrix-author');
        $this->pinNicename($subscriber, 'matrix-subscriber');
        $subscriber_email = get_userdata($subscriber)->user_email;

        $this->enableMatrix(
            [
                'administrator' => ['administrator', 'editor', 'author', 'contributor'],
                'editor'        => ['subscriber'],
                'author'        => ['author'],
                'contributor'   => [],
                'subscriber'    => [],
            ]
        );
        wp_set_current_user($administrator);

        $this->assertFalse(current_user_can('edit_user', $subscriber));
        $this->assertFalse(current_user_can('delete_user', $subscriber));
        $this->assertFalse(current_user_can('promote_user', $subscriber));
        $this->assertFalse($this->matrix->user_may_edit($administrator, $subscriber));
        $this->assertTrue(current_user_can('edit_user', $author));
        $this->assertTrue(current_user_can('edit_user', $administrator));
        $this->assertStringNotContainsString('user-edit.php', $this->usersColumn($subscriber));
        $this->assertStringNotContainsString('action=delete', $this->usersColumn($subscriber));
        $this->assertStringContainsString('user-edit.php', $this->usersColumn($author));

        $this->assertFalse($this->canChangeNicename($subscriber));
        $_POST['user_nicename'] = 'admin-changed-subscriber';
        $errors = new WP_Error();
        $this->plugin->validate_nicename_submission($errors, true, get_userdata($subscriber));
        $this->assertContains('user_nicename_permission', $errors->get_error_codes());
        $this->plugin->save_nicename_field($subscriber);
        $this->assertSame('matrix-subscriber', get_userdata($subscriber)->user_nicename);

        $this->assertTrue($this->canChangeNicename($author));
        $_POST['user_nicename'] = 'admin-changed-author';
        $errors = new WP_Error();
        $this->plugin->validate_nicename_submission($errors, true, get_userdata($author));
        $this->assertEmpty($errors->get_error_codes());
        $this->plugin->save_nicename_field($author);
        $this->assertSame('admin-changed-author', get_userdata($author)->user_nicename);

        $_POST['user_nicename'] = 'admin-self-nicename';
        $errors = new WP_Error();
        $this->plugin->validate_nicename_submission($errors, true, get_userdata($administrator));
        $this->assertEmpty($errors->get_error_codes());
        $this->plugin->save_nicename_field($administrator);
        $this->assertSame('admin-self-nicename', get_userdata($administrator)->user_nicename);

        ob_start();
        $this->plugin->render_nicename_field(get_userdata($administrator));
        $own_field = ob_get_clean();
        $this->assertStringContainsString('user-history-nicename-wrap', $own_field);
        $this->assertStringContainsString('name="user_nicename"', $own_field);

        wp_set_current_user($subscriber);
        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertFalse(current_user_can('edit_user', $author));
        $this->assertTrue($this->canChangeNicename($subscriber));
        $this->assertFalse($this->canChangeNicename($author));

        ob_start();
        $this->plugin->render_nicename_field(get_userdata($subscriber));
        $subscriber_field = ob_get_clean();
        $this->assertStringContainsString('name="user_nicename"', $subscriber_field);

        $_POST['user_nicename'] = 'subscriber-self-chosen';
        $_POST['email'] = 'hijack@example.com';
        $_POST['role'] = 'administrator';
        $errors = new WP_Error();
        $this->plugin->validate_nicename_submission($errors, true, get_userdata($subscriber));
        $this->assertEmpty($errors->get_error_codes());
        $this->plugin->save_nicename_field($subscriber);

        $saved = get_userdata($subscriber);
        $this->assertSame('subscriber-self-chosen', $saved->user_nicename);
        $this->assertSame($subscriber_email, $saved->user_email);
        $this->assertSame('subscriber', $saved->roles[0]);
        $this->assertFalse(user_can($subscriber, 'edit_users'));
    }

    public function test_checked_box_does_not_grant_edit_access_to_a_role_without_it(): void
    {
        $editor = self::factory()->user->create(['role' => 'editor']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        $this->enableMatrix(
            [
                'administrator' => ['administrator', 'editor', 'author', 'contributor', 'subscriber'],
                'editor'        => ['subscriber', 'editor', 'author', 'contributor', 'administrator'],
                'subscriber'    => [],
            ]
        );
        wp_set_current_user($editor);

        $this->assertFalse(current_user_can('edit_users'));
        $this->assertFalse(current_user_can('edit_user', $subscriber));
        $this->assertFalse($this->matrix->user_may_edit($editor, $subscriber));
        $this->assertFalse($this->canChangeNicename($subscriber));
    }

    public function test_account_editor_can_change_allowed_nicenames_only(): void
    {
        $this->registerAccountManagerRole();
        $manager = self::factory()->user->create(['role' => 'account_manager']);
        $author = self::factory()->user->create(['role' => 'author']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        $this->pinNicename($manager, 'matrix-manager');
        $this->pinNicename($author, 'matrix-managed-author');
        $this->pinNicename($subscriber, 'matrix-managed-subscriber');
        $this->enableMatrix(
            [
                'account_manager' => ['author', 'account_manager'],
                'author'          => ['author'],
                'subscriber'      => [],
            ]
        );
        wp_set_current_user($manager);

        $this->assertTrue(current_user_can('edit_users'));
        $this->assertFalse(in_array('administrator', (array) wp_get_current_user()->roles, true));
        $this->assertTrue(current_user_can('edit_user', $author));
        $this->assertFalse(current_user_can('edit_user', $subscriber));
        $this->assertTrue($this->canChangeNicename($author));
        $this->assertFalse($this->canChangeNicename($subscriber));
        $this->assertTrue($this->canChangeNicename($manager));

        $_POST['user_nicename'] = 'manager-changed-author';
        $errors = new WP_Error();
        $this->plugin->validate_nicename_submission($errors, true, get_userdata($author));
        $this->assertEmpty($errors->get_error_codes());
        $this->plugin->save_nicename_field($author);
        $this->assertSame('manager-changed-author', get_userdata($author)->user_nicename);

        $_POST['user_nicename'] = 'manager-changed-subscriber';
        $this->plugin->save_nicename_field($subscriber);
        $this->assertSame('matrix-managed-subscriber', get_userdata($subscriber)->user_nicename);
    }

    public function test_every_role_on_the_account_must_be_allowed(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $both = self::factory()->user->create(['role' => 'subscriber']);
        get_userdata($both)->add_role('author');
        $this->enableMatrix(
            [
                'administrator' => ['author', 'editor', 'administrator'],
                'author'        => ['author'],
                'subscriber'    => [],
            ]
        );
        wp_set_current_user($administrator);

        $this->assertContains('subscriber', get_userdata($both)->roles);
        $this->assertContains('author', get_userdata($both)->roles);
        $this->assertTrue($this->matrix->denies($administrator, $both));
        $this->assertFalse(current_user_can('edit_user', $both));
    }

    public function test_roles_missing_from_the_saved_matrix_keep_wordpress_rules(): void
    {
        add_role(
            'matrix_new',
            'Matrix New',
            [
                'read'       => true,
                'list_users' => true,
                'edit_users' => true,
            ]
        );
        $helper = self::factory()->user->create(['role' => 'matrix_new']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        $roleless = self::factory()->user->create(['role' => 'subscriber']);
        get_userdata($roleless)->set_role('');
        $administrator = self::factory()->user->create(['role' => 'administrator']);

        $this->enableMatrix(
            [
                'administrator' => ['administrator', 'editor'],
                'editor'        => [],
                'author'        => [],
                'contributor'   => [],
                'subscriber'    => [],
            ]
        );

        wp_set_current_user($helper);
        $this->assertTrue(current_user_can('edit_user', $subscriber));

        wp_set_current_user($administrator);
        $this->assertFalse(current_user_can('edit_user', $subscriber));
        $this->assertSame([], get_userdata($roleless)->roles);
        $this->assertTrue(current_user_can('edit_user', $roleless));
    }

    public function test_denial_filter_cannot_turn_the_matrix_on_or_block_self_edits(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $subscriber = self::factory()->user->create(['role' => 'subscriber']);
        add_filter('user_history_edit_matrix_denies', '__return_true');
        wp_set_current_user($administrator);

        $this->assertFalse($this->matrix->denies($administrator, $subscriber));
        $this->assertTrue(current_user_can('edit_user', $subscriber));

        $this->enableMatrix(
            [
                'administrator' => ['administrator', 'editor', 'author', 'contributor', 'subscriber'],
            ]
        );

        $this->assertTrue($this->matrix->denies($administrator, $subscriber));
        $this->assertFalse(current_user_can('edit_user', $subscriber));

        wp_set_current_user($subscriber);
        $this->assertFalse($this->matrix->denies($subscriber, $subscriber));
        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertTrue($this->canChangeNicename($subscriber));
    }

    public function test_save_requires_manage_user_history_and_manage_options(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $editor = self::factory()->user->create(['role' => 'editor']);
        $editor_user = get_userdata($editor);
        $editor_user->add_cap(User_History::CLEAR_HISTORY_CAPABILITY);
        $stored = [
            'administrator' => ['editor'],
        ];
        update_option(User_History_Edit_Matrix::OPTION_MATRIX, $stored);
        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '1');

        wp_set_current_user($editor);
        $this->assertFalse($this->matrix->current_operator_can_save());
        $this->assertSame($stored, $this->matrix->sanitize_matrix(['administrator' => ['subscriber' => '1']]));
        $this->assertSame('1', $this->matrix->sanitize_enabled('0'));

        wp_set_current_user($administrator);
        $this->assertTrue($this->matrix->current_operator_can_save());
        $clean = $this->matrix->sanitize_matrix(['administrator' => ['subscriber' => '1']]);
        $this->assertContains('subscriber', $clean['administrator']);
        $this->assertNotContains('editor', $clean['administrator']);
        $this->assertSame('0', $this->matrix->sanitize_enabled('0'));
        $this->assertSame('1', $this->matrix->sanitize_enabled('1'));
    }

    public function test_settings_screen_explains_the_off_default_and_nicename_rule(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        wp_set_current_user($administrator);
        if (!function_exists('settings_fields')) {
            require_once ABSPATH . 'wp-admin/includes/template.php';
        }
        $this->matrix->register_settings();

        ob_start();
        $this->matrix->render_page();
        $html = ob_get_clean();

        $this->assertStringContainsString('Who Can Edit Whom', $html);
        $this->assertStringContainsString('Off by default', $html);
        $this->assertStringContainsString('every box starts unchecked', $html);
        $this->assertStringContainsString('Nicename stays under Nickname', $html);
        $this->assertStringContainsString('name="user_history_edit_matrix_enabled"', $html);
        $this->assertStringContainsString('name="user_history_edit_matrix[administrator][subscriber]"', $html);
        $this->assertStringContainsString('Allow Administrator to edit Subscriber', $html);
        $this->assertDoesNotMatchRegularExpression('/name="user_history_edit_matrix_enabled"[^>]*checked=/', $html);
        $this->assertDoesNotMatchRegularExpression(
            '/name="user_history_edit_matrix\[[^\]]+\]\[[^\]]+\]"[^>]*checked=/',
            $html
        );
        $this->assertFalse(get_option(User_History_Edit_Matrix::OPTION_MATRIX, false));
    }

    public function test_unsaved_matrix_starts_unchecked_and_a_saved_matrix_is_kept(): void
    {
        $administrator = self::factory()->user->create(['role' => 'administrator']);
        $subscriber = self::factory()->user->create(
            [
                'role'       => 'subscriber',
                'user_email' => 'matrix.unchecked@example.com',
            ]
        );
        $this->pinNicename($subscriber, 'matrix-unchecked-subscriber');
        wp_set_current_user($administrator);

        $this->assertFalse($this->matrix->is_enabled());
        $this->assertFalse($this->matrix->pair_is_checked('administrator', 'subscriber'));
        $this->assertFalse($this->matrix->pair_is_checked('subscriber', 'administrator'));
        $this->assertFalse(get_option(User_History_Edit_Matrix::OPTION_MATRIX, false));
        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertTrue($this->matrix->user_may_edit($administrator, $subscriber));

        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '1');
        $this->assertTrue($this->matrix->is_enabled());
        $this->assertFalse($this->matrix->denies($administrator, $subscriber));
        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertFalse($this->matrix->pair_is_checked('administrator', 'subscriber'));
        $this->assertFalse(get_option(User_History_Edit_Matrix::OPTION_MATRIX, false));

        $stored = [
            'administrator' => ['subscriber'],
            'editor'        => [],
            'author'        => [],
            'contributor'   => [],
            'subscriber'    => [],
        ];
        update_option(User_History_Edit_Matrix::OPTION_MATRIX, $stored);
        $this->assertTrue($this->matrix->pair_is_checked('administrator', 'subscriber'));
        $this->assertFalse($this->matrix->pair_is_checked('administrator', 'editor'));

        add_role('matrix_new', 'Matrix New', ['read' => true]);
        $this->assertTrue($this->matrix->pair_is_checked('matrix_new', 'subscriber'));
        $this->assertFalse($this->matrix->pair_is_checked('administrator', 'matrix_new'));
        $this->assertSame($stored, get_option(User_History_Edit_Matrix::OPTION_MATRIX, false));
        $new_user = self::factory()->user->create(['role' => 'matrix_new']);
        $this->assertFalse($this->matrix->denies($administrator, $new_user));
        $this->assertTrue(current_user_can('edit_user', $new_user));

        if (!function_exists('settings_fields')) {
            require_once ABSPATH . 'wp-admin/includes/template.php';
        }
        $this->matrix->register_settings();
        ob_start();
        $this->matrix->render_page();
        $saved_html = ob_get_clean();

        $this->assertMatchesRegularExpression(
            '/name="user_history_edit_matrix\[administrator\]\[subscriber\]"[^>]*checked=/',
            $saved_html
        );
        $this->assertDoesNotMatchRegularExpression(
            '/name="user_history_edit_matrix\[administrator\]\[editor\]"[^>]*checked=/',
            $saved_html
        );
        $this->assertSame($stored, get_option(User_History_Edit_Matrix::OPTION_MATRIX, false));
        $this->assertTrue(current_user_can('edit_user', $subscriber));
        $this->assertTrue(current_user_can('edit_user', $administrator));

        $editor = self::factory()->user->create(['role' => 'editor']);
        $this->assertFalse(current_user_can('edit_user', $editor));

        $empty = [
            'administrator' => [],
            'editor'        => [],
            'author'        => [],
            'contributor'   => [],
            'subscriber'    => [],
        ];
        update_option(User_History_Edit_Matrix::OPTION_MATRIX, $empty);
        $this->assertFalse(current_user_can('edit_user', $subscriber));
        $this->assertTrue(current_user_can('edit_user', $administrator));

        wp_set_current_user($subscriber);
        $this->assertFalse($this->matrix->denies($subscriber, $subscriber));
        $this->assertTrue($this->canChangeNicename($subscriber));
        $_POST['user_nicename'] = 'subscriber-own-nicename';
        $errors = new WP_Error();
        $this->plugin->validate_nicename_submission($errors, true, get_userdata($subscriber));
        $this->assertEmpty($errors->get_error_codes());
        $this->plugin->save_nicename_field($subscriber);
        $this->assertSame('subscriber-own-nicename', get_userdata($subscriber)->user_nicename);
    }

    /**
     * @param array<string,array<int,string>> $matrix
     */
    private function enableMatrix(array $matrix): void
    {
        update_option(User_History_Edit_Matrix::OPTION_ENABLED, '1');
        update_option(User_History_Edit_Matrix::OPTION_MATRIX, $matrix);
    }

    private function resetMatrix(): void
    {
        delete_option(User_History_Edit_Matrix::OPTION_ENABLED);
        delete_option(User_History_Edit_Matrix::OPTION_MATRIX);
    }

    private function canChangeNicename($user_id): bool
    {
        $method = new ReflectionMethod(User_History::class, 'current_operator_can_change_nicename');
        $method->setAccessible(true);

        return (bool) $method->invoke($this->plugin, (int) $user_id);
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

    private function registerAccountManagerRole(): void
    {
        add_role(
            'account_manager',
            'Account Manager',
            [
                'read'         => true,
                'list_users'   => true,
                'edit_users'   => true,
                'delete_users' => true,
            ]
        );
    }

    private function usersColumn(int $user_id): string
    {
        $this->openUsersScreen();
        $_SERVER['REQUEST_URI'] = '/wp-admin/users.php';

        if (!class_exists('WP_List_Table')) {
            require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
        }
        if (!class_exists('WP_Users_List_Table')) {
            require_once ABSPATH . 'wp-admin/includes/class-wp-users-list-table.php';
        }

        $table = new WP_Users_List_Table(['screen' => 'users']);
        $user = get_userdata($user_id);
        $this->assertInstanceOf(WP_User::class, $user);

        $row = $table->single_row($user);

        return is_string($row) ? $row : '';
    }

    private function openUsersScreen(): void
    {
        require_once ABSPATH . 'wp-admin/includes/class-wp-screen.php';
        require_once ABSPATH . 'wp-admin/includes/screen.php';

        set_current_screen('users');
        $GLOBALS['pagenow'] = 'users.php';
    }
}
