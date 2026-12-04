<?php

final class InactiveUsersTest extends WP_UnitTestCase
{
    private User_History_Inactive_Users $report;

    protected function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->markTestSkipped('Single-site compatibility test.');
        }

        $this->report = User_History_Inactive_Users::get_instance();
        User_History::get_instance()->activate();
        delete_option(User_History_Login_Tracker::OPTION_KEY);
        $_GET = [];
        $_POST = [];
        $_REQUEST = [];
        wp_set_current_user(0);
    }

    protected function tearDown(): void
    {
        $_GET = [];
        $_POST = [];
        $_REQUEST = [];
        wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_report_includes_never_and_old_logins_and_skips_recent_ones(): void
    {
        $now = 1700000000;
        $days = 90;
        $cutoff = $now - ($days * DAY_IN_SECONDS);

        $never = $this->createUser('subscriber');
        $exact = $this->createUser('subscriber');
        $older = $this->createUser('subscriber');
        $recent = $this->createUser('subscriber');
        $this->forceLogin($never, 'idle-never-user');
        $this->forceLogin($exact, 'idle-exact-user');
        $this->forceLogin($older, 'idle-older-user');
        $this->forceLogin($recent, 'idle-recent-user');
        $this->stamp($exact, $cutoff);
        $this->stamp($older, $cutoff - DAY_IN_SECONDS);
        $this->stamp($recent, $cutoff + 1);

        $rows = $this->report->report($days, $now);
        $ids = $this->ids($rows['rows']);

        $this->assertSame($days, $rows['days']);
        $this->assertContains($never, $ids);
        $this->assertContains($exact, $ids);
        $this->assertContains($older, $ids);
        $this->assertNotContains($recent, $ids);

        $ordered = $this->idsIn($rows['rows'], [$never, $exact, $older]);
        $this->assertSame([$never, $older, $exact], $ordered);

        $exact_row = $this->rowById($rows['rows'], $exact);
        $this->assertSame($days, $exact_row['days_idle']);
        $never_row = $this->rowById($rows['rows'], $never);
        $this->assertSame(0, $never_row['last_login']);
        $this->assertSame(0, $never_row['days_idle']);
    }

    public function test_day_count_only_changes_the_list(): void
    {
        $now = 1700000000;
        $user_id = $this->createUser('subscriber');
        $this->stamp($user_id, $now - (10 * DAY_IN_SECONDS));

        $this->assertNotContains($user_id, $this->ids($this->report->report(30, $now)['rows']));
        $this->assertContains($user_id, $this->ids($this->report->report(5, $now)['rows']));
        $this->assertSame(User_History_Inactive_Users::DEFAULT_DAYS, $this->report->sanitize_days(''));
        $this->assertSame(User_History_Inactive_Users::DEFAULT_DAYS, $this->report->sanitize_days('abc'));
        $this->assertSame(User_History_Inactive_Users::DEFAULT_DAYS, $this->report->sanitize_days('90abc'));
        $this->assertSame(User_History_Inactive_Users::DEFAULT_DAYS, $this->report->sanitize_days(['90']));
        $this->assertSame(1, $this->report->sanitize_days('0'));
        $this->assertSame(1, $this->report->sanitize_days('-4'));
        $this->assertSame(User_History_Inactive_Users::MAX_DAYS, $this->report->sanitize_days('99999'));
        $this->assertSame(90, $this->report->sanitize_days('90'));
    }

    public function test_page_only_looks_and_does_not_change_sign_in(): void
    {
        $admin = $this->createUser('administrator');
        $old = $this->createUser('subscriber');
        $recent = $this->createUser('subscriber');
        $never = $this->createUser('subscriber');
        $this->forceLogin($old, 'shown-idle-user');
        $this->forceLogin($recent, 'hidden-recent-user');
        $this->forceLogin($never, 'shown-never-user');
        $this->stamp($old, time() - (200 * DAY_IN_SECONDS));
        $this->stamp($recent, time());
        $this->seedHistory($old, 'keep-history');

        $before_old = get_user_meta($old, User_History_User_Directory::META_LAST_LOGIN, true);
        $before_recent = get_user_meta($recent, User_History_User_Directory::META_LAST_LOGIN, true);
        $before_never = get_user_meta($never, User_History_User_Directory::META_LAST_LOGIN, true);
        $before_pass = get_userdata($old)->user_pass;
        $history_before = $this->historyCount($old);
        wp_set_current_user($admin);
        $_GET['days'] = '90';

        $this->assertFalse(User_History_Login_Tracker::get_instance()->is_enabled());
        $this->assertNotContains('User_History_Inactive_Users', $this->hookedClasses('wp_login'));
        $this->assertNotContains('User_History_Inactive_Users', $this->hookedClasses('authenticate'));

        $html = $this->renderPage();

        $this->assertStringContainsString('Inactive users', $html);
        $this->assertStringContainsString('This page only looks. It does not change sign-in, lock, email, or disable any account. There is no on/off switch.', $html);
        $this->assertStringContainsString('shown-idle-user', $html);
        $this->assertStringContainsString('shown-never-user', $html);
        $this->assertStringContainsString('Never', $html);
        $this->assertStringNotContainsString('hidden-recent-user', $html);
        $this->assertStringContainsString('method="get"', $html);
        $this->assertStringContainsString('name="days"', $html);
        $this->assertStringContainsString('value="90"', $html);
        $this->assertStringNotContainsString('type="checkbox"', $html);
        $this->assertStringNotContainsString('user_history_toggle_lock', $html);
        $this->assertStringNotContainsString('user_pass', $html);
        $this->assertStringNotContainsString('mailto:', $html);
        $this->assertSame($before_old, get_user_meta($old, User_History_User_Directory::META_LAST_LOGIN, true));
        $this->assertSame($before_recent, get_user_meta($recent, User_History_User_Directory::META_LAST_LOGIN, true));
        $this->assertSame($before_never, get_user_meta($never, User_History_User_Directory::META_LAST_LOGIN, true));
        $this->assertSame('', (string) get_user_meta($old, User_History_Lock::META_KEY, true));
        $this->assertSame($before_pass, get_userdata($old)->user_pass);
        $this->assertSame($history_before, $this->historyCount($old));
        $this->assertFalse(User_History_Login_Tracker::get_instance()->is_enabled());
        $this->assertSame('0', (string) get_option(User_History_Login_Tracker::OPTION_KEY, '0'));
    }

    public function test_unreadable_day_count_uses_the_default_on_the_page(): void
    {
        $admin = $this->createUser('administrator');
        wp_set_current_user($admin);
        $_GET['days'] = 'nope';

        $html = $this->renderPage();

        $this->assertStringContainsString('value="90"', $html);
        $this->assertSame(90, $this->report->requested_days());
    }

    public function test_account_editor_without_manage_user_history_cannot_open_the_page(): void
    {
        $editor = $this->createAccountEditor();
        wp_set_current_user($editor);

        $this->assertTrue(current_user_can('edit_users'));
        $this->assertTrue(current_user_can('list_users'));
        $this->assertFalse(current_user_can(User_History::CLEAR_HISTORY_CAPABILITY));
        $this->assertFalse($this->report->current_operator_can_view());

        try {
            $this->report->render_page();
            $this->fail('The inactive report should stop for an account editor.');
        } catch (WPDieException $exception) {
            $this->assertStringContainsString('not allowed', strtolower($exception->getMessage()));
        }
    }

    public function test_list_users_or_history_capability_alone_cannot_open_the_page(): void
    {
        $lister = $this->createUser('subscriber');
        $lister_user = get_userdata($lister);
        $this->assertInstanceOf(WP_User::class, $lister_user);
        $lister_user->add_cap('list_users');
        wp_set_current_user($lister);

        $this->assertTrue(current_user_can('list_users'));
        $this->assertFalse($this->report->current_operator_can_view());

        $history_only = $this->createUser('subscriber');
        $history_user = get_userdata($history_only);
        $this->assertInstanceOf(WP_User::class, $history_user);
        $history_user->add_cap(User_History::CLEAR_HISTORY_CAPABILITY);
        wp_set_current_user($history_only);

        $this->assertTrue(current_user_can(User_History::CLEAR_HISTORY_CAPABILITY));
        $this->assertFalse(current_user_can('list_users'));
        $this->assertFalse($this->report->current_operator_can_view());

        try {
            $this->report->render_page();
            $this->fail('The inactive report should stop without list_users.');
        } catch (WPDieException $exception) {
            $this->assertStringContainsString('not allowed', strtolower($exception->getMessage()));
        }
    }

    public function test_logged_out_visitor_cannot_view_the_report(): void
    {
        wp_set_current_user(0);

        $this->assertFalse($this->report->current_operator_can_view());
    }

    private function renderPage(): string
    {
        ob_start();
        $this->report->render_page();

        return (string) ob_get_clean();
    }

    private function stamp(int $user_id, int $timestamp): void
    {
        update_user_meta($user_id, User_History_User_Directory::META_LAST_LOGIN, (string) $timestamp);
    }

    private function forceLogin(int $user_id, string $login): void
    {
        global $wpdb;

        $wpdb->update($wpdb->users, ['user_login' => $login], ['ID' => $user_id]);
        clean_user_cache($user_id);
    }

    /**
     * @param array<int,array<string,mixed>> $rows User rows.
     * @return array<int,int>
     */
    private function ids(array $rows): array
    {
        return array_map(
            static function ($row) {
                return (int) $row['id'];
            },
            $rows
        );
    }

    /**
     * @param array<int,array<string,mixed>> $rows User rows.
     * @param array<int,int>                 $wanted User IDs to keep, in report order.
     * @return array<int,int>
     */
    private function idsIn(array $rows, array $wanted): array
    {
        $wanted = array_map('intval', $wanted);
        $ids = [];
        foreach ($rows as $row) {
            $id = (int) $row['id'];
            if (in_array($id, $wanted, true)) {
                $ids[] = $id;
            }
        }

        return $ids;
    }

    /**
     * @param array<int,array<string,mixed>> $rows User rows.
     * @return array<string,mixed>
     */
    private function rowById(array $rows, int $user_id): array
    {
        foreach ($rows as $row) {
            if ((int) $row['id'] === $user_id) {
                return $row;
            }
        }

        $this->fail('Missing user row ' . $user_id);

        return [];
    }

    /**
     * @return array<int,string>
     */
    private function hookedClasses(string $hook): array
    {
        global $wp_filter;

        if (!isset($wp_filter[$hook])) {
            return [];
        }

        $classes = [];
        foreach ($wp_filter[$hook]->callbacks as $callbacks) {
            foreach ($callbacks as $callback) {
                $function = $callback['function'];
                if (is_array($function) && isset($function[0]) && is_object($function[0])) {
                    $classes[] = get_class($function[0]);
                }
            }
        }

        return $classes;
    }

    private function historyCount(int $user_id): int
    {
        global $wpdb;

        return (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$wpdb->prefix}user_history WHERE user_id = %d",
                $user_id
            )
        );
    }

    private function seedHistory(int $user_id, string $marker): void
    {
        global $wpdb;

        $wpdb->insert(
            $wpdb->prefix . 'user_history',
            [
                'user_id'            => $user_id,
                'changed_by'         => $user_id,
                'field_name'         => 'first_name',
                'field_label'        => 'First Name',
                'old_value'          => $marker . '-old',
                'new_value'          => $marker . '-new',
                'search_tokens'      => '',
                'changed_by_details' => '',
                'change_type'        => 'update',
                'created_at'         => current_time('mysql'),
            ]
        );
    }

    private function createUser(string $role): int
    {
        return (int) self::factory()->user->create(['role' => $role]);
    }

    private function createAccountEditor(): int
    {
        $editor = $this->createUser('editor');
        $user = get_userdata($editor);
        $this->assertInstanceOf(WP_User::class, $user);
        $user->add_cap('edit_users');
        $user->add_cap('list_users');

        return $editor;
    }
}
