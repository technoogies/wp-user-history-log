<?php

/**
 * Optional "who can edit whom" matrix.
 *
 * Off until an administrator turns it on. Until the matrix has been saved,
 * every box starts unchecked and WordPress still decides who can edit users.
 * Saving with the switch on applies the boxes left unchecked. A checked box
 * does not grant edit_users. An unchecked box blocks edit, delete, promote,
 * and remove for that role pair. A matrix an admin already saved is not
 * rewritten until they save again. A user can always edit their own profile,
 * so nicename self-edits stay available. On multisite, a super admin can
 * still edit every user.
 */

if (!defined('ABSPATH')) {
    exit;
}

class User_History_Edit_Matrix {

    const MENU_SLUG = 'user-history-edit-matrix';
    const OPTION_GROUP = 'user_history_edit_matrix_settings';
    const OPTION_ENABLED = 'user_history_edit_matrix_enabled';
    const OPTION_MATRIX = 'user_history_edit_matrix';

    /**
     * Meta capabilities this matrix may deny. It never grants them.
     *
     * @var array<int,string>
     */
    private static $governed_caps = [
        'edit_user',
        'delete_user',
        'promote_user',
        'remove_user',
    ];

    /**
     * @var self|null
     */
    private static $instance = null;

    /**
     * @var bool
     */
    private $filtering = false;

    /**
     * @var bool
     */
    private $settings_registered = false;

    /**
     * @return self
     */
    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    private function __construct() {
        add_filter('map_meta_cap', [$this, 'filter_map_meta_cap'], 99, 4);
        add_action('admin_init', [$this, 'register_settings']);
        add_filter('option_page_capability_' . self::OPTION_GROUP, [$this, 'settings_capability']);
    }

    /**
     * Same capability as the rest of the User History menu.
     *
     * @return string
     */
    public function settings_capability() {
        return User_History::CLEAR_HISTORY_CAPABILITY;
    }

    /**
     * Changing the matrix can lock an administrator out of user editing.
     *
     * @return bool
     */
    public function current_operator_can_save() {
        return current_user_can(User_History::CLEAR_HISTORY_CAPABILITY)
            && current_user_can('manage_options');
    }

    /**
     * @return bool
     */
    public function is_enabled() {
        return $this->option_flag_is_enabled(get_option(self::OPTION_ENABLED, '0'));
    }

    /**
     * Register the Settings API fields. The enable flag defaults to off.
     */
    public function register_settings() {
        if ($this->settings_registered) {
            return;
        }
        $this->settings_registered = true;

        register_setting(
            self::OPTION_GROUP,
            self::OPTION_ENABLED,
            [
                'type'              => 'string',
                'sanitize_callback' => [$this, 'sanitize_enabled'],
                'default'           => '0',
                'show_in_rest'      => false,
            ]
        );

        register_setting(
            self::OPTION_GROUP,
            self::OPTION_MATRIX,
            [
                'type'              => 'array',
                'sanitize_callback' => [$this, 'sanitize_matrix'],
                'default'           => [],
                'show_in_rest'      => false,
            ]
        );

        add_settings_section(
            'user_history_edit_matrix_main',
            __('Role matrix', 'user-history'),
            [$this, 'render_section'],
            self::MENU_SLUG
        );

        add_settings_field(
            self::OPTION_ENABLED,
            __('Use this matrix', 'user-history'),
            [$this, 'render_enabled_field'],
            self::MENU_SLUG,
            'user_history_edit_matrix_main'
        );

        add_settings_field(
            self::OPTION_MATRIX,
            __('Who can edit whom', 'user-history'),
            [$this, 'render_matrix_field'],
            self::MENU_SLUG,
            'user_history_edit_matrix_main'
        );
    }

    /**
     * @param mixed $value Submitted flag.
     * @return string
     */
    public function sanitize_enabled($value) {
        if (!$this->current_operator_can_save()) {
            return $this->option_flag_is_enabled(get_option(self::OPTION_ENABLED, '0')) ? '1' : '0';
        }

        return $this->option_flag_is_enabled($value) ? '1' : '0';
    }

    /**
     * Store an explicit allow-list for roles that exist now.
     *
     * Roles created later are left to WordPress until this screen is saved again.
     * A role with an empty list is blocked from editing those roles. Missing
     * input means every box was unchecked, not "keep the previous matrix".
     *
     * @param mixed $value Submitted rows.
     * @return array<string,array<int,string>>|mixed
     */
    public function sanitize_matrix($value) {
        if (!$this->current_operator_can_save()) {
            return get_option(self::OPTION_MATRIX, false);
        }

        $roles = $this->role_slugs();
        $submitted = is_array($value) ? $value : [];
        $clean = [];

        foreach ($roles as $actor) {
            $clean[$actor] = [];
            $row = (isset($submitted[$actor]) && is_array($submitted[$actor])) ? $submitted[$actor] : [];
            foreach ($roles as $target) {
                if (isset($row[$target]) && $this->option_flag_is_enabled($row[$target])) {
                    $clean[$actor][] = $target;
                }
            }
        }

        return $clean;
    }

    /**
     * Deny governed caps when the saved matrix says this pair is not allowed.
     *
     * @param mixed        $caps    Primitive caps required so far.
     * @param string       $cap     Capability being checked.
     * @param int          $user_id Actor.
     * @param array<mixed> $args    Typically the target user ID.
     * @return array<int,string>|mixed
     */
    public function filter_map_meta_cap($caps, $cap, $user_id, $args) {
        if ($this->filtering || !in_array($cap, self::$governed_caps, true)) {
            return $caps;
        }

        $target_id = $this->target_id_from_args($args);
        $this->filtering = true;
        try {
            $deny = $this->denies((int) $user_id, $target_id);
        } finally {
            $this->filtering = false;
        }

        if (!$deny) {
            return $caps;
        }

        return ['do_not_allow'];
    }

    /**
     * Whether the matrix blocks $actor_id from editing $target_id.
     *
     * False when the feature is off, the two IDs match, or the actor is a
     * multisite super admin. Callers that need the final WordPress answer
     * should use user_may_edit().
     *
     * @param int $actor_id
     * @param int $target_id
     * @return bool
     */
    public function denies($actor_id, $target_id) {
        $actor_id = (int) $actor_id;
        $target_id = (int) $target_id;

        if ($actor_id < 1 || $target_id < 1 || $actor_id === $target_id) {
            return false;
        }

        if (is_multisite() && is_super_admin($actor_id)) {
            return false;
        }

        if (!$this->is_enabled()) {
            return false;
        }

        $denies = $this->stored_matrix_denies($actor_id, $target_id);

        /**
         * Filter a matrix denial. Returning true blocks edit, delete, promote,
         * and remove. This filter does not grant capabilities, and it cannot
         * block editing your own profile or override a multisite super admin.
         *
         * @param bool $denies    Whether the saved matrix blocks this pair.
         * @param int  $actor_id  User performing the action.
         * @param int  $target_id User being edited.
         */
        $denies = (bool) apply_filters('user_history_edit_matrix_denies', $denies, $actor_id, $target_id);

        if ($actor_id === $target_id || (is_multisite() && is_super_admin($actor_id))) {
            return false;
        }

        return $denies;
    }

    /**
     * Central helper for later lock and export checks.
     *
     * When the matrix is off, this matches user_can( $actor_id, 'edit_user', $target_id ).
     * When it is on, a denial wins. A saved allow never adds edit_users.
     *
     * @param int $actor_id
     * @param int $target_id
     * @return bool
     */
    public function user_may_edit($actor_id, $target_id) {
        $actor_id = (int) $actor_id;
        $target_id = (int) $target_id;

        if ($actor_id < 1 || $target_id < 1 || $this->denies($actor_id, $target_id)) {
            return false;
        }

        return user_can($actor_id, 'edit_user', $target_id);
    }

    /**
     * Role slugs in display order.
     *
     * @return array<int,string>
     */
    public function role_slugs() {
        return array_keys($this->role_rows());
    }

    /**
     * Whether the form should show this pair as allowed.
     *
     * Nothing saved yet means every box is unchecked. This does not write the
     * option. A saved actor row is shown from that save. An actor role added
     * later is shown with every box checked until the screen is saved again.
     *
     * @param string $actor_role
     * @param string $target_role
     * @return bool
     */
    public function pair_is_checked($actor_role, $target_role) {
        $stored = get_option(self::OPTION_MATRIX, false);
        if (!is_array($stored) || $stored === []) {
            return false;
        }

        if (!array_key_exists($actor_role, $stored)) {
            return true;
        }

        return in_array($target_role, array_map('strval', (array) $stored[$actor_role]), true);
    }

    /**
     * Settings intro.
     */
    public function render_section() {
        echo '<p>' . esc_html__('Leave this off to keep WordPress rules as they are. Turn it on only when you want to limit accounts that can already edit users.', 'user-history') . '</p>';
        echo '<p>' . esc_html__('Until you save this screen, every box starts unchecked. Check the pairs you want to allow, then turn the matrix on and save. Saving with the switch on applies the boxes you leave unchecked. This page does not change a matrix you already saved until you click Save.', 'user-history') . '</p>';
        echo '<p>' . esc_html__('A checked box does not give a role the ability to edit users. An unchecked box removes editing, deletion, and role changes that WordPress would otherwise allow for accounts with that column role.', 'user-history') . '</p>';
        echo '<p>' . esc_html__('You can still edit your own profile. Nicename stays under Nickname. You can edit your own nicename. Changing someone else\'s nicename still requires permission to edit that account.', 'user-history') . '</p>';
        if (is_multisite()) {
            echo '<p>' . esc_html__('On a multisite network, a super admin can still edit every user.', 'user-history') . '</p>';
        }
    }

    /**
     * Enable checkbox. Off by default. Both caps are required to turn it on.
     */
    public function render_enabled_field() {
        $can_save = $this->current_operator_can_save();

        ?>
        <label>
            <input type="hidden" name="<?php echo esc_attr(self::OPTION_ENABLED); ?>" value="0" />
            <input
                type="checkbox"
                name="<?php echo esc_attr(self::OPTION_ENABLED); ?>"
                value="1"
                <?php checked($this->is_enabled()); ?>
                <?php disabled(!$can_save); ?>
            />
            <?php esc_html_e('Limit editing to the checked role pairs', 'user-history'); ?>
        </label>
        <p class="description">
            <?php esc_html_e('Off by default. Saving a change requires manage_user_history and manage_options. An update will not turn this on for you.', 'user-history'); ?>
        </p>
        <?php
    }

    /**
     * Role by role checkboxes. Rows edit the columns.
     */
    public function render_matrix_field() {
        $roles = $this->role_rows();
        $can_save = $this->current_operator_can_save();

        if ($roles === []) {
            echo '<p>' . esc_html__('No roles are available on this site.', 'user-history') . '</p>';
            return;
        }

        ?>
        <div class="user-history-edit-matrix-wrap">
            <table class="widefat striped user-history-edit-matrix">
                <caption class="screen-reader-text"><?php esc_html_e('Who can edit whom', 'user-history'); ?></caption>
                <thead>
                    <tr>
                        <th scope="col" class="role-name"><?php esc_html_e('Role', 'user-history'); ?></th>
                        <?php foreach ($roles as $slug => $name) : ?>
                            <th scope="col"><?php echo esc_html($name); ?></th>
                        <?php endforeach; ?>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($roles as $actor_slug => $actor_name) : ?>
                        <tr>
                            <th scope="row"><?php echo esc_html($actor_name); ?></th>
                            <?php foreach ($roles as $target_slug => $target_name) : ?>
                                <td>
                                    <label>
                                        <span class="screen-reader-text">
                                            <?php
                                            echo esc_html(
                                                sprintf(
                                                    /* translators: 1: role that would edit, 2: role being edited. */
                                                    __('Allow %1$s to edit %2$s', 'user-history'),
                                                    $actor_name,
                                                    $target_name
                                                )
                                            );
                                            ?>
                                        </span>
                                        <input
                                            type="checkbox"
                                            name="<?php echo esc_attr(self::OPTION_MATRIX . '[' . $actor_slug . '][' . $target_slug . ']'); ?>"
                                            value="1"
                                            <?php checked($this->pair_is_checked($actor_slug, $target_slug)); ?>
                                            <?php disabled(!$can_save); ?>
                                        />
                                    </label>
                                </td>
                            <?php endforeach; ?>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <p class="description">
            <?php esc_html_e('Each row is the role doing the editing. Each column is the role on the account being edited. Roles added after you save keep WordPress rules until you save this screen again.', 'user-history'); ?>
        </p>
        <?php
    }

    /**
     * Render the Who Can Edit Whom screen.
     */
    public function render_page() {
        if (!current_user_can($this->settings_capability())) {
            wp_die(esc_html__('You are not allowed to access User History settings.', 'user-history'));
        }

        ?>
        <div class="wrap user-history-settings">
            <h1><?php esc_html_e('Who Can Edit Whom', 'user-history'); ?></h1>
            <form action="options.php" method="post">
                <?php
                settings_fields(self::OPTION_GROUP);
                do_settings_sections(self::MENU_SLUG);
                if ($this->current_operator_can_save()) {
                    submit_button();
                } else {
                    echo '<p>' . esc_html__('You need manage_user_history and manage_options to change this matrix.', 'user-history') . '</p>';
                }
                ?>
            </form>
        </div>
        <?php
    }

    /**
     * @param int $actor_id
     * @param int $target_id
     * @return bool
     */
    private function stored_matrix_denies($actor_id, $target_id) {
        $stored = get_option(self::OPTION_MATRIX, null);
        if (!is_array($stored) || $stored === []) {
            return false;
        }

        $actor = get_userdata($actor_id);
        $target = get_userdata($target_id);
        if (!$actor || !$target) {
            return false;
        }

        $actor_roles = $this->known_roles((array) $actor->roles, $stored);
        if ($actor_roles === []) {
            return false;
        }

        $allowed = [];
        foreach ($actor_roles as $role) {
            foreach ((array) $stored[$role] as $target_role) {
                if (is_string($target_role) && $target_role !== '') {
                    $allowed[$target_role] = true;
                }
            }
        }

        foreach ((array) $target->roles as $role) {
            if (!is_string($role) || $role === '' || !array_key_exists($role, $stored)) {
                continue;
            }
            if (!isset($allowed[$role])) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<int,mixed>        $roles
     * @param array<string,mixed>     $stored
     * @return array<int,string>
     */
    private function known_roles($roles, $stored) {
        $known = [];
        foreach ($roles as $role) {
            if (is_string($role) && array_key_exists($role, $stored)) {
                $known[] = $role;
            }
        }

        return $known;
    }

    /**
     * @param array<mixed> $args Capability arguments.
     * @return int
     */
    private function target_id_from_args($args) {
        if (!is_array($args) || !isset($args[0])) {
            return 0;
        }

        $target = $args[0];
        if (is_numeric($target)) {
            return (int) $target;
        }

        if (is_object($target) && isset($target->ID)) {
            return (int) $target->ID;
        }

        return 0;
    }

    /**
     * @return array<string,string> Slug to translated label, administrators first.
     */
    private function role_rows() {
        if (!function_exists('wp_roles')) {
            return [];
        }

        $wp_roles = wp_roles();
        if (!$wp_roles || !is_array($wp_roles->roles)) {
            return [];
        }

        $roles = [];
        foreach ($wp_roles->roles as $slug => $data) {
            if (!is_string($slug) || $slug === '') {
                continue;
            }
            $name = (is_array($data) && isset($data['name'])) ? (string) $data['name'] : $slug;
            $roles[$slug] = translate_user_role($name);
        }

        $preferred = ['administrator', 'editor', 'author', 'contributor', 'subscriber'];
        uksort(
            $roles,
            static function ($left, $right) use ($preferred) {
                $left_at = array_search($left, $preferred, true);
                $right_at = array_search($right, $preferred, true);
                $left_at = (false === $left_at) ? 1000 : (int) $left_at;
                $right_at = (false === $right_at) ? 1000 : (int) $right_at;
                if ($left_at === $right_at) {
                    return strcmp((string) $left, (string) $right);
                }

                return ($left_at < $right_at) ? -1 : 1;
            }
        );

        return $roles;
    }

    /**
     * @param mixed $value Stored or submitted flag.
     * @return bool
     */
    private function option_flag_is_enabled($value) {
        if (is_bool($value)) {
            return $value;
        }

        if (is_int($value) || is_float($value)) {
            return (int) $value === 1;
        }

        if (!is_string($value)) {
            return false;
        }

        $normalized = strtolower(trim($value));

        return in_array($normalized, ['1', 'true', 'yes', 'on'], true);
    }
}
