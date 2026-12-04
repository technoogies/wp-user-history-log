/**
 * User History Logging Admin JavaScript
 */
(function ($) {
    'use strict';

    $(document).ready(function () {
        placeNicenameField();
        initHistoryTabs();
        initLoadMore();
        initChangeUsername();
        initClearHistory();
        initClearAllLogs();
        initClearActivityLog();
        initLockToggle();
        initPasswordResetToggle();
        initDestroySessions();
        initSessionPages();
        initApplicationPasswords();
    });

    const i18n = userHistoryData.i18n || {};

    /**
     * Move the nicename row under WordPress Nickname.
     */
    function placeNicenameField() {
        const $field = $('.user-history-nicename-wrap');
        const $nickname = $('.user-nickname-wrap');

        if (!$field.length || !$nickname.length) {
            return;
        }

        $field.insertAfter($nickname).addClass('user-history-nicename-placed');
    }

    /**
     * Switch Account History tabs without replacing the nicename field.
     */
    function initHistoryTabs() {
        const $tabs = $('.user-history-tabs .nav-tab');

        if (!$tabs.length) {
            return;
        }

        $tabs.on('click', function (e) {
            e.preventDefault();

            const $tab = $(this);
            const target = $tab.attr('href');
            if (!target || target.charAt(0) !== '#') {
                return;
            }

            $tabs.removeClass('nav-tab-active').attr('aria-selected', 'false');
            $tab.addClass('nav-tab-active').attr('aria-selected', 'true');
            $('.user-history-tab-panel').attr('hidden', true);
            $(target).removeAttr('hidden');
        });
    }

    /**
     * Initialize load more functionality
     */
    function initLoadMore() {
        $(document).on('click', '.user-history-load-more', function (e) {
            e.preventDefault();

            const $btn = $(this);
            const offset = parseInt($btn.data('offset'), 10);
            const targetId = $btn.data('target') || 'user-history-tbody';
            const $tbody = $('#' + targetId);

            if (!$tbody.length || $btn.hasClass('loading')) {
                return;
            }

            $btn.addClass('loading').text(i18n.loading || 'Loading...');

            $.ajax({
                url: userHistoryData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'load_more_user_history',
                    nonce: userHistoryData.nonce,
                    user_id: userHistoryData.userId,
                    offset: offset,
                    history_type: $btn.data('history-type') || 'changes'
                }
            })
            .done(function (response) {
                if (response.success && response.data && response.data.html) {
                    $tbody.append(response.data.html);

                    if (response.data.hasMore) {
                        $btn.data('offset', response.data.newOffset);
                        $btn.removeClass('loading').text(i18n.loadMore || 'Load More');
                    } else {
                        $btn.remove();
                    }
                } else {
                    const message = response && response.data && response.data.message
                        ? response.data.message
                        : i18n.errorGeneric || 'Something went wrong. Please try again.';
                    alert(message);
                    $btn.removeClass('loading').text(i18n.loadMore || 'Load More').prop('disabled', true);
                }
            })
            .fail(function () {
                alert(i18n.errorGeneric || 'Something went wrong. Please try again.');
                $btn.removeClass('loading').text(i18n.loadMore || 'Load More');
            });
        });
    }

    /**
     * Initialize change username functionality
     */
    function initChangeUsername() {
        const $usernameInput = $('#user_login');
        const $usernameWrap = $('.user-user-login-wrap td');

        if (!$usernameInput.length || !$usernameWrap.length) {
            return;
        }

        $usernameWrap.find('.description').remove();

        const currentUsername = $usernameInput.val();

        const $changeLink = $('<a>', {
            href: '#',
            class: 'user-history-change-username-link',
            text: i18n.change || 'Change'
        });

        const $newInput = $('<input type="text" class="regular-text user-history-new-username">')
            .val(currentUsername)
            .attr('autocomplete', 'off');

        const $submitBtn = $('<button>', {
            type: 'button',
            class: 'button user-history-change-username-submit',
            text: i18n.change || 'Change'
        });

        const $cancelBtn = $('<button>', {
            type: 'button',
            class: 'button user-history-change-username-cancel',
            text: i18n.cancel || 'Cancel'
        });

        const $message = $('<span>', {
            class: 'user-history-change-username-message'
        });

        const $form = $('<div>', {
            class: 'user-history-change-username-form',
            css: { display: 'none' }
        }).append($newInput, ' ', $submitBtn, ' ', $cancelBtn, $message);

        $usernameInput.after($changeLink, $form);

        function showForm() {
            $changeLink.hide();
            $usernameInput.hide();
            $form.show();
            $newInput.val($usernameInput.val()).focus();
            $message.hide().text('');
        }

        function hideForm() {
            $form.hide();
            $usernameInput.show();
            $changeLink.show();
            $message.hide().text('');
        }

        $changeLink.on('click', function (e) {
            e.preventDefault();
            showForm();
        });

        $cancelBtn.on('click', function (e) {
            e.preventDefault();
            hideForm();
        });

        $newInput.on('keydown', function (e) {
            if (e.keyCode === 27) {
                hideForm();
            } else if (e.keyCode === 13) {
                e.preventDefault();
                $submitBtn.trigger('click');
            }
        });

        $submitBtn.on('click', function (e) {
            e.preventDefault();

            const newUsername = $newInput.val().trim();
            const oldUsername = $usernameInput.val();

            if (!newUsername) {
                showMessage(i18n.errorGeneric || 'Please enter a username.', false);
                return;
            }

            if (newUsername === oldUsername) {
                hideForm();
                return;
            }

            $submitBtn.prop('disabled', true).text(i18n.pleaseWait || 'Please wait...');
            $cancelBtn.prop('disabled', true);
            $newInput.prop('disabled', true);

            $.ajax({
                url: userHistoryData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'user_history_change_username',
                    _ajax_nonce: userHistoryData.changeUsernameNonce,
                    current_username: oldUsername,
                    new_username: newUsername
                }
            })
            .done(function (response) {
                if (response.new_nonce) {
                    userHistoryData.changeUsernameNonce = response.new_nonce;
                }

                if (response.success) {
                    $usernameInput.val(newUsername);
                    showMessage(response.message || i18n.success || 'Username changed.', true);
                    setTimeout(hideForm, 2000);
                } else {
                    const message = response && response.message
                        ? response.message
                        : i18n.errorGeneric || 'Something went wrong. Please try again.';
                    showMessage(message, false);
                }
            })
            .fail(function () {
                showMessage(i18n.errorGeneric || 'Something went wrong. Please try again.', false);
            })
            .always(function () {
                $submitBtn.prop('disabled', false).text(i18n.change || 'Change');
                $cancelBtn.prop('disabled', false);
                $newInput.prop('disabled', false);
            });
        });

        function showMessage(text, isSuccess) {
            $message
                .removeClass('success error')
                .addClass(isSuccess ? 'success' : 'error')
                .text(text)
                .show();
        }
    }

    /**
     * Initialize clear history functionality
     */
    function initClearHistory() {
        const $clearBtn = $('#user-history-clear-log');

        if (!$clearBtn.length) {
            return;
        }

        $clearBtn.on('click', function (e) {
            e.preventDefault();

            if (!confirm(i18n.confirmClear || 'Are you sure you want to clear all history for this user? This cannot be undone.')) {
                return;
            }

            const $btn = $(this);

            if ($btn.hasClass('loading')) {
                return;
            }

            $btn.addClass('loading').prop('disabled', true).text(i18n.clearing || 'Clearing...');

            $.ajax({
                url: userHistoryData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'clear_user_history',
                    nonce: userHistoryData.clearHistoryNonce,
                    user_id: userHistoryData.userId
                }
            })
            .done(function (response) {
                if (response.success) {
                    resetHistoryTable(
                        'user-history-tab-changes',
                        i18n.emptyLog || 'No changes have been recorded yet.'
                    );
                    resetHistoryTable(
                        'user-history-tab-logins',
                        i18n.emptyLogins || 'No login events have been recorded yet.'
                    );
                    $('.user-history-count').remove();
                    $btn.remove();
                    $('.user-history-load-more').remove();
                } else {
                    const message = response && response.data && response.data.message
                        ? response.data.message
                        : i18n.errorGeneric || 'Something went wrong. Please try again.';
                    alert(message);
                    $btn.removeClass('loading').prop('disabled', false).text(i18n.clearLog || 'Clear Log');
                }
            })
            .fail(function () {
                alert(i18n.errorGeneric || 'Something went wrong. Please try again.');
                $btn.removeClass('loading').prop('disabled', false).text(i18n.clearLog || 'Clear Log');
            });
        });
    }

    /**
     * Settings: clear every history row.
     */
    function initClearAllLogs() {
        const $clearBtn = $('#user-history-clear-all-logs');
        const message = document.getElementById('user-history-clear-all-logs-message');

        if (!$clearBtn.length) {
            return;
        }

        $clearBtn.on('click', function (e) {
            e.preventDefault();

            if (!confirm(i18n.confirmClearAll || 'Are you sure you want to clear all history logs? This cannot be undone.')) {
                return;
            }

            const $btn = $(this);

            if ($btn.hasClass('loading')) {
                return;
            }

            setClearAllMessage(message, '');
            $btn.addClass('loading').prop('disabled', true).text(i18n.clearing || 'Clearing...');

            $.ajax({
                url: userHistoryData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'user_history_clear_all_logs',
                    nonce: userHistoryData.clearAllLogsNonce
                }
            })
            .done(function (response) {
                if (response.success) {
                    const text = response && response.data && response.data.message
                        ? response.data.message
                        : i18n.success || 'Success.';
                    setClearAllMessage(message, text, true);
                    $btn.removeClass('loading').prop('disabled', true).text(i18n.clearAllLogs || 'Clear All Logs');
                    return;
                }

                const errorText = response && response.data && response.data.message
                    ? response.data.message
                    : i18n.errorGeneric || 'Something went wrong. Please try again.';
                setClearAllMessage(message, errorText, false);
                $btn.removeClass('loading').prop('disabled', false).text(i18n.clearAllLogs || 'Clear All Logs');
            })
            .fail(function () {
                setClearAllMessage(message, i18n.errorGeneric || 'Something went wrong. Please try again.', false);
                $btn.removeClass('loading').prop('disabled', false).text(i18n.clearAllLogs || 'Clear All Logs');
            });
        });
    }

    /**
     * Activity Log: clear every activity row.
     */
    function initClearActivityLog() {
        const $clearBtn = $('#user-history-clear-activity-log');
        const message = document.getElementById('user-history-clear-activity-log-message');

        if (!$clearBtn.length) {
            return;
        }

        $clearBtn.on('click', function (e) {
            e.preventDefault();

            if (!confirm(i18n.confirmClearActivity || 'Delete ALL activity log entries? This cannot be undone.')) {
                return;
            }

            const $btn = $(this);

            if ($btn.hasClass('loading')) {
                return;
            }

            setClearAllMessage(message, '');
            $btn.addClass('loading').prop('disabled', true).text(i18n.clearing || 'Clearing...');

            $.ajax({
                url: userHistoryData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'user_history_clear_activity_log',
                    nonce: userHistoryData.clearActivityLogNonce
                }
            })
            .done(function (response) {
                if (response.success) {
                    window.location.reload();
                    return;
                }

                const errorText = response && response.data && response.data.message
                    ? response.data.message
                    : i18n.errorGeneric || 'Something went wrong. Please try again.';
                setClearAllMessage(message, errorText, false);
                $btn.removeClass('loading').prop('disabled', false).text(i18n.clearActivityLog || 'Clear Activity Log');
            })
            .fail(function () {
                setClearAllMessage(message, i18n.errorGeneric || 'Something went wrong. Please try again.', false);
                $btn.removeClass('loading').prop('disabled', false).text(i18n.clearActivityLog || 'Clear Activity Log');
            });
        });
    }

    function initDestroySessions() {
        const $btn = $('#user-history-destroy-sessions');
        const message = document.getElementById('user-history-destroy-sessions-message');

        if (!$btn.length) {
            return;
        }

        $btn.on('click', function (e) {
            e.preventDefault();

            const $button = $(this);
            const targetId = parseInt($button.data('user-id') || userHistoryData.userId, 10);
            const currentId = parseInt(userHistoryData.currentUserId, 10);
            const confirmText = targetId === currentId
                ? (i18n.confirmDestroyOwnSessions || 'This will sign you out of this site as well. Continue?')
                : (i18n.confirmDestroySessions || 'Log this user out of all sessions?');

            if (!confirm(confirmText)) {
                return;
            }

            if ($button.hasClass('loading')) {
                return;
            }

            setLockMessage(message, '');
            $button.addClass('loading').prop('disabled', true).text(i18n.destroyingSessions || 'Working...');

            $.ajax({
                url: userHistoryData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'user_history_destroy_sessions',
                    nonce: userHistoryData.destroySessionsNonce,
                    user_id: targetId
                }
            })
            .done(function (response) {
                if (response.success) {
                    const text = response.data && response.data.message
                        ? response.data.message
                        : i18n.success || 'Success.';
                    setLockMessage(message, text, true);
                    $button.removeClass('loading').prop('disabled', true).text(i18n.logOutEverywhere || 'Log Out Everywhere');
                    clearSessionRowsAfterLogout();
                    return;
                }

                const errorText = response && response.data && response.data.message
                    ? response.data.message
                    : i18n.errorGeneric || 'Something went wrong. Please try again.';
                setLockMessage(message, errorText, false);
                $button.removeClass('loading').prop('disabled', false).text(i18n.logOutEverywhere || 'Log Out Everywhere');
            })
            .fail(function () {
                setLockMessage(message, i18n.errorGeneric || 'Something went wrong. Please try again.', false);
                $button.removeClass('loading').prop('disabled', false).text(i18n.logOutEverywhere || 'Log Out Everywhere');
            });
        });
    }

    /**
     * Sessions: show the newest 25, then page the older ones 100 at a time.
     */
    function initSessionPages() {
        const loadButton = document.getElementById('user-history-load-session-pages');

        if (!loadButton) {
            return;
        }

        loadButton.addEventListener('click', function (event) {
            event.preventDefault();
            requestSessionPage(1, loadButton);
        });

        document.addEventListener('click', function (event) {
            const target = event.target;
            if (!target || !target.closest) {
                return;
            }

            const pageButton = target.closest('.user-history-sessions-page');
            if (!pageButton || pageButton.disabled) {
                return;
            }

            event.preventDefault();
            const page = parseInt(pageButton.getAttribute('data-page'), 10);
            if (!page) {
                return;
            }

            requestSessionPage(page, pageButton);
        });
    }

    function requestSessionPage(page, trigger) {
        const loadButton = document.getElementById('user-history-load-session-pages');
        const message = document.getElementById('user-history-sessions-pages-message');
        const older = document.getElementById('user-history-sessions-older');

        if (!loadButton || !older || (trigger && trigger.classList.contains('loading'))) {
            return;
        }

        const userId = parseInt(loadButton.getAttribute('data-user-id') || userHistoryData.userId, 10);
        if (!userId) {
            return;
        }

        setLockMessage(message, '');
        loadButton.classList.add('loading');
        loadButton.disabled = true;
        if (trigger === loadButton) {
            loadButton.textContent = i18n.loading || 'Loading...';
        }
        setSessionPageButtonsDisabled(true);

        $.ajax({
            url: userHistoryData.ajaxUrl,
            type: 'POST',
            dataType: 'json',
            data: {
                action: 'user_history_load_session_pages',
                nonce: userHistoryData.loadSessionPagesNonce,
                user_id: userId,
                page: page
            }
        })
        .done(function (response) {
            loadButton.classList.remove('loading');

            if (!(response && response.success && response.data)) {
                const errorText = response && response.data && response.data.message
                    ? response.data.message
                    : i18n.errorGeneric || 'Something went wrong. Please try again.';
                restoreSessionPageTrigger(loadButton, trigger);
                setLockMessage(message, errorText, false);
                return;
            }

            replaceSessionPageRows(older, response.data.html || '');
            older.removeAttribute('hidden');
            loadButton.setAttribute('hidden', 'hidden');
            loadButton.disabled = true;
            loadButton.textContent = i18n.loadPages || 'Load Pages';
            renderSessionPagination(response.data.page, response.data.pages);
            setLockMessage(message, '');
        })
        .fail(function () {
            loadButton.classList.remove('loading');
            restoreSessionPageTrigger(loadButton, trigger);
            setLockMessage(message, i18n.errorGeneric || 'Something went wrong. Please try again.', false);
        });
    }

    function restoreSessionPageTrigger(loadButton, trigger) {
        if (trigger === loadButton && !loadButton.hasAttribute('hidden')) {
            loadButton.disabled = false;
            loadButton.textContent = i18n.loadPages || 'Load Pages';
        }
        setSessionPageButtonsDisabled(false);
    }

    function replaceSessionPageRows(older, html) {
        while (older.firstChild) {
            older.removeChild(older.firstChild);
        }

        if (html) {
            $(older).append(html);
        }
    }

    function renderSessionPagination(page, pages) {
        const nav = document.getElementById('user-history-sessions-pagination');
        if (!nav) {
            return;
        }

        while (nav.firstChild) {
            nav.removeChild(nav.firstChild);
        }

        page = parseInt(page, 10) || 0;
        pages = parseInt(pages, 10) || 0;
        if (page < 1 || pages < 1) {
            nav.setAttribute('hidden', 'hidden');
            return;
        }

        nav.removeAttribute('hidden');

        const status = document.createElement('span');
        status.className = 'user-history-sessions-page-status';
        const template = i18n.sessionsPage || 'Page %1$d of %2$d';
        status.appendChild(document.createTextNode(
            template.replace('%1$d', String(page)).replace('%2$d', String(pages))
        ));
        nav.appendChild(status);

        nav.appendChild(buildSessionPageButton(
            i18n.previous || 'Previous',
            Math.max(1, page - 1),
            page <= 1
        ));
        nav.appendChild(document.createTextNode(' '));
        nav.appendChild(buildSessionPageButton(
            i18n.next || 'Next',
            Math.min(pages, page + 1),
            page >= pages
        ));
    }

    function buildSessionPageButton(label, page, disabled) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'button user-history-sessions-page';
        button.setAttribute('data-page', String(page));
        button.disabled = !!disabled;
        if (disabled) {
            button.setAttribute('data-edge', '1');
        }
        button.appendChild(document.createTextNode(label));
        return button;
    }

    function setSessionPageButtonsDisabled(disabled) {
        const nav = document.getElementById('user-history-sessions-pagination');
        if (!nav) {
            return;
        }

        const buttons = nav.querySelectorAll('.user-history-sessions-page');
        for (let index = 0; index < buttons.length; index++) {
            const button = buttons[index];
            button.classList.toggle('loading', !!disabled);
            button.disabled = !!disabled || button.getAttribute('data-edge') === '1';
        }
    }

    function clearSessionRowsAfterLogout() {
        const newest = document.getElementById('user-history-sessions-newest');
        const older = document.getElementById('user-history-sessions-older');
        const loadButton = document.getElementById('user-history-load-session-pages');
        const nav = document.getElementById('user-history-sessions-pagination');
        const pageMessage = document.getElementById('user-history-sessions-pages-message');

        if (loadButton) {
            loadButton.setAttribute('hidden', 'hidden');
            loadButton.disabled = true;
        }
        setLockMessage(pageMessage, '');

        if (nav) {
            while (nav.firstChild) {
                nav.removeChild(nav.firstChild);
            }
            nav.setAttribute('hidden', 'hidden');
        }

        if (older) {
            while (older.firstChild) {
                older.removeChild(older.firstChild);
            }
            older.setAttribute('hidden', 'hidden');
        }

        const tbody = newest || document.querySelector('.user-history-sessions-table tbody');
        if (!tbody) {
            return;
        }

        while (tbody.firstChild) {
            tbody.removeChild(tbody.firstChild);
        }

        const row = document.createElement('tr');
        const cell = document.createElement('td');
        cell.colSpan = 4;
        const empty = document.createElement('p');
        empty.className = 'user-history-empty';
        empty.appendChild(document.createTextNode(i18n.noSessions || 'No active sessions.'));
        cell.appendChild(empty);
        row.appendChild(cell);
        tbody.appendChild(row);
    }

    function resetHistoryTable(panelId, emptyText) {
        const panel = document.getElementById(panelId);
        if (!panel) {
            return;
        }

        const table = panel.querySelector('table');
        if (table && table.parentNode) {
            table.parentNode.removeChild(table);
        }

        let empty = panel.querySelector('.user-history-empty');
        if (!empty) {
            empty = document.createElement('p');
            empty.className = 'user-history-empty';
            const actions = panel.querySelector('.user-history-actions');
            if (actions && actions.parentNode) {
                panel.insertBefore(empty, actions);
            } else {
                panel.appendChild(empty);
            }
        }

        while (empty.firstChild) {
            empty.removeChild(empty.firstChild);
        }
        empty.appendChild(document.createTextNode(emptyText));
    }

    /**
     * Revoke one WordPress application password from the Sessions tab.
     */
    function initApplicationPasswords() {
        const root = document.getElementById('user-history-app-passwords');

        if (!root) {
            return;
        }

        root.addEventListener('click', function (event) {
            const target = event.target;
            if (!target || !target.closest) {
                return;
            }

            const button = target.closest('.user-history-revoke-app-password');
            if (!button || button.disabled) {
                return;
            }

            event.preventDefault();
            revokeApplicationPassword(button);
        });
    }

    function revokeApplicationPassword(button) {
        const confirmText = i18n.confirmRevokeApplicationPassword
            || 'Revoke this application password? Apps using it will stop working. The account password is not changed.';

        if (!confirm(confirmText)) {
            return;
        }

        if (button.classList.contains('loading')) {
            return;
        }

        const message = document.getElementById('user-history-app-passwords-message');
        const userId = parseInt(button.getAttribute('data-user-id') || userHistoryData.userId, 10);
        const uuid = button.getAttribute('data-uuid') || '';

        if (!userId || !uuid) {
            return;
        }

        const original = button.textContent;
        setLockMessage(message, '');
        button.classList.add('loading');
        button.disabled = true;
        button.textContent = i18n.revokingApplicationPassword || 'Working...';

        $.ajax({
            url: userHistoryData.ajaxUrl,
            type: 'POST',
            dataType: 'json',
            data: {
                action: 'user_history_revoke_application_password',
                nonce: userHistoryData.revokeApplicationPasswordNonce,
                user_id: userId,
                uuid: uuid
            }
        })
        .done(function (response) {
            if (response && response.success) {
                const text = response.data && response.data.message
                    ? response.data.message
                    : i18n.success || 'Success.';
                setLockMessage(message, text, true);
                removeApplicationPasswordRow(button);
                return;
            }

            const errorText = response && response.data && response.data.message
                ? response.data.message
                : i18n.errorGeneric || 'Something went wrong. Please try again.';
            setLockMessage(message, errorText, false);
            button.classList.remove('loading');
            button.disabled = false;
            button.textContent = i18n.revokeApplicationPassword || original;
        })
        .fail(function () {
            setLockMessage(message, i18n.errorGeneric || 'Something went wrong. Please try again.', false);
            button.classList.remove('loading');
            button.disabled = false;
            button.textContent = i18n.revokeApplicationPassword || original;
        });
    }

    function removeApplicationPasswordRow(button) {
        const row = button.closest('tr');
        const tbody = document.getElementById('user-history-app-passwords-rows');

        if (row && row.parentNode) {
            row.parentNode.removeChild(row);
        }

        if (!tbody || tbody.querySelector('tr')) {
            return;
        }

        const emptyRow = document.createElement('tr');
        const cell = document.createElement('td');
        const paragraph = document.createElement('p');
        cell.colSpan = 5;
        paragraph.className = 'user-history-empty';
        paragraph.appendChild(document.createTextNode(i18n.noApplicationPasswords || 'No application passwords.'));
        cell.appendChild(paragraph);
        emptyRow.appendChild(cell);
        tbody.appendChild(emptyRow);
    }

    function initLockToggle() {
        const $btn = $('#user-history-toggle-lock');
        const message = document.getElementById('user-history-lock-message');

        if (!$btn.length) {
            return;
        }

        $btn.on('click', function (e) {
            e.preventDefault();

            const $button = $(this);
            const action = $button.data('lock-action');
            const confirmText = action === 'unlock'
                ? (i18n.confirmUnlock || 'Unlock this account?')
                : (i18n.confirmLock || 'Lock this account? They will be signed out immediately.');

            if (!confirm(confirmText)) {
                return;
            }

            if ($button.hasClass('loading')) {
                return;
            }

            setLockMessage(message, '');
            $button.addClass('loading').prop('disabled', true).text(i18n.locking || 'Working...');

            $.ajax({
                url: userHistoryData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'user_history_toggle_lock',
                    nonce: userHistoryData.lockNonce,
                    user_id: $button.data('user-id') || userHistoryData.userId,
                    lock_action: action
                }
            })
            .done(function (response) {
                if (response.success) {
                    const text = response.data && response.data.message
                        ? response.data.message
                        : i18n.success || 'Success.';
                    setLockMessage(message, text, true);
                    const locked = response.data && response.data.isLocked;
                    $button
                        .data('lock-action', locked ? 'unlock' : 'lock')
                        .toggleClass('user-history-lock-button', !locked)
                        .removeClass('loading')
                        .prop('disabled', false)
                        .text(locked ? (i18n.unlockAccount || 'Unlock Account') : (i18n.lockAccount || 'Lock Account'));
                    return;
                }

                const errorText = response && response.data && response.data.message
                    ? response.data.message
                    : i18n.errorGeneric || 'Something went wrong. Please try again.';
                setLockMessage(message, errorText, false);
                $button.removeClass('loading').prop('disabled', false).text(
                    action === 'unlock' ? (i18n.unlockAccount || 'Unlock Account') : (i18n.lockAccount || 'Lock Account')
                );
            })
            .fail(function () {
                setLockMessage(message, i18n.errorGeneric || 'Something went wrong. Please try again.', false);
                $button.removeClass('loading').prop('disabled', false).text(
                    action === 'unlock' ? (i18n.unlockAccount || 'Unlock Account') : (i18n.lockAccount || 'Lock Account')
                );
            });
        });
    }

    function initPasswordResetToggle() {
        if (typeof userHistoryPasswordData === 'undefined') {
            return;
        }

        const $btn = $('#user-history-toggle-password-reset');
        const message = document.getElementById('user-history-password-reset-message');
        const strings = userHistoryPasswordData.i18n || {};

        if (!$btn.length) {
            return;
        }

        $btn.on('click', function (e) {
            e.preventDefault();

            const $button = $(this);
            const action = $button.data('reset-action');
            const confirmText = action === 'cancel'
                ? (strings.confirmCancel || 'Cancel the required password reset?')
                : (strings.confirmRequire || 'Require a password reset?');

            if (!confirm(confirmText)) {
                return;
            }

            if ($button.hasClass('loading')) {
                return;
            }

            const originalLabel = action === 'cancel'
                ? (strings.cancelLabel || 'Cancel required reset')
                : (strings.requireLabel || 'Require password reset');

            setLockMessage(message, '');
            $button.addClass('loading').prop('disabled', true).text(strings.working || 'Working...');

            $.ajax({
                url: userHistoryPasswordData.ajaxUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: userHistoryPasswordData.action,
                    nonce: userHistoryPasswordData.nonce,
                    user_id: $button.data('user-id') || userHistoryData.userId,
                    reset_action: action
                }
            })
            .done(function (response) {
                if (response.success) {
                    const text = response.data && response.data.message
                        ? response.data.message
                        : (userHistoryData.i18n && userHistoryData.i18n.success) || 'Success.';
                    setLockMessage(message, text, true);
                    const required = response.data && response.data.isRequired;
                    $button
                        .data('reset-action', required ? 'cancel' : 'require')
                        .toggleClass('user-history-password-reset-button', !required)
                        .removeClass('loading')
                        .prop('disabled', false)
                        .text(required ? (strings.cancelLabel || 'Cancel required reset') : (strings.requireLabel || 'Require password reset'));
                    return;
                }

                const errorText = response && response.data && response.data.message
                    ? response.data.message
                    : strings.errorGeneric || 'Something went wrong. Please try again.';
                setLockMessage(message, errorText, false);
                $button.removeClass('loading').prop('disabled', false).text(originalLabel);
            })
            .fail(function () {
                setLockMessage(message, strings.errorGeneric || 'Something went wrong. Please try again.', false);
                $button.removeClass('loading').prop('disabled', false).text(originalLabel);
            });
        });
    }

    function setLockMessage(element, text, isSuccess) {
        if (!element) {
            return;
        }

        element.classList.remove('success', 'error');
        if (isSuccess === true) {
            element.classList.add('success');
        } else if (isSuccess === false) {
            element.classList.add('error');
        }

        while (element.firstChild) {
            element.removeChild(element.firstChild);
        }

        if (text) {
            element.appendChild(document.createTextNode(text));
        }
    }

    function setClearAllMessage(element, text, isSuccess) {
        if (!element) {
            return;
        }

        element.classList.remove('success', 'error');
        if (isSuccess === true) {
            element.classList.add('success');
        } else if (isSuccess === false) {
            element.classList.add('error');
        }

        while (element.firstChild) {
            element.removeChild(element.firstChild);
        }

        if (text) {
            element.appendChild(document.createTextNode(text));
        }
    }

})(jQuery);
