<?php
/*
Secure Owl Firewall - Admin Settings
Handles the settings page, logging toggle, and log viewer.
*/

if ( ! defined( 'ABSPATH' ) ) {
	die();
}

// ── Menu & Page Registration ─────────────────────────────────────────────────
add_action( 'admin_menu', 'sswaf_admin_menu' );
function sswaf_admin_menu() {
	add_options_page( 'Secure Owl Firewall', 'Secure Owl Firewall', 'manage_options', 'sswaf-settings', 'sswaf_settings_page' );
}

// The generic filter: SSWAF_BASE_FILE can be the absolute path here (symlinked plugin directory).
add_filter( 'plugin_action_links', 'sswaf_action_links', 10, 2 );
function sswaf_action_links( $links, $plugin_file ) {
	if ( ! sswaf_is_this_plugin( array( $plugin_file ) ) ) {
		return $links;
	}

	$settings_link = '<a href="' . admin_url( 'options-general.php?page=sswaf-settings' ) . '">' . __( 'Settings', 'secure-owl-firewall' ) . '</a>';
	array_unshift( $links, $settings_link );
	return $links;
}

add_action( 'admin_enqueue_scripts', 'sswaf_admin_enqueue' );
function sswaf_admin_enqueue( $hook ) {

	if ( 'settings_page_sswaf-settings' !== $hook ) {
		return;
	}

	wp_enqueue_script( 'sswaf-admin-js', plugins_url( 'sswaf-admin.js', __FILE__ ), array(), SSWAF_VERSION, true );
	wp_localize_script( 'sswaf-admin-js', 'sswaf_admin', array(
		'nonce' => wp_create_nonce( 'sswaf_toggle_rule_nonce' ),
		'ajax_url' => admin_url( 'admin-ajax.php' ),
	) );
}

// ── Settings Registration ────────────────────────────────────────────────────
add_action( 'admin_init', 'sswaf_register_settings' );
function sswaf_register_settings() {
	register_setting( 'sswaf_options', 'sswaf_enable_logging', array(
		'type' => 'boolean',
		'sanitize_callback' => 'rest_sanitize_boolean',
		'default' => false,
	) );
	register_setting( 'sswaf_options', 'sswaf_anonymize_ip', array(
		'type' => 'boolean',
		'sanitize_callback' => 'rest_sanitize_boolean',
		'default' => false,
	) );
	register_setting( 'sswaf_options', 'sswaf_log_retention', array(
		'type' => 'integer',
		'sanitize_callback' => 'sswaf_sanitize_log_retention',
		'default' => 3,
	) );
	register_setting( 'sswaf_options', 'sswaf_rate_limiting', array(
		'type' => 'boolean',
		'sanitize_callback' => 'rest_sanitize_boolean',
		'default' => false,
	) );
	register_setting( 'sswaf_options', 'sswaf_rate_limit_subnet', array(
		'type' => 'boolean',
		'sanitize_callback' => 'rest_sanitize_boolean',
		'default' => false,
	) );

	// Numeric rate-limit settings: clamped into the ranges the form offers (sswaf_rate_limit_bounds()).
	foreach ( sswaf_rate_limit_bounds() as $option => $bounds ) {
		register_setting( 'sswaf_options', $option, array(
			'type' => 'integer',
			'sanitize_callback' => function ( $value ) use ( $option ) {
				return sswaf_clamp_rate_limit_value( $option, $value );
			},
			'default' => $bounds[2],
		) );
	}
}

// ── Admin POST Handlers ──────────────────────────────────────────────────────
add_action( 'admin_init', 'sswaf_handle_actions' );
function sswaf_handle_actions() {

	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	// Clear log
	if ( isset( $_POST['sswaf_clear_log'] ) ) {
		check_admin_referer( 'sswaf_clear_log_action' );
		wp_safe_redirect( add_query_arg( array(
			'page' => 'sswaf-settings',
			'cleared' => sswaf_clear_log() ? '1' : '0',
		), admin_url( 'options-general.php' ) ) );
		exit;
	}

	// Save IP whitelist
	if ( isset( $_POST['sswaf_save_whitelist'] ) ) {
		check_admin_referer( 'sswaf_whitelist_action' );
		$raw    = isset( $_POST['sswaf_ip_whitelist'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sswaf_ip_whitelist'] ) ) : '';
		$result = sswaf_parse_ip_list( $raw );
		$saved  = sswaf_save_whitelist( $result['accepted'] );
		sswaf_remember_rejected_entries( 'whitelist', $result['rejected'] );
		wp_safe_redirect( add_query_arg( array(
			'page' => 'sswaf-settings',
			'whitelist_saved' => $saved ? '1' : '0',
		), admin_url( 'options-general.php' ) ) );
		exit;
	}

	// Save IP blacklist
	if ( isset( $_POST['sswaf_save_blacklist'] ) ) {
		check_admin_referer( 'sswaf_blacklist_action' );
		$raw    = isset( $_POST['sswaf_ip_blacklist'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sswaf_ip_blacklist'] ) ) : '';
		$result = sswaf_parse_ip_list( $raw, sswaf_get_remote_addr() );
		$saved  = sswaf_save_blacklist( $result['accepted'] );
		sswaf_remember_rejected_entries( 'blacklist', $result['rejected'] );
		wp_safe_redirect( add_query_arg( array(
			'page' => 'sswaf-settings',
			'blacklist_saved' => $saved ? '1' : '0',
		), admin_url( 'options-general.php' ) ) );
		exit;
	}

	// Download log (served through PHP — never directly accessible)
	if ( isset( $_GET['sswaf_download_log'] ) && '1' === $_GET['sswaf_download_log'] ) {
		if ( ! isset( $_GET['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ), 'sswaf_download_log_action' ) ) {
			wp_die( 'Security check failed.' );
		}

		$log_file = apply_filters( 'sswaf_log_file', sswaf_get_log_path() );
		if ( file_exists( $log_file ) && filesize( $log_file ) > 0 ) {
			$content = file_get_contents( $log_file );
			// Strip die guard before serving
			$newline_pos = strpos( $content, "\n" );

			if ( false !== $newline_pos ) {
				$first_line = substr( $content, 0, $newline_pos + 1 );

				if ( strpos( $first_line, 'exit;' ) !== false ) {
					$content = substr( $content, $newline_pos + 1 );
				}
			}

			header( 'Content-Type: text/plain; charset=UTF-8' );
			header( 'X-Content-Type-Options: nosniff' );
			header( 'Content-Disposition: attachment; filename="sswaf-' . gmdate( 'Y-m-d' ) . '.log"' );
			header( 'Content-Length: ' . strlen( $content ) );
			// Raw bytes: a text/plain attachment is not an HTML context, and HTML-escaping
			// would corrupt the forensic log and break Content-Length.
			echo $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- text/plain file download, see above
			exit;
		}

		wp_safe_redirect( add_query_arg( array(
			'page' => 'sswaf-settings',
		), admin_url( 'options-general.php' ) ) );
		exit;
	}

	// Repair / reinstall MU-Plugin loader
	if ( isset( $_POST['sswaf_repair_mu'] ) && sswaf_can_repair_mu_loader() ) {
		check_admin_referer( 'sswaf_repair_mu_action' );
		$installed = sswaf_install_mu_loader();
		$status = $installed ? 'mu_installed' : 'mu_failed';
		wp_safe_redirect( add_query_arg( array(
			'page' => 'sswaf-settings',
			$status => '1',
		), admin_url( 'options-general.php' ) ) );
		exit;
	}
}

/**
 * The MU loader is one file for the whole network, so on a network only a super admin may reinstall
 * it; on a single site any administrator.
 */
function sswaf_can_repair_mu_loader() {
	return current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() );
}

/**
 * Splits a submitted IP list into accepted entries (trimmed, IPv4-mapped ones in IPv4 form,
 * deduplicated) and rejected ones (entry as typed => reason, see sswaf_ip_entry_error()).
 * For the blacklist, pass the admin's own address as $own_ip: an entry covering it is refused
 * unless that address is whitelisted.
 */
function sswaf_parse_ip_list( $raw, $own_ip = '' ) {

	$accepted = array();
	$rejected = array();

	foreach ( explode( "\n", (string) $raw ) as $line ) {
		$typed = trim( $line );

		if ( '' === $typed ) {
			continue;
		}

		$entry = sswaf_normalize_ip_entry( $typed );
		$error = sswaf_ip_entry_error( $entry );

		if ( '' === $error && '' !== $own_ip && sswaf_ip_match( $own_ip, $entry ) && ! sswaf_is_whitelisted( $own_ip ) ) {
			$error = 'would block your own address ' . $own_ip;
		}

		if ( '' === $error ) {
			$accepted[] = $entry;
		} else {
			$rejected[ $typed ] = $error;
		}
	}

	return array(
		'accepted' => array_values( array_unique( $accepted ) ),
		'rejected' => $rejected,
	);
}

/**
 * Keeps the entries a list save refused for the next page view of this admin.
 */
function sswaf_remember_rejected_entries( $list, $rejected ) {

	$key = 'sswaf_rejected_' . get_current_user_id();

	if ( empty( $rejected ) ) {
		delete_transient( $key );
		return;
	}

	set_transient( $key, array(
		'list'    => $list,
		'entries' => $rejected,
	), 300 );
}

// ── Login PIN Handler ────────────────────────────────────────────────────────
add_action( 'admin_init', 'sswaf_handle_pin_save' );
function sswaf_handle_pin_save() {

	if ( ! isset( $_POST['sswaf_pin_nonce'] ) ) {
		return;
	}

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( 'Insufficient permissions.' );
	}

	if ( ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['sswaf_pin_nonce'] ) ), 'sswaf_pin_action' ) ) {
		wp_die( 'Security check failed.' );
	}

	$result = sswaf_resolve_pin_settings(
		array(
			'enabled'  => isset( $_POST['sswaf_login_pin_enabled'] ),
			'honeypot' => isset( $_POST['sswaf_honeypot_enabled'] ),
			'speed'    => isset( $_POST['sswaf_speed_limit_enabled'] ),
			'remove'   => isset( $_POST['sswaf_remove_pin'] ),
			'new_pin'  => isset( $_POST['sswaf_pin_new'] ) ? sanitize_text_field( wp_unslash( $_POST['sswaf_pin_new'] ) ) : '',
		),
		get_option( 'sswaf_login_pin', '' )
	);

	if ( '' !== $result['error'] ) {
		wp_safe_redirect( add_query_arg( array(
			'page' => 'sswaf-settings',
			'pin_error' => $result['error'],
		), admin_url( 'options-general.php' ) ) );
		exit;
	}

	foreach ( $result['options'] as $option => $value ) {
		update_option( $option, $value );
	}

	wp_safe_redirect( add_query_arg( array(
		'page' => 'sswaf-settings',
		'pin_saved' => '1',
	), admin_url( 'options-general.php' ) ) );
	exit;
}

/**
 * Validates the whole Login Security form before anything is saved.
 * Returns array( 'error' => '' | 'invalid' | 'missing', 'options' => option => value ).
 * On an error 'options' is empty, so nothing is saved. The PIN is never enabled without
 * a PIN, and removing the PIN also disables it. The hash is only written when it changes.
 */
function sswaf_resolve_pin_settings( $input, $stored_hash ) {
	$options = array(
		'sswaf_honeypot_enabled'    => (bool) $input['honeypot'],
		'sswaf_speed_limit_enabled' => (bool) $input['speed'],
		'sswaf_login_pin_enabled'   => (bool) $input['enabled'],
	);

	if ( $input['remove'] ) {
		$options['sswaf_login_pin_enabled'] = false;
		$options['sswaf_login_pin']         = '';
		return array( 'error' => '', 'options' => $options );
	}

	if ( '' !== $input['new_pin'] ) {
		if ( ! preg_match( '/^\d{4,20}$/', $input['new_pin'] ) ) {
			return array( 'error' => 'invalid', 'options' => array() );
		}
		$options['sswaf_login_pin'] = wp_hash_password( $input['new_pin'] );
	}

	$has_pin = isset( $options['sswaf_login_pin'] ) || '' !== (string) $stored_hash;
	if ( $options['sswaf_login_pin_enabled'] && ! $has_pin ) {
		return array( 'error' => 'missing', 'options' => array() );
	}

	return array( 'error' => '', 'options' => $options );
}

// ── AJAX: Rule Toggle ────────────────────────────────────────────────────────
add_action( 'wp_ajax_sswaf_toggle_rule', 'sswaf_ajax_toggle_rule' );
function sswaf_ajax_toggle_rule() {

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( 'Unauthorized', 403 );
	}

	check_ajax_referer( 'sswaf_toggle_rule_nonce', 'nonce' );

	$rule_id = isset( $_POST['rule_id'] ) ? (int) $_POST['rule_id'] : 0;
	$action = isset( $_POST['toggle_action'] ) ? sanitize_text_field( wp_unslash( $_POST['toggle_action'] ) ) : '';

	if ( $rule_id < 1 || ! in_array( $action, array(
		'enable',
		'disable',
	), true ) ) {
		wp_send_json_error( 'Invalid request' );
	}

	$disabled = get_option( 'sswaf_disabled_rules', array() );

	if ( ! is_array( $disabled ) ) {
		$disabled = array();
	}

	if ( 'disable' === $action ) {
		if ( ! in_array( $rule_id, $disabled, true ) ) {
			$disabled[] = $rule_id;
		}
	} else {
		$disabled = array_values( array_diff( $disabled, array(
			$rule_id,
		) ) );
	}

	update_option( 'sswaf_disabled_rules', $disabled );

	wp_send_json_success( array(
		'rule_id' => $rule_id,
		'action' => $action,
		'disabled_count' => count( $disabled ),
	) );
}

// ── Helper: Get Rule Stats ───────────────────────────────────────────────────
/**
 * Lists saved entries that are ignored at runtime (malformed or too broad, e.g. saved by an older version).
 */
function sswaf_ignored_entries_notice( $entries ) {

	$ignored = array();

	foreach ( (array) $entries as $entry ) {
		$reason = sswaf_ip_entry_error( $entry );

		if ( '' !== $reason ) {
			$ignored[] = $entry . ' (' . $reason . ')';
		}
	}

	if ( empty( $ignored ) ) {
		return;
	}

	echo '<p class="description" style="color:#d63638;">' . esc_html( 'Ignored until fixed: ' . implode( ', ', $ignored ) ) . '</p>';
}

function sswaf_get_rule_stats() {

	$rules_file = apply_filters( 'sswaf_rules_file', SSWAF_RULES );
	// error: 'missing' (no readable file), 'invalid' (not valid JSON, see error_detail) or '' (loaded).
	$stats = array(
		'file_exists' => false,
		'error' => 'missing',
		'error_detail' => '',
		'total' => 0,
		'enabled' => 0,
		'disabled' => 0,
		'by_target' => array(),
		'path' => $rules_file,
	);

	if ( ! file_exists( $rules_file ) || ! is_readable( $rules_file ) ) {
		return $stats;
	}

	$json = file_get_contents( $rules_file );
	$data = json_decode( $json, true );

	if ( json_last_error() !== JSON_ERROR_NONE ) {
		$stats['error'] = 'invalid';
		$stats['error_detail'] = json_last_error_msg();
		return $stats;
	}

	$stats['file_exists'] = true;
	$stats['error'] = '';

	$disabled_ids = get_option( 'sswaf_disabled_rules', array() );

	if ( ! is_array( $disabled_ids ) ) {
		$disabled_ids = array();
	}

	if ( isset( $data['rules'] ) && is_array( $data['rules'] ) ) {
		foreach ( $data['rules'] as $rule ) {
			if ( ! isset( $rule['id'] ) ) {
				continue;
			}

			++$stats['total'];

			$in_json = isset( $rule['enabled'] ) && true === $rule['enabled'];
			$user_off = in_array( $rule['id'], $disabled_ids, true );
			$effective = $in_json && ! $user_off;

			if ( $effective ) {
				++$stats['enabled'];
			} else {
				++$stats['disabled'];
			}

			$target = isset( $rule['target'] ) ? $rule['target'] : 'UNKNOWN';

			if ( ! isset( $stats['by_target'][ $target ] ) ) {
				$stats['by_target'][ $target ] = array(
					'enabled' => 0,
					'disabled' => 0,
				);
			}

			if ( $effective ) {
				++$stats['by_target'][ $target ]['enabled'];
			} else {
				++$stats['by_target'][ $target ]['disabled'];
			}
		}
	}

	return $stats;
}

// ── Site Health ──────────────────────────────────────────────────────────────
add_filter( 'site_status_tests', 'sswaf_site_health_tests' );

/**
 * Registers the Site Health test "Secure Owl Firewall" (runs when the Site Health screen is opened).
 */
function sswaf_site_health_tests( $tests ) {
	$tests['direct']['sswaf_firewall'] = array(
		'label' => 'Secure Owl Firewall',
		'test' => 'sswaf_site_health_test',
	);
	return $tests;
}

/**
 * The problem to report when the log could not be written (sswaf_note_log_write()), or '' when there
 * is none or logging is off.
 */
function sswaf_log_write_problem() {
	$failed = (int) get_option( 'sswaf_log_write_failed', 0 );

	if ( ! $failed || ! get_option( 'sswaf_enable_logging', false ) ) {
		return '';
	}

	return 'The log file could not be written since ' . gmdate( 'Y-m-d H:i', $failed ) . ' UTC: '
		. apply_filters( 'sswaf_log_file', sswaf_get_log_path() )
		. ". Blocked requests are still blocked, but not logged. Check the folder's permissions and free disk space.";
}

/**
 * Site Health result: critical when no rule can run (rules file missing or not valid JSON, or every
 * rule disabled), recommended when the firewall runs with a problem (no MU loader, so it starts
 * later; rules skipped for an invalid pattern; the log could not be written), good otherwise.
 */
function sswaf_site_health_test() {

	$stats = sswaf_get_rule_stats();
	$problems = array();
	$status = 'good';

	if ( 'missing' === $stats['error'] ) {
		$status = 'critical';
		$problems[] = 'The rules file was not found: ' . $stats['path'];
	} elseif ( 'invalid' === $stats['error'] ) {
		$status = 'critical';
		$problems[] = 'The rules file is not valid JSON (' . $stats['error_detail'] . '): ' . $stats['path'];
	} elseif ( 0 === (int) $stats['enabled'] ) {
		$status = 'critical';
		$problems[] = 'No rule is enabled.';
	}

	if ( 'critical' !== $status ) {
		if ( ! sswaf_mu_loader_active() ) {
			$status = 'recommended';
			$problems[] = 'The MU-plugin loader is not installed, so the firewall starts later (plugins_loaded instead of muplugins_loaded).';
		}

		$invalid = sswaf_invalid_rule_ids();

		if ( ! empty( $invalid ) ) {
			$status = 'recommended';
			$problems[] = 'These rules have an invalid pattern and are skipped: ' . implode( ', ', array_map( 'intval', $invalid ) ) . '.';
		}

		$log_problem = sswaf_log_write_problem();

		if ( '' !== $log_problem ) {
			$status = 'recommended';
			$problems[] = $log_problem;
		}
	}

	$labels = array(
		'good' => 'Secure Owl Firewall is protecting the site',
		'recommended' => 'Secure Owl Firewall is active, with a problem',
		'critical' => 'Secure Owl Firewall is not protecting the site',
	);
	$description = 'good' === $status
		? '<p>' . esc_html( (int) $stats['enabled'] . ' rules enabled; the firewall runs before regular plugins.' ) . '</p>'
		: '<p>' . implode( '</p><p>', array_map( 'esc_html', $problems ) ) . '</p>';

	return array(
		'label' => $labels[ $status ],
		'status' => $status,
		'badge' => array(
			'label' => 'Security',
			'color' => 'critical' === $status ? 'red' : 'blue',
		),
		'description' => $description,
		'actions' => '<p><a href="' . esc_url( admin_url( 'options-general.php?page=sswaf-settings' ) ) . '">Secure Owl Firewall settings</a></p>',
		'test' => 'sswaf_firewall',
	);
}

// ── Helper: Read Recent Log Entries ──────────────────────────────────────────
function sswaf_get_recent_log_entries( $count = 50 ) {

	$log_file = apply_filters( 'sswaf_log_file', sswaf_get_log_path() );

	if ( ! file_exists( $log_file ) || filesize( $log_file ) === 0 ) {
		return array();
	}

	// File contains only the die guard — no actual entries
	$guard_size = strlen( sswaf_get_log_guard() );

	if ( filesize( $log_file ) <= $guard_size ) {
		return array();
	}

	// Read file contents using WP_Filesystem-compatible approach
	$content = file_get_contents( $log_file );

	// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- reading local log file
	if ( false === $content ) {
		return array();
	}

	$lines = explode( "\n", trim( $content ) );

	// Filter out die guard and empty lines
	$lines = array_filter( $lines, function ( $line ) {
		return '' !== $line && strpos( $line, '<?php if ( ! defined( \'ABSPATH\' ) ) exit;' ) !== 0;
	} );

	$lines = array_slice( $lines, -$count );
	return array_reverse( $lines );
}

/**
 * A log line for the viewer, as valid UTF-8: bytes that are not valid UTF-8 are shown as \xNN.
 * esc_html() returns '' for invalid UTF-8, so one such byte (e.g. raw in a URI) used to hide the
 * whole entry. The log file itself keeps the raw bytes.
 */
function sswaf_log_display_text( $text ) {

	if ( 1 === preg_match( '//u', $text ) ) {
		return $text;
	}

	// Well-formed UTF-8 sequences are kept; any other byte is caught by the last group.
	return preg_replace_callback(
		'/[\x00-\x7F]+|[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}|(.)/s',
		function ( $m ) {
			return isset( $m[1] ) ? sprintf( '\x%02X', ord( $m[1] ) ) : $m[0];
		},
		$text
	);
}

// ── Settings Page Output ─────────────────────────────────────────────────────
function sswaf_settings_page() {

	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$logging_enabled = get_option( 'sswaf_enable_logging', false );
	$anonymize_ip = get_option( 'sswaf_anonymize_ip', false );
	$log_retention = (int) get_option( 'sswaf_log_retention', 3 );
	$rule_stats = sswaf_get_rule_stats();
	$log_file = apply_filters( 'sswaf_log_file', sswaf_get_log_path() );
	$log_size = file_exists( $log_file ) ? filesize( $log_file ) : 0;
	$log_entries = $logging_enabled ? sswaf_get_recent_log_entries( 50 ) : array();
	$log_problem = sswaf_log_write_problem();
	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- display-only status flags, no data processing
	$cleared = isset( $_GET['cleared'] ) ? sanitize_text_field( wp_unslash( $_GET['cleared'] ) ) : '';
	$mu_installed = isset( $_GET['mu_installed'] ) && '1' === $_GET['mu_installed'];
	$mu_failed = isset( $_GET['mu_failed'] ) && '1' === $_GET['mu_failed'];
	$whitelist_saved = isset( $_GET['whitelist_saved'] ) ? sanitize_text_field( wp_unslash( $_GET['whitelist_saved'] ) ) : '';
	$blacklist_saved = isset( $_GET['blacklist_saved'] ) ? sanitize_text_field( wp_unslash( $_GET['blacklist_saved'] ) ) : '';
	$pin_saved = isset( $_GET['pin_saved'] ) && '1' === $_GET['pin_saved'];
	$pin_error = isset( $_GET['pin_error'] ) ? sanitize_text_field( wp_unslash( $_GET['pin_error'] ) ) : '';
	// phpcs:enable WordPress.Security.NonceVerification.Recommended

	?>
	<div class="wrap">
		<h1>Secure Owl Firewall</h1>
		<p>Smart rule-based protection that blocks threats and secures your site from attacks.</p>

		<?php

		if ( '1' === $cleared ) : ?>
			<div class="notice notice-success is-dismissible">
				<p>Log cleared successfully.</p>
			</div>
			<?php
		elseif ( '0' === $cleared ) : ?>
			<div class="notice notice-error is-dismissible">
				<p>The log could not be cleared: the file or its folder is not writable. Nothing was changed.</p>
			</div>
			<?php
		endif; ?>

		<?php

		if ( '1' === $whitelist_saved ) : ?>
			<div class="notice notice-success is-dismissible">
				<p>IP whitelist saved successfully.</p>
			</div>
			<?php
		elseif ( '0' === $whitelist_saved ) : ?>
			<div class="notice notice-error is-dismissible">
				<p>The IP whitelist could not be saved: <code><?php echo esc_html( sswaf_log_dir() ); ?></code> is not writable. The list was not changed.</p>
			</div>
			<?php
		endif; ?>

		<?php if ( '' !== $log_problem ) : ?>
			<div class="notice notice-error">
				<p><?php echo esc_html( $log_problem ); ?></p>
			</div>
		<?php endif; ?>

		<?php if ( 'damaged' === sswaf_list_file_status( sswaf_whitelist_file() ) ) : ?>
			<div class="notice notice-error">
				<p>The IP whitelist file <code><?php echo esc_html( sswaf_whitelist_file() ); ?></code> is damaged or unreadable. The firewall treats the list as empty until it is saved again.</p>
			</div>
		<?php endif; ?>

		<?php

		if ( '1' === $blacklist_saved ) : ?>
			<div class="notice notice-success is-dismissible">
				<p>IP blacklist saved successfully.</p>
			</div>
			<?php
		elseif ( '0' === $blacklist_saved ) : ?>
			<div class="notice notice-error is-dismissible">
				<p>The IP blacklist could not be saved: <code><?php echo esc_html( sswaf_log_dir() ); ?></code> is not writable. The list was not changed.</p>
			</div>
			<?php
		endif; ?>

		<?php if ( 'damaged' === sswaf_list_file_status( sswaf_blacklist_file() ) ) : ?>
			<div class="notice notice-error">
				<p>The IP blacklist file <code><?php echo esc_html( sswaf_blacklist_file() ); ?></code> is damaged or unreadable. The firewall treats the list as empty until it is saved again.</p>
			</div>
		<?php endif; ?>

		<?php
		$rejected_key = 'sswaf_rejected_' . get_current_user_id();
		$rejected     = get_transient( $rejected_key );
		delete_transient( $rejected_key );

		if ( is_array( $rejected ) && ! empty( $rejected['entries'] ) ) : ?>
			<div class="notice notice-warning is-dismissible">
				<p>These IP <?php echo esc_html( $rejected['list'] ); ?> entries were not saved:</p>
				<ul>
					<?php foreach ( $rejected['entries'] as $entry => $reason ) : ?>
						<li><code><?php echo esc_html( $entry ); ?></code> — <?php echo esc_html( $reason ); ?></li>
					<?php endforeach; ?>
				</ul>
			</div>
			<?php
		endif; ?>

		<?php

		if ( $mu_installed ) : ?>
			<div class="notice notice-success is-dismissible">
				<p>MU-Plugin loader installed successfully. The firewall will run at earliest priority on the next request.</p>
			</div>
			<?php
		endif; ?>

		<?php

		if ( $pin_saved ) : ?>
			<div class="notice notice-success is-dismissible">
				<p>Login PIN settings saved.</p>
			</div>
			<?php
		endif; ?>

		<?php

		if ( 'invalid' === $pin_error ) : ?>
			<div class="notice notice-error is-dismissible">
				<p>Invalid PIN. Must be 4–20 digits only. Nothing was saved.</p>
			</div>
			<?php
		elseif ( 'missing' === $pin_error ) : ?>
			<div class="notice notice-error is-dismissible">
				<p>Enter a PIN to enable the Login PIN. Nothing was saved.</p>
			</div>
			<?php
		endif; ?>

		<?php

		if ( $mu_failed ) : ?>
			<div class="notice notice-error is-dismissible">
				<p>Failed to install MU-Plugin loader. Check that <code><?php echo esc_html( WPMU_PLUGIN_DIR ); ?></code> is
					writable.</p>
			</div>
			<?php
		endif; ?>

		<?php

		if ( 'missing' === $rule_stats['error'] ) : ?>
			<div class="notice notice-error">
				<p><strong>Warning:</strong> Rules file not found. The firewall is not active. Expected location:
					<code><?php echo esc_html( $rule_stats['path'] ); ?></code>
				</p>
			</div>
			<?php
		elseif ( 'invalid' === $rule_stats['error'] ) : ?>
			<div class="notice notice-error">
				<p><strong>Warning:</strong> The rules file is not valid JSON (<?php echo esc_html( $rule_stats['error_detail'] ); ?>).
					The firewall is not active. File: <code><?php echo esc_html( $rule_stats['path'] ); ?></code>
				</p>
			</div>
			<?php
		endif; ?>

		<?php
		$invalid_rule_ids = sswaf_invalid_rule_ids();

		if ( ! empty( $invalid_rule_ids ) ) : ?>
			<div class="notice notice-error">
				<p><strong>Warning:</strong> These rules have an invalid pattern and are skipped:
					<code><?php echo esc_html( implode( ', ', array_map( 'intval', $invalid_rule_ids ) ) ); ?></code>
				</p>
			</div>
			<?php
		endif; ?>

		<!-- Rule Stats -->
		<div class="card" style="max-width:720px;">
			<h2>Rule Statistics</h2>
			<table class="widefat striped" style="max-width:680px;">
				<tbody>
					<tr>
						<td><strong>Total rules</strong></td>
						<td><?php echo (int) $rule_stats['total']; ?> (<?php echo (int) $rule_stats['enabled']; ?>
							enabled,
							<?php echo (int) $rule_stats['disabled']; ?> disabled)
						</td>
					</tr>
					<?php

					foreach ( $rule_stats['by_target'] as $target => $counts ) : ?>
						<tr>
							<td>&nbsp;&nbsp;&nbsp;<?php echo esc_html( $target ); ?></td>
							<td><?php echo (int) $counts['enabled']; ?>
								enabled<?php

								if ( $counts['disabled'] > 0 ) {
									echo ', ' . (int) $counts['disabled'] . ' disabled';
								}

								?>
							</td>
						</tr>
						<?php
					endforeach; ?>
				</tbody>
			</table>
		</div>

		<br>

		<!-- Settings Form -->
		<div class="card" style="max-width:720px;">
			<h2>Settings</h2>
			<form method="post" action="options.php">
				<?php settings_fields( 'sswaf_options' ); ?>
				<?php
				$rate_enabled = get_option( 'sswaf_rate_limiting', false );
				$rl_bounds = sswaf_rate_limit_bounds();
				$rl_value = function ( $option ) use ( $rl_bounds ) {
					return sswaf_clamp_rate_limit_value( $option, get_option( $option, $rl_bounds[ $option ][2] ) );
				};
				$ip_threshold = $rl_value( 'sswaf_rate_limit_ip_threshold' );
				$ip_duration = $rl_value( 'sswaf_rate_limit_ip_duration' );
				$ip_window = $rl_value( 'sswaf_rate_limit_ip_window' );
				$subnet_enabled = get_option( 'sswaf_rate_limit_subnet', false );
				$subnet_threshold = $rl_value( 'sswaf_rate_limit_subnet_threshold' );
				$subnet_duration = $rl_value( 'sswaf_rate_limit_subnet_duration' );
				$subnet_window = $rl_value( 'sswaf_rate_limit_subnet_window' );
				?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row">Enable logging</th>
						<td>
							<label>
								<input type="checkbox" name="sswaf_enable_logging" value="1" <?php checked( $logging_enabled ); ?>>
								Log blocked requests to <code><?php echo esc_html( $log_file ); ?></code>
							</label>
							<p class="description">Max log size: <?php echo esc_html( size_format( sswaf_log_max_size() ) ); ?>.
								Auto-rotated when exceeded.</p>
						</td>
					</tr>
					<tr>
						<th scope="row">Anonymize IP addresses</th>
						<td>
							<label>
								<input type="checkbox" name="sswaf_anonymize_ip" value="1" <?php checked( $anonymize_ip ); ?>>
								Mask the visitor's IP address in the firewall log
							</label>
							<p class="description">Helps with data minimization (e.g. GDPR) by recording IP addresses with the last octet
								zeroed out (e.g., <code>192.168.1.0</code>). Rate limiting still internally uses the real IP
								for protection.</p>
						</td>
					</tr>
					<tr>
						<th scope="row">Log retention policy</th>
						<td>
							<select name="sswaf_log_retention">
								<option value="1" <?php selected( $log_retention, 1 ); ?>>1 month</option>
								<option value="3" <?php selected( $log_retention, 3 ); ?>>3 months</option>
								<option value="6" <?php selected( $log_retention, 6 ); ?>>6 months</option>
							</select>
							<p class="description">Logs older than the selected retention period will be completely reset.
								Minimum 1 month. Note: Periodic cleanup relies on WordPress Cron; for exact timing, systemic
								cron is recommended.</p>
						</td>
					</tr>
					<tr>
						<th scope="row">Rate limiting</th>
						<td>
							<label>
								<input type="checkbox" name="sswaf_rate_limiting" value="1" <?php checked( $rate_enabled ); ?> id="sswaf-rate-toggle">
								Temporarily ban IPs that trigger too many blocks
							</label>
							<p class="description">Uses transients for storage. Zero overhead when disabled. With object
								cache (Redis/Memcached), checks are in-memory.</p>
						</td>
					</tr>
				</table>

				<div id="sswaf-rate-settings" style="<?php

				if ( ! $rate_enabled ) {
					echo 'display:none;';
				}

				?> margin-left:10px; padding:12px 16px; border-left:3px solid #2271b1; background:#f6f7f7;">
					<h4 style="margin-top:0;">IP Rate Limiting</h4>
					<table class="form-table" role="presentation" style="margin-top:0;">
						<tr>
							<th scope="row">Threshold</th>
							<td>
								<input type="number" name="sswaf_rate_limit_ip_threshold"
									value="<?php echo (int) $ip_threshold; ?>" min="<?php echo (int) $rl_bounds['sswaf_rate_limit_ip_threshold'][0]; ?>" max="<?php echo (int) $rl_bounds['sswaf_rate_limit_ip_threshold'][1]; ?>" style="width:70px;">
								blocks within
								<input type="number" name="sswaf_rate_limit_ip_window"
									value="<?php echo (int) $ip_window; ?>" min="<?php echo (int) $rl_bounds['sswaf_rate_limit_ip_window'][0]; ?>" max="<?php echo (int) $rl_bounds['sswaf_rate_limit_ip_window'][1]; ?>" style="width:70px;">
								seconds
								<p class="description">How many blocks before the IP gets banned.</p>
							</td>
						</tr>
						<tr>
							<th scope="row">Ban duration</th>
							<td>
								<input type="number" name="sswaf_rate_limit_ip_duration"
									value="<?php echo (int) $ip_duration; ?>" min="<?php echo (int) $rl_bounds['sswaf_rate_limit_ip_duration'][0]; ?>" max="<?php echo (int) $rl_bounds['sswaf_rate_limit_ip_duration'][1]; ?>" style="width:70px;">
								seconds
								<p class="description">How long the IP stays banned. During ban, all requests are rejected
									without running rules (performance win).</p>
							</td>
						</tr>
					</table>

					<h4>Subnet Rate Limiting</h4>
					<table class="form-table" role="presentation" style="margin-top:0;">
						<tr>
							<th scope="row">Enable</th>
							<td>
								<label>
									<input type="checkbox" name="sswaf_rate_limit_subnet" value="1" <?php checked( $subnet_enabled ); ?>>
									Also track /24 subnets (IPv4) and /64 prefixes (IPv6)
								</label>
								<p class="description">Higher risk of false positives on shared hosting or mobile networks.
									Use with caution.</p>
							</td>
						</tr>
						<tr>
							<th scope="row">Threshold</th>
							<td>
								<input type="number" name="sswaf_rate_limit_subnet_threshold"
									value="<?php echo (int) $subnet_threshold; ?>" min="<?php echo (int) $rl_bounds['sswaf_rate_limit_subnet_threshold'][0]; ?>" max="<?php echo (int) $rl_bounds['sswaf_rate_limit_subnet_threshold'][1]; ?>" style="width:70px;">
								blocks within
								<input type="number" name="sswaf_rate_limit_subnet_window"
									value="<?php echo (int) $subnet_window; ?>" min="<?php echo (int) $rl_bounds['sswaf_rate_limit_subnet_window'][0]; ?>" max="<?php echo (int) $rl_bounds['sswaf_rate_limit_subnet_window'][1]; ?>" style="width:70px;">
								seconds
							</td>
						</tr>
						<tr>
							<th scope="row">Ban duration</th>
							<td>
								<input type="number" name="sswaf_rate_limit_subnet_duration"
									value="<?php echo (int) $subnet_duration; ?>" min="<?php echo (int) $rl_bounds['sswaf_rate_limit_subnet_duration'][0]; ?>" max="<?php echo (int) $rl_bounds['sswaf_rate_limit_subnet_duration'][1]; ?>" style="width:70px;">
								seconds
							</td>
						</tr>
					</table>
				</div>

				<?php submit_button( 'Save Settings' ); ?>
			</form>
		</div>

		<br>

		<!-- Login Security -->
		<div class="card" style="max-width:720px;">
			<h2>Login Security</h2>
			<p>Three layers of login protection. Honeypot catches automated bots with zero friction for legitimate users. Speed limit rejects submissions too fast to come from a person. PIN adds a second secret that must be entered together with the password; repeated failed logins pause logins to that account for a few minutes.</p>
			<p class="description">These layers protect the standard login page (wp-login.php) and login forms built with <code>wp_login_form()</code>. A login form from your theme or another plugin that sends logins to wp-login.php does not include these fields, so logins through it will fail while the PIN or the speed limit is on. Disable XML-RPC if your site does not use it.</p>
			<form method="post">
				<?php wp_nonce_field( 'sswaf_pin_action', 'sswaf_pin_nonce' ); ?>
				<?php
				$hp_enabled    = get_option( 'sswaf_honeypot_enabled', false );
				$pin_enabled   = get_option( 'sswaf_login_pin_enabled', false );
				$speed_enabled = get_option( 'sswaf_speed_limit_enabled', false );
				$pin_is_set    = ! empty( get_option( 'sswaf_login_pin', '' ) );
				?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row">Honeypot field</th>
						<td>
							<label>
								<input type="checkbox" name="sswaf_honeypot_enabled" value="1" <?php checked( $hp_enabled ); ?>>
								Add hidden bait field to login form (blocks naive bots)
							</label>
							<p class="description">Zero friction for legitimate users — the field is invisible and auto-filled only by bots.</p>
						</td>
					</tr>
					<tr>
						<th scope="row">Speed limit</th>
						<td>
							<label>
								<input type="checkbox" name="sswaf_speed_limit_enabled" value="1" <?php checked( $speed_enabled ); ?>>
								Reject login submissions that come too fast (anti-bot)
							</label>
							<p class="description"><strong>Warning:</strong> This adds hidden fields to the standard login form and to forms built with <code>wp_login_form()</code>, and rejects submissions without them. <strong>A login form from your theme or another plugin does not get these fields, so logins through it will fail.</strong> A page with a login form must not be served from a page cache while this is enabled.</p>
						</td>
					</tr>
					<tr>
						<th scope="row">Enable Login PIN</th>
						<td>
							<label>
								<input type="checkbox" name="sswaf_login_pin_enabled" id="sswaf-pin-toggle" value="1" <?php checked( $pin_enabled ); ?>>
								Add PIN field to login page
							</label>
						</td>
					</tr>
					<tr>
						<th scope="row">Current PIN</th>
						<td>
							<?php if ( $pin_is_set ) : ?>
								<span style="color:#00a32a;">&#10003; PIN is set</span>
							<?php elseif ( $pin_enabled ) : ?>
								<span style="color:#d63638;">&#9888; Enabled, but no PIN is set, so the PIN is not enforced. Enter a new PIN below.</span>
							<?php else : ?>
								<span style="color:#72777c;">&#8212; No PIN set</span>
							<?php endif; ?>
						</td>
					</tr>
					<tr id="sswaf-pin-settings">
						<th scope="row">New PIN</th>
						<td>
							<input type="password" name="sswaf_pin_new" id="sswaf_pin_new" value="" size="20" autocomplete="off" placeholder="Digits only, 4–20 characters" pattern="\d{4,20}">
							<p class="description">Leave blank to keep the current PIN. Enter a new PIN (digits only) to change it.</p>
						</td>
					</tr>
				</table>
				<p>
					<?php submit_button( 'Save Login PIN', 'primary', 'sswaf_save_pin', false ); ?>
					<?php if ( $pin_is_set ) : ?>
						&nbsp;
						<?php submit_button( 'Remove PIN', 'delete', 'sswaf_remove_pin', false, array( 'onclick' => 'return confirm("Remove the login PIN?")' ) ); ?>
					<?php endif; ?>
				</p>
			</form>
		</div>

		<br>

		<!-- IP Whitelist -->
		<div class="card" style="max-width:720px;">
			<h2>IP Whitelist</h2>
			<p>IP addresses and CIDR ranges listed here will bypass all firewall rules and rate limiting.</p>
			<form method="post">
				<?php wp_nonce_field( 'sswaf_whitelist_action' ); ?>
				<?php $wl_entries = sswaf_load_whitelist(); ?>
				<textarea name="sswaf_ip_whitelist" rows="6" cols="50"
					style="font-family:monospace; font-size:13px; width:100%; max-width:500px;"
					placeholder="One entry per line, e.g.&#10;203.0.113.5&#10;10.0.0.0/8&#10;2001:db8::/32"><?php echo esc_textarea( implode( "\n", $wl_entries ) ); ?></textarea>
				<p class="description">One IP or CIDR range per line. Supports IPv4 and IPv6. Invalid entries, ranges wider
					than /8 (IPv4) or /16 (IPv6) and duplicates are not saved; you'll see which ones and why. Also available
					via the <code>sswaf_ip_whitelist</code> filter hook.</p>
				<?php sswaf_ignored_entries_notice( $wl_entries ); ?>
				<?php submit_button( 'Save Whitelist', 'secondary', 'sswaf_save_whitelist' ); ?>
			</form>
		</div>

		<br>

		<!-- IP Blacklist -->
		<div class="card" style="max-width:720px;">
			<h2>IP Blacklist</h2>
			<p>IP addresses and CIDR ranges listed here will be blocked immediately, before any rules run. Whitelist takes precedence.</p>
			<form method="post">
				<?php wp_nonce_field( 'sswaf_blacklist_action' ); ?>
				<?php $bl_entries = sswaf_load_blacklist(); ?>
				<textarea name="sswaf_ip_blacklist" rows="6" cols="50"
					style="font-family:monospace; font-size:13px; width:100%; max-width:500px;"
					placeholder="One entry per line, e.g.&#10;203.0.113.5&#10;10.0.0.0/8&#10;2001:db8::/32"><?php echo esc_textarea( implode( "\n", $bl_entries ) ); ?></textarea>
				<p class="description">One IP or CIDR range per line. Supports IPv4 and IPv6. Invalid entries, ranges wider
					than /8 (IPv4) or /16 (IPv6) and duplicates are not saved; you'll see which ones and why. An entry that would block your own current address is refused. Also available
					via the <code>sswaf_ip_blacklist</code> filter hook.</p>
				<?php sswaf_ignored_entries_notice( $bl_entries ); ?>
				<?php submit_button( 'Save Blacklist', 'secondary', 'sswaf_save_blacklist' ); ?>
			</form>
		</div>

		<br>

		<!-- Rule Management -->
		<div class="card" style="max-width:720px;">
			<h2>Rule Management</h2>
			<p>Toggle individual rules on/off. Changes take effect immediately. Disabled rules are stored separately and
				survive rule file updates.</p>

			<?php
			$all_rules = sswaf_load_all_rules();
			$disabled_ids = get_option( 'sswaf_disabled_rules', array() );

			if ( ! is_array( $disabled_ids ) ) {
				$disabled_ids = array();
			}

			// Collect unique targets for filter
			$targets = array();

			foreach ( $all_rules as $r ) {
				$t = isset( $r['target'] ) ? $r['target'] : '';

				if ( $t && ! in_array( $t, $targets, true ) ) {
					$targets[] = $t;
				}
			}

			sort( $targets );
			?>

			<div style="display:flex; gap:10px; margin-bottom:12px; align-items:center; flex-wrap:wrap;">
				<input type="text" id="sswaf-rule-search" placeholder="Search rules (ID, message, tag)..."
					style="width:300px;">
				<select id="sswaf-rule-filter-target">
					<option value="">All targets</option>
					<?php

					foreach ( $targets as $t ) : ?>
						<option value="<?php echo esc_attr( $t ); ?>"><?php echo esc_html( $t ); ?></option>
						<?php
					endforeach; ?>
				</select>
				<select id="sswaf-rule-filter-status">
					<option value="">All statuses</option>
					<option value="enabled">Enabled only</option>
					<option value="disabled">Disabled only</option>
				</select>
				<span id="sswaf-rule-count" style="color:#646970; font-size:13px;"></span>
			</div>

			<div style="max-height:500px; overflow-y:auto; border:1px solid #c3c4c7; border-radius:4px;">
				<table class="widefat striped" id="sswaf-rules-table" style="margin:0;">
					<thead style="position:sticky; top:0; background:#f0f0f1; z-index:1;">
						<tr>
							<th style="width:60px;">Status</th>
							<th style="width:50px;">ID</th>
							<th style="width:110px;">Target</th>
							<th style="width:50px;">Sev.</th>
							<th>Message</th>
							<th style="width:140px;">Tags</th>
						</tr>
					</thead>
					<tbody>
						<?php

						foreach ( $all_rules as $rule ) :
							$rid = (int) $rule['id'];
							$in_json = isset( $rule['enabled'] ) && true === $rule['enabled'];
							$user_off = in_array( $rid, $disabled_ids, true );
							$effective = $in_json && ! $user_off;
							$can_toggle = $in_json; // Only JSON-enabled rules can be toggled
							$tags_str = isset( $rule['tags'] ) ? implode( ', ', $rule['tags'] ) : '';
							$severity = isset( $rule['severity'] ) ? (int) $rule['severity'] : 0;
							$message = isset( $rule['message'] ) ? $rule['message'] : '';
							$target = isset( $rule['target'] ) ? $rule['target'] : '';
							?>
							<tr class="sswaf-rule-row" data-id="<?php echo intval( $rid ); ?>"
								data-target="<?php echo esc_attr( $target ); ?>"
								data-status="<?php echo $effective ? 'enabled' : 'disabled'; ?>"
								data-search="<?php echo esc_attr( $rid . ' ' . strtolower( $message . ' ' . $tags_str . ' ' . $target ) ); ?>"
								style="<?php

								if ( ! $effective ) {
									echo 'opacity:0.6;';
								}

								?>">
								<td>
									<?php

									if ( $can_toggle ) : ?>
										<button type="button" class="sswaf-toggle button button-small"
											data-rule-id="<?php echo intval( $rid ); ?>"
											data-action="<?php echo $effective ? 'disable' : 'enable'; ?>"
											style="min-width:54px; color:<?php echo $effective ? '#00a32a' : '#dc3232'; ?>;">
											<?php echo $effective ? '&#10003; On' : '&#10007; Off'; ?>
										</button>
										<?php
									else : ?>
										<span style="color:#646970; font-size:12px;">Off (JSON)</span>
										<?php
									endif; ?>
								</td>
								<td><code style="word-break: normal;"><?php echo intval( $rid ); ?></code></td>
								<td><code style="font-size:11px; word-break: normal;"><?php echo esc_html( $target ); ?></code>
								</td>
								<td>
									<?php
									$sev_colors = array(
										1 => '#dc3232',
										2 => '#d63638',
										3 => '#dba617',
										4 => '#72aee6',
										5 => '#a7aaad',
									);
									$sev_color = isset( $sev_colors[ $severity ] ) ? $sev_colors[ $severity ] : '#a7aaad';
									?>
									<span
										style="color:<?php echo esc_attr( $sev_color ); ?>; font-weight:600;"><?php echo intval( $severity ); ?></span>
								</td>
								<td><?php echo esc_html( $message ); ?></td>
								<td><span style="font-size:11px; color:#646970;"><?php echo esc_html( $tags_str ); ?></span>
								</td>
							</tr>
							<?php
						endforeach; ?>
					</tbody>
				</table>
			</div>

			<?php

			if ( ! empty( $disabled_ids ) ) : ?>
				<p style="margin-top:10px; color:#646970;">
					<strong><?php echo intval( count( $disabled_ids ) ); ?></strong> rule(s) disabled by user:
					<code><?php echo esc_html( implode( ', ', $disabled_ids ) ); ?></code>
				</p>
				<?php
			endif; ?>
		</div>

		<br>

		<!-- Log Viewer -->
		<div class="card" style="max-width:720px;">
			<h2>Firewall Log</h2>

			<?php

			if ( ! $logging_enabled ) : ?>
				<p>Logging is currently disabled. Enable it above to start recording blocked requests.</p>
				<?php
			else : ?>
				<p>
					Log size: <strong><?php echo esc_html( size_format( $log_size ) ); ?></strong> /
					<?php echo esc_html( size_format( sswaf_log_max_size() ) ); ?>
					<?php

					if ( $log_size > 0 ) : ?>
						&nbsp;&mdash;&nbsp;showing last <?php echo intval( count( $log_entries ) ); ?> entries (newest first)
						<?php
					endif; ?>
				</p>

				<div style="display:flex; gap:8px; margin-bottom:12px;">
					<?php

					if ( $log_size > 0 ) : ?>
						<form method="post" style="display:inline;">
							<?php wp_nonce_field( 'sswaf_clear_log_action' ); ?>
							<input type="submit" name="sswaf_clear_log" class="button" value="Clear Log"
								onclick="return confirm('Clear the entire log?');">
						</form>
						<?php
						$download_url = wp_nonce_url( add_query_arg( array(
							'page' => 'sswaf-settings',
							'sswaf_download_log' => '1',
						), admin_url( 'options-general.php' ) ), 'sswaf_download_log_action' );
						?>
						<a href="<?php echo esc_url( $download_url ); ?>" class="button">Download Log</a>
						<?php
					endif; ?>
				</div>

				<?php

				if ( ! empty( $log_entries ) ) : ?>
					<?php $allowed_log_html = array(
						'span' => array(
							'style' => array(),
						),
					); ?>
					<div style="max-height:420px; overflow-y:auto; background:#1d2327; padding:10px 14px; border-radius:4px;">
						<pre
							style="color:#c3c4c7; font-size:12px; line-height:1.6; margin:0; white-space:pre-wrap; word-break:break-all;"><?php

							foreach ( $log_entries as $entry ) {
								$entry = esc_html( sswaf_log_display_text( $entry ) );
								// Highlight severity
								$entry = preg_replace( '/\[severity:([12])\]/', '<span style="color:#dc3232;">[severity:$1]</span>', $entry );
								$entry = preg_replace( '/\[severity:3\]/', '<span style="color:#dba617;">[severity:3]</span>', $entry );
								$entry = preg_replace( '/\[severity:([45])\]/', '<span style="color:#72aee6;">[severity:$1]</span>', $entry );
								echo wp_kses( $entry, $allowed_log_html ) . "\n";
							}

							?></pre>
					</div>
					<?php
				elseif ( 0 === $log_size ) : ?>
					<p><em>No entries yet. Blocked requests will appear here.</em></p>
					<?php
				endif; ?>

				<?php
			endif; ?>
		</div>

		<br>

		<!-- Plugin Info -->
		<div class="card" style="max-width:720px;">
			<h2>Plugin Info</h2>
			<?php
			$mu_active = sswaf_mu_loader_active();
			$mu_loaded = defined( 'SSWAF_MU_LOADED' ) && SSWAF_MU_LOADED;
			?>
			<table class="widefat striped" style="max-width:680px;">
				<tbody>
					<tr>
						<td><strong>Version</strong></td>
						<td><?php echo esc_html( SSWAF_VERSION ); ?></td>
					</tr>
					<tr>
						<td><strong>MU-Plugin loader</strong></td>
						<td>
							<?php

							if ( $mu_active && $mu_loaded ) : ?>
								<span style="color:#00a32a;">&#10003; Active</span> &mdash; engine runs on
								<code>muplugins_loaded</code> (earliest)
								<?php
							elseif ( $mu_active ) : ?>
								<span style="color:#dba617;">&#9888; Installed but not loaded</span> &mdash; may require a page
								reload
								<?php
							else : ?>
								<span style="color:#dc3232;">&#10007; Not installed</span> &mdash; engine falls back to
								<code>plugins_loaded</code>
								<?php
							endif; ?>
						</td>
					</tr>
					<?php

					if ( ! $mu_active && sswaf_can_repair_mu_loader() ) : ?>
						<tr>
							<td></td>
							<td>
								<form method="post" style="display:inline;">
									<?php wp_nonce_field( 'sswaf_repair_mu_action' ); ?>
									<input type="submit" name="sswaf_repair_mu" class="button button-small"
										value="Install MU-Plugin Loader">
								</form>
								<p class="description">Installs the loader to
									<code><?php echo esc_html( SSWAF_MU_FILE ); ?></code>
								</p>
							</td>
						</tr>
						<?php
					endif; ?>
					<tr>
						<td><strong>Rules file</strong></td>
						<td><code><?php echo esc_html( $rule_stats['path'] ); ?></code></td>
					</tr>
					<tr>
						<td><strong>Log file</strong></td>
						<td><code><?php echo esc_html( $log_file ); ?></code>
							<?php if ( '' !== $log_problem ) : ?>
								<br><span style="color:#dc3232;">&#10007; Could not be written since <?php echo esc_html( gmdate( 'Y-m-d H:i', (int) get_option( 'sswaf_log_write_failed' ) ) ); ?> UTC</span>
							<?php endif; ?>
						</td>
					</tr>
					<tr>
						<td><strong>POST scanning</strong></td>
						<td><?php echo apply_filters( 'sswaf_post_scanning', true ) ? 'Enabled (default)' : 'Disabled'; ?>
						</td>
					</tr>
					<tr>
						<td><strong>Rate limiting</strong></td>
						<td><?php

						if ( sswaf_rate_limit_enabled() ) {
							$rl_ip = sswaf_rate_limit_setting( 'sswaf_rate_limit_ip_threshold' ) . ' hits/' . sswaf_rate_limit_setting( 'sswaf_rate_limit_ip_window' ) . 's → ban ' . sswaf_rate_limit_setting( 'sswaf_rate_limit_ip_duration' ) . 's';
							echo 'Enabled (IP: ' . esc_html( $rl_ip ) . ')';

							if ( get_option( 'sswaf_rate_limit_subnet', false ) ) {
								$rl_sub = sswaf_rate_limit_setting( 'sswaf_rate_limit_subnet_threshold' ) . ' hits/' . sswaf_rate_limit_setting( 'sswaf_rate_limit_subnet_window' ) . 's → ban ' . sswaf_rate_limit_setting( 'sswaf_rate_limit_subnet_duration' ) . 's';
								echo ' + Subnet: ' . esc_html( $rl_sub );
							}
						} else {
							echo 'Disabled';
						}

						?></td>
					</tr>
					<tr>
						<td><strong>IP whitelist</strong></td>
						<td><?php
						$wl_file = sswaf_load_whitelist();
						$wl_hook = apply_filters( 'sswaf_ip_whitelist', array() );
						$wl_total = count( $wl_file ) + count( $wl_hook );

						if ( $wl_total > 0 ) {
							echo intval( $wl_total ) . ' entry(s)';
							$parts = array();

							if ( ! empty( $wl_file ) ) {
								$parts[] = intval( count( $wl_file ) ) . ' from settings';
							}

							if ( ! empty( $wl_hook ) ) {
								$parts[] = intval( count( $wl_hook ) ) . ' from filter hook';
							}

							echo ' (' . esc_html( implode( ', ', $parts ) ) . ')';
						} else {
							echo 'None';
						}

						?></td>
					</tr>
					<tr>
						<td><strong>IP blacklist</strong></td>
						<td><?php
						$bl_file = sswaf_load_blacklist();
						$bl_hook = apply_filters( 'sswaf_ip_blacklist', array() );
						$bl_total = count( $bl_file ) + count( $bl_hook );

						if ( $bl_total > 0 ) {
							echo intval( $bl_total ) . ' entry(s)';
							$parts = array();

							if ( ! empty( $bl_file ) ) {
								$parts[] = intval( count( $bl_file ) ) . ' from settings';
							}

							if ( ! empty( $bl_hook ) ) {
								$parts[] = intval( count( $bl_hook ) ) . ' from filter hook';
							}

							echo ' (' . esc_html( implode( ', ', $parts ) ) . ')';
						} else {
							echo 'None';
						}

						?></td>
					</tr>
				</tbody>
			</table>
		</div>

	</div>
	<?php
}
