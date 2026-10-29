<?php
/*
	Secure Owl Firewall - Uninstall
	Removes all plugin data when the plugin is deleted; on a network, from every site.
*/

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	die();
}

/**
 * Removes the plugin data of the current site: options, the cron event, transients and the
 * data folder in uploads.
 */
function sswaf_uninstall_site() {
	global $wpdb, $wp_filesystem;

	$options = array(
		'sswaf_enable_logging',
		'sswaf_disabled_rules',
		'sswaf_log_filename',
		'sswaf_rate_limiting',
		'sswaf_rate_limit_ip_threshold',
		'sswaf_rate_limit_ip_duration',
		'sswaf_rate_limit_ip_window',
		'sswaf_rate_limit_subnet',
		'sswaf_rate_limit_subnet_threshold',
		'sswaf_rate_limit_subnet_duration',
		'sswaf_rate_limit_subnet_window',
		'sswaf_anonymize_ip',
		'sswaf_log_retention',
		'sswaf_version',
		'sswaf_login_pin_enabled',
		'sswaf_login_pin',
		'sswaf_honeypot_enabled',
		'sswaf_speed_limit_enabled',
		'sswaf_list_key',
		'sswaf_log_write_failed',
	);

	foreach ( $options as $option ) {
		delete_option( $option );
	}

	// Clear scheduled cron actions
	wp_clear_scheduled_hook( 'sswaf_daily_log_cleanup' );

	// Transients (rate limiting, login lockout, notices). "_" is a LIKE wildcard, hence esc_like().
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time bulk cleanup during uninstall, no single-key API available
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_sswaf_' ) . '%', $wpdb->esc_like( '_transient_timeout_sswaf_' ) . '%' ) );

	// Data folder in uploads, including hidden files (glob( '*' ) would skip them and keep the folder)
	$upload = wp_upload_dir();
	$dir    = $upload['basedir'] . '/secure-owl-firewall/';

	if ( ! is_dir( $dir ) ) {
		return;
	}

	foreach ( (array) scandir( $dir ) as $entry ) {
		if ( '.' !== $entry && '..' !== $entry && is_file( $dir . $entry ) ) {
			wp_delete_file( $dir . $entry );
		}
	}

	if ( empty( $wp_filesystem ) ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		WP_Filesystem();
	}

	if ( $wp_filesystem ) {
		$wp_filesystem->rmdir( $dir, true );
	}
}

if ( is_multisite() ) {
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $sswaf_site_id ) {
		switch_to_blog( $sswaf_site_id );
		sswaf_uninstall_site();
		restore_current_blog();
	}
} else {
	sswaf_uninstall_site();
}

// Remove mu-plugin loader (one file for the whole network)
$sswaf_mu_file = WPMU_PLUGIN_DIR . '/sswaf-loader.php';

if ( file_exists( $sswaf_mu_file ) ) {
	wp_delete_file( $sswaf_mu_file );
}
