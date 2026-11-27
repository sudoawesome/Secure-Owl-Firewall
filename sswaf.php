<?php
/*
	Plugin Name: Secure Owl Firewall
	Plugin URI: https://sajbersove.rs
	Description: Secure Owl Firewall is a smart rule-based protection that blocks threats and secures your site from attacks.
	Tags: firewall, security, waf, protection
	Author: Sajber Sove
	Author URI: https://sajbersove.rs
	Requires at least: 5.0
	Stable tag: 3.0.1
	Version:    3.0.1
	Requires PHP: 7.4
	Text Domain: secure-owl-firewall
	License: GPLv2 or later
	License URI: https://www.gnu.org/licenses/gpl-2.0.html
*/

if ( ! defined( 'ABSPATH' ) ) {
	die();
}

// ── Constants ────────────────────────────────────────────────────────────────
if ( ! defined( 'SSWAF_VERSION' ) ) {
	define( 'SSWAF_VERSION', '3.0.1' );
}

if ( ! defined( 'SSWAF_FILE' ) ) {
	define( 'SSWAF_FILE', __FILE__ );
}

if ( ! defined( 'SSWAF_BASE_FILE' ) ) {
	define( 'SSWAF_BASE_FILE', plugin_basename( __FILE__ ) );
}

if ( ! defined( 'SSWAF_DIR' ) ) {
	define( 'SSWAF_DIR', plugin_dir_path( __FILE__ ) );
}

if ( ! defined( 'SSWAF_URL' ) ) {
	define( 'SSWAF_URL', plugins_url( '/', __FILE__ ) );
}

if ( ! defined( 'SSWAF_RULES' ) ) {
	define( 'SSWAF_RULES', SSWAF_DIR . 'sswaf-rules.json' );
}

// Rotation reads the whole log on the blocked request (about twice its size in memory)
if ( ! defined( 'SSWAF_LOG_MAX' ) ) {
	define( 'SSWAF_LOG_MAX', 10 * 1024 * 1024 );
}

// The largest size the sswaf_log_max_size filter can set: rotation needs about twice the log size
// and the log viewer about 3.3 times (32 MB: 65 MB and 107 MB). A server with the memory for more
// can raise it in wp-config.php.
if ( ! defined( 'SSWAF_LOG_MAX_CAP' ) ) {
	define( 'SSWAF_LOG_MAX_CAP', 32 * 1024 * 1024 );
}

// Bytes of a matched fragment kept in a log entry (the rest is replaced by a marker)
if ( ! defined( 'SSWAF_LOG_MATCH_MAX' ) ) {
	define( 'SSWAF_LOG_MATCH_MAX', 200 );
}

if ( ! defined( 'SSWAF_MU_FILE' ) ) {
	define( 'SSWAF_MU_FILE', WPMU_PLUGIN_DIR . '/sswaf-loader.php' );
}

if ( ! defined( 'SSWAF_SPEED_LIMIT_SECONDS' ) ) {
	define( 'SSWAF_SPEED_LIMIT_SECONDS', 3 );
}

if ( ! defined( 'SSWAF_SPEED_LIMIT_MAX_AGE' ) ) {
	define( 'SSWAF_SPEED_LIMIT_MAX_AGE', 600 );
}

// Largest request body inspected (1 MB; 256 KB before 3.0). Bodies are matched in one pass
// (sswaf_join_values()), so the cost is linear; the limit bounds json_decode()'s memory.
if ( ! defined( 'SSWAF_JSON_MAX_BODY' ) ) {
	define( 'SSWAF_JSON_MAX_BODY', 1024 * 1024 );
}

// The largest body the sswaf_json_max_body filter can let through to inspection: a body of tiny
// JSON values needs about 21 times its size in memory and ~155 ms per MB without PCRE JIT
// (2 MB: 42 MB, 0.3 s), for any visitor. Raise it in wp-config.php only with the memory for it.
if ( ! defined( 'SSWAF_JSON_MAX_BODY_CAP' ) ) {
	define( 'SSWAF_JSON_MAX_BODY_CAP', 2 * 1024 * 1024 );
}

if ( ! defined( 'SSWAF_URLDECODE_MAX_PASSES' ) ) {
	define( 'SSWAF_URLDECODE_MAX_PASSES', 3 );
}

if ( ! defined( 'SSWAF_ENTITYDECODE_MAX_PASSES' ) ) {
	define( 'SSWAF_ENTITYDECODE_MAX_PASSES', 3 );
}

if ( ! defined( 'SSWAF_PIN_MAX_FAILURES' ) ) {
	define( 'SSWAF_PIN_MAX_FAILURES', 10 );
}

if ( ! defined( 'SSWAF_PIN_LOCKOUT' ) ) {
	define( 'SSWAF_PIN_LOCKOUT', 300 );
}

if ( ! defined( 'SSWAF_CIDR_MIN_V4' ) ) {
	define( 'SSWAF_CIDR_MIN_V4', 8 );
}

if ( ! defined( 'SSWAF_CIDR_MIN_V6' ) ) {
	define( 'SSWAF_CIDR_MIN_V6', 16 );
}

// ── Activation & where the plugin runs ───────────────────────────────────────
// Registered first and always: activating the plugin on a site loads this file again, which the MU
// loader has already loaded, so these hooks must exist even where the plugin is not active yet.
register_activation_hook( __FILE__, 'sswaf_activate' );
register_deactivation_hook( __FILE__, 'sswaf_deactivate' );

// Loaded by the MU loader from a symlinked plugin directory, the two hooks above carry the absolute
// path (see sswaf_is_this_plugin()) and never fire. WordPress fires these generic hooks, with the
// stored name, right before and after the plugin's own ones.
add_action( 'activate_plugin', 'sswaf_activate_by_name' );
add_action( 'deactivated_plugin', 'sswaf_deactivate_by_name', 10, 2 );

function sswaf_activate_by_name( $plugin ) {
	if ( SSWAF_BASE_FILE !== $plugin && sswaf_is_this_plugin( array( $plugin ) ) ) {
		sswaf_activate();
	}
}

function sswaf_deactivate_by_name( $plugin, $network_deactivating ) {
	if ( SSWAF_BASE_FILE !== $plugin && sswaf_is_this_plugin( array( $plugin ) ) ) {
		sswaf_deactivate( $network_deactivating );
	}
}

/**
 * True when the plugin is active on the current site: in this site's active plugins, or
 * network-activated on a network. The stored values are read without the option filters, so a
 * plugin that unloads other plugins on some URLs (by filtering active_plugins) cannot turn the
 * firewall off there.
 */
function sswaf_active_here() {
	global $wpdb;

	if ( is_multisite() ) {
		// Core loads the network options into this cache before plugins; the lookup is unfiltered.
		$network = wp_cache_get( get_current_network_id() . ':active_sitewide_plugins', 'site-options' );

		if ( false === $network ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the unfiltered stored value is needed, see above
			$network = maybe_unserialize( $wpdb->get_var( $wpdb->prepare( "SELECT meta_value FROM {$wpdb->sitemeta} WHERE meta_key = %s AND site_id = %d", 'active_sitewide_plugins', get_current_network_id() ) ) );
		}

		if ( is_array( $network ) && sswaf_is_this_plugin( array_keys( $network ) ) ) {
			return true;
		}
	}

	$options = wp_load_alloptions();
	$active = isset( $options['active_plugins'] ) ? maybe_unserialize( $options['active_plugins'] ) : array();

	return sswaf_is_this_plugin( (array) $active );
}

/**
 * True when one of the plugin names (as stored in the active plugin lists) is this file. The MU
 * loader includes it before WordPress maps symlinked plugin directories to their real paths, so in a
 * symlinked plugin directory (or under a symlinked wp-content) SSWAF_BASE_FILE is still the absolute
 * path here: names of a file called like this one are then compared by their real path.
 */
function sswaf_is_this_plugin( $plugins ) {
	if ( in_array( SSWAF_BASE_FILE, $plugins, true ) ) {
		return true;
	}

	foreach ( $plugins as $plugin ) {
		if ( is_string( $plugin ) && basename( $plugin ) === basename( __FILE__ ) && realpath( WP_PLUGIN_DIR . '/' . $plugin ) === realpath( __FILE__ ) ) {
			return true;
		}
	}

	return false;
}

// The MU loader loads this file on every site of a network (and on a single site, a loader left
// after deactivation keeps loading it). Where the plugin is not active, only the functions are
// defined: no firewall, no login layers, no admin panel.
if ( defined( 'SSWAF_MU_LOADED' ) && SSWAF_MU_LOADED && ! sswaf_active_here() ) {
	return;
}

// ── Transformation Functions ─────────────────────────────────────────────────
function sswaf_t_lowercase( $input ) {
	return function_exists( 'mb_strtolower' ) ? mb_strtolower( $input, 'UTF-8' ) : strtolower( $input );
}

function sswaf_t_url_decode( $input ) {
	$current = $input;

	// Recursive decode to catch double/triple encoding. Bounded, so deeply
	// nested input cannot force one full pass per nesting level.
	for ( $pass = 0; $pass < SSWAF_URLDECODE_MAX_PASSES; $pass++ ) {
		$decoded = rawurldecode( $current );

		if ( $decoded === $current ) {
			break;
		}

		$current = $decoded;
	}

	return $current;
}

function sswaf_t_trim( $input ) {
	return trim( $input );
}

/**
 * A literal "+" in a query string or cookie value is a space to the application
 * (PHP decodes it that way). Must run before urlDecode, so "%2B" stays a plus.
 */
function sswaf_t_plus_to_space( $input ) {
	return str_replace( '+', ' ', $input );
}

function sswaf_t_normalize_path( $input ) {
	$segments = explode( '/', $input );
	$last     = count( $segments ) - 1;
	$output   = array();

	foreach ( $segments as $index => $segment ) {
		// Collapse "//", but keep the leading and trailing empty segments.
		if ( '' === $segment && $index > 0 && $index < $last ) {
			continue;
		}

		if ( '.' !== $segment && '..' !== $segment ) {
			$output[] = $segment;
			continue;
		}

		if ( '..' === $segment ) {
			$previous = end( $output );

			// ".." only removes a real path segment: never the root, another
			// "..", or query text such as "file=.." or "x.php?a=..".
			if ( false === $previous || '' === $previous || '..' === $previous || false !== strpbrk( $previous, '?=&#' ) ) {
				$output[] = $segment;
				continue;
			}

			array_pop( $output );
		}

		// A trailing "." or resolved ".." leaves a trailing slash: "/a/b/.." -> "/a/".
		if ( $index === $last ) {
			$output[] = '';
		}
	}

	return implode( '/', $output );
}

function sswaf_t_remove_whitespace( $input ) {
	return preg_replace( '/\s+/', '', $input );
}

function sswaf_t_html_entity_decode( $input ) {
	$current = $input;

	// Repeated like urlDecode, so "&amp;lt;script" is read as "<script". A reference still left
	// after the last pass is blocked by the excessive-encoding rules (1508, 2347, 6022, 5037).
	for ( $pass = 0; $pass < SSWAF_ENTITYDECODE_MAX_PASSES && false !== strpos( $current, '&' ); $pass++ ) {
		$decoded = html_entity_decode( $current, ENT_QUOTES | ENT_HTML5, 'UTF-8' );

		if ( $decoded === $current ) {
			break;
		}

		$current = $decoded;
	}

	return $current;
}

// ── Transformation Pipeline ──────────────────────────────────────────────────
function sswaf_apply_transforms( $input, $transformations ) {

	static $map = null;

	if ( null === $map ) {
		$map = array(
			'lowercase' => 'sswaf_t_lowercase',
			'plusToSpace' => 'sswaf_t_plus_to_space',
			'plustospace' => 'sswaf_t_plus_to_space',
			'urlDecode' => 'sswaf_t_url_decode',
			'urldecode' => 'sswaf_t_url_decode',
			'trim' => 'sswaf_t_trim',
			'normalizePath' => 'sswaf_t_normalize_path',
			'normalizepath' => 'sswaf_t_normalize_path',
			'removeWhitespace' => 'sswaf_t_remove_whitespace',
			'removewhitespace' => 'sswaf_t_remove_whitespace',
			'htmlEntityDecode' => 'sswaf_t_html_entity_decode',
			'htmlentitydecode' => 'sswaf_t_html_entity_decode',
		);
	}

	foreach ( $transformations as $t ) {
		$key = isset( $map[ $t ] ) ? $t : strtolower( $t );

		if ( isset( $map[ $key ] ) ) {
			$input = call_user_func( $map[ $key ], $input );
		}
	}

	return $input;
}

// ── Rule Loader ──────────────────────────────────────────────────────────────
function sswaf_load_rules() {

	static $rules = null;

	if ( null !== $rules ) {
		return $rules;
	}

	$rules_file = apply_filters( 'sswaf_rules_file', SSWAF_RULES );

	if ( ! file_exists( $rules_file ) || ! is_readable( $rules_file ) ) {
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			error_log( 'SecureOwl: Rules file not found or not readable: ' . $rules_file ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- intentional debug logging
		}

		$rules = array(
			'settings' => array(),
			'rules' => array(),
		);
		return $rules;
	}

	$json = file_get_contents( $rules_file );
	$data = json_decode( $json, true );

	if ( json_last_error() !== JSON_ERROR_NONE ) {
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			error_log( 'SecureOwl: JSON parse error: ' . json_last_error_msg() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- intentional debug logging
		}

		$rules = array(
			'settings' => array(),
			'rules' => array(),
		);
		return $rules;
	}

	// Filter to enabled rules that have an ID, respecting user overrides
	$disabled_ids = get_option( 'sswaf_disabled_rules', array() );

	if ( ! is_array( $disabled_ids ) ) {
		$disabled_ids = array();
	}

	$enabled_rules = array();

	if ( isset( $data['rules'] ) && is_array( $data['rules'] ) ) {
		foreach ( $data['rules'] as $rule ) {
			if ( ! isset( $rule['id'], $rule['enabled'] ) ) {
				continue;
			}

			if ( true !== $rule['enabled'] ) {
				continue;
			}

			if ( in_array( $rule['id'], $disabled_ids, true ) ) {
				continue;
			}

			// A pattern that does not compile would fail on every request; skip it
			// (reported on the settings page via sswaf_invalid_rule_ids()).
			if ( isset( $rule['pattern'] ) && '' !== $rule['pattern'] && ! sswaf_pattern_is_valid( $rule['pattern'] ) ) {
				if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
					error_log( 'SecureOwl: Skipping rule ' . $rule['id'] . ' with invalid pattern' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- intentional debug logging
				}
				continue;
			}

			$enabled_rules[] = $rule;
		}
	}

	$rules = array(
		'settings' => isset( $data['settings'] ) ? $data['settings'] : array(),
		'rules' => $enabled_rules,
	);

	return $rules;
}

/**
 * Does a rule pattern compile? Uses the same delimiters and flags as the matcher.
 */
function sswaf_pattern_is_valid( $pattern ) {
	return false !== @preg_match( '/' . $pattern . '/i', '' );
}

/**
 * IDs of rules in the rules file whose pattern does not compile.
 */
function sswaf_invalid_rule_ids() {

	$invalid = array();

	foreach ( sswaf_load_all_rules() as $rule ) {
		if ( isset( $rule['pattern'] ) && '' !== $rule['pattern'] && ! sswaf_pattern_is_valid( $rule['pattern'] ) ) {
			$invalid[] = $rule['id'];
		}
	}

	return $invalid;
}

function sswaf_load_all_rules() {

	$rules_file = apply_filters( 'sswaf_rules_file', SSWAF_RULES );

	if ( ! file_exists( $rules_file ) || ! is_readable( $rules_file ) ) {
		return array();
	}

	$json = file_get_contents( $rules_file );
	$data = json_decode( $json, true );

	if ( json_last_error() !== JSON_ERROR_NONE ) {
		return array();
	}

	$all = array();

	if ( isset( $data['rules'] ) && is_array( $data['rules'] ) ) {
		foreach ( $data['rules'] as $rule ) {
			if ( isset( $rule['id'] ) ) {
				$all[] = $rule;
			}
		}
	}

	return $all;
}

// ── Rule Matcher ─────────────────────────────────────────────────────────────

/**
 * Group rules by transform chain, in order of first appearance.
 *
 * Returns a list of array( 'transforms' => array, 'rules' => array( position => rule ) ),
 * where position is the rule's index in $rules. Rules without a pattern are skipped.
 */
function sswaf_group_rules_by_chain( $rules ) {

	$groups = array();

	foreach ( array_values( $rules ) as $position => $rule ) {
		if ( ! isset( $rule['pattern'] ) || '' === $rule['pattern'] ) {
			continue;
		}

		$transforms = isset( $rule['transformations'] ) ? $rule['transformations'] : array();
		$key = implode( '|', $transforms );

		if ( ! isset( $groups[ $key ] ) ) {
			$groups[ $key ] = array(
				'transforms' => $transforms,
				'rules'      => array(),
			);
		}

		$groups[ $key ]['rules'][ $position ] = $rule;
	}

	return array_values( $groups );
}

/**
 * Match values against the rules of one target.
 *
 * Each value is transformed once per distinct transform chain (not once per
 * rule), keeping a single transformed copy in memory at a time. The result is
 * the same as checking rules in order and, for each rule, every value in order:
 * the earliest rule wins, and for that rule the earliest value.
 *
 * Returns array( 'rule' => array, 'matches' => array ), or null when nothing
 * matches. Never blocks or exits. $modifiers are the PCRE modifiers ('im' for
 * values joined by sswaf_join_values()).
 */
function sswaf_match_rules( $rules, $values, $modifiers = 'i' ) {

	$best = null;

	foreach ( sswaf_group_rules_by_chain( $rules ) as $group ) {
		$first = array_key_first( $group['rules'] );

		foreach ( $values as $value ) {
			// Stop when none of this chain's rules can beat the current best.
			if ( null !== $best && $first >= $best['position'] ) {
				break;
			}

			$subject = sswaf_apply_transforms( $value, $group['transforms'] );

			foreach ( $group['rules'] as $position => $rule ) {
				// Rules are in ascending position; a later one cannot win.
				if ( null !== $best && $position >= $best['position'] ) {
					break;
				}

				$matches = array();
				$result  = @preg_match( '/' . $rule['pattern'] . '/' . $modifiers, $subject, $matches );

				if ( false === $result ) {
					// PCRE runtime error (backtrack/JIT limit): this rule could not
					// inspect the value. Fail closed unless the site opts out.
					$rule_id    = isset( $rule['id'] ) ? (int) $rule['id'] : 0;
					$error_rule = array(
						'id'       => $rule_id,
						'severity' => 1,
						'message'  => 'PCRE engine error (code ' . preg_last_error() . ') in rule ' . $rule_id,
					);

					if ( ! apply_filters( 'sswaf_block_on_engine_error', true ) ) {
						sswaf_log( $error_rule, array( 'engine_error' ), 'ENGINE_ERROR', sswaf_get_remote_addr() );
						continue;
					}

					$best = array(
						'position' => $position,
						'rule'     => $error_rule,
						'matches'  => array( 'engine_error' ),
					);
					break;
				}

				if ( $result ) {
					$best = array(
						'position' => $position,
						'rule'     => $rule,
						'matches'  => $matches,
					);
					break;
				}
			}
		}
	}

	if ( null === $best ) {
		return null;
	}

	return array(
		'rule'    => $best['rule'],
		'matches' => $best['matches'],
	);
}

// ── Target Resolver ──────────────────────────────────────────────────────────
function sswaf_get_target_value( $target ) {

	// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- WAF intentionally inspects raw unsanitized input
	switch ( $target ) {
		case 'REQUEST_URI':
			return isset( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '';
		case 'QUERY_STRING':
			return isset( $_SERVER['QUERY_STRING'] ) ? $_SERVER['QUERY_STRING'] : '';
		case 'USER_AGENT':
			return isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : '';
		case 'REFERER':
			return isset( $_SERVER['HTTP_REFERER'] ) ? $_SERVER['HTTP_REFERER'] : '';
		case 'COOKIE':
			return isset( $_SERVER['HTTP_COOKIE'] ) ? $_SERVER['HTTP_COOKIE'] : '';
		case 'POST':
		case 'FILES':
			return null; // Handled separately in the engine

		default:
			return '';
	}

	// phpcs:enable WordPress.Security.ValidatedSanitizedInput
}

// ── Uploaded File Names ──────────────────────────────────────────────────────

/**
 * The client-supplied names of all uploaded files in $files ($_FILES), including name[] arrays of
 * multiple and nested upload fields, for the FILES rules. PHP reduces "name" to the base name, but
 * not "full_path" (PHP 8.1+, directory uploads), so both are checked.
 */
function sswaf_uploaded_file_names( $files ) {

	$names = array();

	foreach ( (array) $files as $file ) {
		foreach ( array( 'name', 'full_path' ) as $key ) {
			if ( is_array( $file ) && isset( $file[ $key ] ) ) {
				$names = array_merge( $names, sswaf_flatten_post( $file[ $key ] ) );
			}
		}
	}

	return $names;
}

/**
 * Whether $post['name'] is the copy of an uploaded file's name that WordPress's own uploader
 * (plupload) posts to wp-admin/async-upload.php, which never reads it. That copy is left to the FILES
 * rules, like the name in $files: the POST rules blocked ordinary names there ("Alert (1).jpg",
 * "Sleep (2).png"), and they are kept off file names on purpose. Only on that script ($script is
 * SCRIPT_FILENAME), only when the field equals an uploaded name, and only next to the uploader's own
 * fields: a handler elsewhere, or one reading its own fields here, may read $_POST['name'], and a file
 * sent with the same name must not take that out of the POST rules. Fields that sites add to the
 * uploader through filters keep the POST rules on the name.
 */
function sswaf_is_upload_name_copy( $post, $files, $script ) {
	$uploader_fields = array( 'name', 'action', '_wpnonce', 'post_id', 'post_data', 'type', 'tab', 'short', 'image_resize' );

	if ( ! isset( $post['name'] ) || ! is_string( $post['name'] ) || '' === $post['name'] ) {
		return false;
	}

	if ( array() !== array_diff( array_map( 'strval', array_keys( $post ) ), $uploader_fields ) ) {
		return false;
	}

	if ( ! in_array( $post['name'], sswaf_uploaded_file_names( $files ), true ) ) {
		return false;
	}

	if ( ! is_string( $script ) || '' === $script || false !== strpos( $script, "\0" ) ) {
		return false;
	}

	$upload_script = realpath( ABSPATH . 'wp-admin/async-upload.php' );

	return false !== $upload_script && realpath( $script ) === $upload_script;
}

// ── POST Data Flattener ──────────────────────────────────────────────────────
/**
 * The strings in $data ($_POST, a decoded body) as a flat list. With $with_keys, each string key
 * comes before its value: handlers read keys too (meta keys, column names, NoSQL operators such as
 * {"$ne": …}), so request bodies list them. Uploaded file names are listed without keys.
 */
function sswaf_flatten_post( $data, $depth = 0, $with_keys = false ) {
	$values = array();
	sswaf_flatten_into( $values, $data, $depth, $with_keys );

	return $values;
}

/**
 * Appends the strings in $data to $values, depth first (see sswaf_flatten_post()). No depth
 * json_decode() (512) or $_POST (max_input_nesting_level) accepts is skipped: a value nested deeper
 * than the old limit of 10 reached the handler uninspected. Appending in place keeps the cost
 * linear; array_merge() per level copied each list once for every level above it.
 */
function sswaf_flatten_into( &$values, $data, $depth, $with_keys ) {
	if ( $depth > 512 ) {
		return;
	}

	if ( ! is_array( $data ) ) {
		if ( is_string( $data ) && '' !== $data ) {
			$values[] = $data;
		}

		return;
	}

	foreach ( $data as $key => $value ) {
		if ( $with_keys && is_string( $key ) && '' !== $key ) {
			$values[] = $key;
		}

		sswaf_flatten_into( $values, $value, $depth + 1, $with_keys );
	}
}

// ── Log Directory & Path ─────────────────────────────────────────────────────
function sswaf_log_dir() {
	$upload = wp_upload_dir();
	return $upload['basedir'] . '/secure-owl-firewall/';
}

// ── IP Whitelist (file-based) ────────────────────────────────────────────────

/**
 * Random part of the IP list file names ("ip-whitelist-<key>.php"), stored in the option
 * sswaf_list_key: like the log's random name, the lists then have no URL anyone can guess if a host
 * turns off PHP in uploads and serves them as text. '' when there is no valid key yet (a site not
 * upgraded yet); the lists then keep their old names.
 */
function sswaf_list_key() {
	$key = get_option( 'sswaf_list_key', '' );
	return is_string( $key ) && 1 === preg_match( '/^[0-9a-f]{16}$/', $key ) ? $key : '';
}

/**
 * The key, created if missing, with every list under it. Lists under the old names are moved to the
 * key: on the first run, and when an older version wrote them again after a downgrade (3.0 never
 * leaves them behind, so they are newer). The first admin page view after an update runs several
 * requests at once, and add_option() is no atomic claim, so this runs under a per-site MySQL named
 * lock and re-reads the key from the database inside it (this request's options cache may be stale).
 * Returns the key, or '' while a list is still under an old name (copy failed, or another request
 * holds the lock).
 */
function sswaf_create_list_key() {
	global $wpdb;

	$key = sswaf_list_key();

	if ( '' !== $key && array() === sswaf_old_list_files() ) {
		return $key;
	}

	// Read/write-splitting database drop-ins would send the lock and the read to a replica.
	if ( method_exists( $wpdb, 'send_reads_to_masters' ) ) {
		$wpdb->send_reads_to_masters();
	}

	$lock_name = 'sswaf_listl_' . md5( ( defined( 'DB_NAME' ) ? DB_NAME : '' ) . '|' . $wpdb->prefix );
	$suppress  = $wpdb->suppress_errors( true );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- named lock, no WordPress API exists
	$db_lock = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock_name, 5 ) );
	$wpdb->suppress_errors( $suppress );

	if ( '0' === (string) $db_lock ) {
		return '';
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- must bypass the options cache, see above
	$stored = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", 'sswaf_list_key' ) );

	// A key this request already knows is kept if the read fails: never a second key.
	if ( ( ! is_string( $stored ) || 1 !== preg_match( '/^[0-9a-f]{16}$/', $stored ) ) && '' !== $key ) {
		$stored = $key;
	}

	if ( is_string( $stored ) && 1 === preg_match( '/^[0-9a-f]{16}$/', $stored ) ) {
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		wp_cache_delete( 'sswaf_list_key', 'options' );
		$key = sswaf_move_lists_to_key( $stored, false );
	} else {
		$key = sswaf_move_lists_to_key( bin2hex( random_bytes( 8 ) ), true );
	}

	if ( '1' === (string) $db_lock ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- named lock, no WordPress API exists
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
	}

	return $key;
}

/**
 * Copies the lists under the old names to $key's names, stores a $new key, then deletes the old
 * files: at any moment either the old or the new names hold the lists. If a copy fails, the old
 * files stay (the next run tries again), a $new key is not stored and its copies are removed.
 * Returns $key, or '' if a list is still under an old name. Called under the lock only.
 */
function sswaf_move_lists_to_key( $key, $new ) {

	$old_files = sswaf_old_list_files();
	$copies = array();

	foreach ( $old_files as $old_file ) {
		$content = @file_get_contents( $old_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable file is handled below
		$copy = substr( $old_file, 0, -4 ) . '-' . $key . '.php';

		if ( false === $content || ! sswaf_write_file_atomic( $copy, $content ) ) {
			if ( $new ) {
				array_map( 'wp_delete_file', $copies );
			}

			return '';
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- the moved list keeps the old file's mode
		@chmod( $copy, fileperms( $old_file ) & 0777 );
		$copies[] = $copy;
	}

	if ( $new && ! update_option( 'sswaf_list_key', $key ) ) {
		array_map( 'wp_delete_file', $copies );
		return '';
	}

	foreach ( $old_files as $old_file ) {
		wp_delete_file( $old_file );

		if ( function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $old_file, true );
		}
	}

	return $key;
}

/** List files under the old predictable names (written by 2.2.0 and older) that still exist. */
function sswaf_old_list_files() {
	$dir = sswaf_log_dir();
	return array_values( array_filter( array( $dir . 'ip-whitelist.php', $dir . 'ip-blacklist.php' ), 'file_exists' ) );
}

/**
 * A list file's path: "<name>-<key>.php", or "<name>.php" while there is no key or a file under the old
 * name exists. Such a file is always the newest list (not moved yet, or written by an older version
 * after a downgrade), so it is read and written until sswaf_create_list_key() moves it.
 */
function sswaf_list_file( $name ) {
	$old = sswaf_log_dir() . $name . '.php';
	$key = sswaf_list_key();
	return '' === $key || file_exists( $old ) ? $old : sswaf_log_dir() . $name . '-' . $key . '.php';
}

/**
 * Path to the whitelist PHP file in uploads directory.
 */
function sswaf_whitelist_file() {
	return sswaf_list_file( 'ip-whitelist' );
}

/**
 * Replaces a file in one step: the content goes to a temporary file next to it, which gets the old
 * file's permissions and is then renamed over the target, so a reader never sees a half-written file
 * and a failed write leaves the old file untouched. Data files use a temporary ".php" name (they start
 * with the die guard, so a leftover is never served as text). When the folder takes no new files but a
 * data file itself is writable (possible on some hosts), the data file is written in place as before;
 * a damaged list or log is handled when read. The MU loader ($in_mu_plugins) uses a ".tmp" name, since
 * every .php file in mu-plugins is loaded, and is never written in place: a half-written loader would
 * stop every request. Returns true on success.
 */
function sswaf_write_file_atomic( $file, $content, $in_mu_plugins = false ) {

	$temp = dirname( $file ) . '/' . basename( $file, '.php' ) . '.tmp-' . bin2hex( random_bytes( 6 ) ) . ( $in_mu_plugins ? '.tmp' : '.php' );

	// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- plugin data file; failure is reported to the caller
	$temp_written = strlen( $content ) === @file_put_contents( $temp, $content );

	if ( $temp_written && file_exists( $file ) ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- copy the existing mode to the replacement
		@chmod( $temp, fileperms( $file ) & 0777 );
	}

	// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, WordPress.PHP.NoSilencedErrors.Discouraged -- atomic replace; the filesystem API has no atomic move
	$done = $temp_written && @rename( $temp, $file );

	if ( ! $done ) {
		if ( file_exists( $temp ) ) {
			wp_delete_file( $temp );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- in-place fallback for data files
		$done = ! $in_mu_plugins && is_file( $file ) && wp_is_writable( $file ) && strlen( $content ) === @file_put_contents( $file, $content, LOCK_EX );
	}

	if ( $done && function_exists( 'opcache_invalidate' ) ) {
		opcache_invalidate( $file, true );
	}

	return $done;
}

/**
 * Entries of a PHP list file. A missing file is an empty list; a damaged or unreadable one (e.g. half
 * written after a full disk) is treated as empty too, instead of a fatal error on every request.
 */
function sswaf_load_list_file( $file, $label ) {

	if ( ! file_exists( $file ) ) {
		return array();
	}

	try {
		$data = @include $file; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable file is handled below
	} catch ( Throwable $e ) {
		$data = null;
	}

	if ( is_array( $data ) ) {
		// Only strings are entries; anything else (hand-edited file) would stop matching with a TypeError.
		return array_values( array_filter( $data, 'is_string' ) );
	}

	if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
		error_log( 'SecureOwl: ' . $label . ' file is damaged or unreadable, treated as empty: ' . $file ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- intentional debug logging
	}

	return array();
}

/**
 * 'missing', 'ok' or 'damaged' (exists but does not load as a list), for the settings page.
 */
function sswaf_list_file_status( $file ) {

	if ( ! file_exists( $file ) ) {
		return 'missing';
	}

	try {
		$data = @include $file; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable file is reported
	} catch ( Throwable $e ) {
		$data = null;
	}

	return is_array( $data ) ? 'ok' : 'damaged';
}

/**
 * Writes a PHP list file (die guard + return array) in one step. Only valid entries (sswaf_ip_entry_error())
 * are written, whoever calls it. Returns true on success.
 */
function sswaf_save_list_file( $file, $entries ) {

	$dir = dirname( $file );

	if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
		return false;
	}

	sswaf_add_dir_index( $dir );

	$content = "<?php if ( ! defined( 'ABSPATH' ) ) exit;\n";
	$content .= "return array(\n";

	foreach ( $entries as $entry ) {
		$entry = is_string( $entry ) ? trim( $entry ) : '';

		if ( '' === $entry || '' !== sswaf_ip_entry_error( $entry ) ) {
			continue;
		}

		$content .= "\t'" . addslashes( $entry ) . "',\n";
	}

	$content .= ");\n";

	return sswaf_write_file_atomic( $file, $content );
}

/**
 * Load whitelisted IPs/CIDRs from the PHP file.
 * Returns an array of strings (IPs or CIDR notations).
 * Opcache-friendly: the file is a PHP return statement.
 */
function sswaf_load_whitelist() {
	return sswaf_load_list_file( sswaf_whitelist_file(), 'IP whitelist' );
}

/**
 * Save whitelist entries to the PHP file.
 * Accepts an array of IP addresses and/or CIDR notations. Returns true when the file was written.
 */
function sswaf_save_whitelist( $entries ) {
	sswaf_create_list_key();
	return sswaf_save_list_file( sswaf_whitelist_file(), $entries );
}

/**
 * Cheap pre-check before sswaf_unmap_ipv4(): every spelling of an IPv4-mapped address starts
 * with only zeros and colons followed by "ffff:" ("::ffff:", "0:0:0:0:0:ffff:", ...).
 */
function sswaf_may_be_ipv4_mapped( $address ) {
	$address = (string) $address;
	return 0 === strncasecmp( (string) substr( $address, strspn( $address, '0:' ), 5 ), 'ffff:', 5 );
}

/**
 * An IPv4-mapped list entry in IPv4 form ("::ffff:203.0.113.5" -> "203.0.113.5",
 * "::ffff:203.0.113.0/120" -> "203.0.113.0/24"); anything else unchanged. Client addresses are
 * unmapped as well, so both spellings match the same clients and the IPv4 floor applies.
 * A mapped base with a mask below /96 is not an IPv4 range and stays IPv6.
 */
function sswaf_normalize_ip_entry( $entry ) {

	$entry = (string) $entry;

	if ( ! sswaf_may_be_ipv4_mapped( $entry ) ) {
		return $entry;
	}

	$parts   = explode( '/', $entry, 2 );
	$address = sswaf_unmap_ipv4( $parts[0] );

	if ( $address === $parts[0] ) {
		return $entry;
	}

	if ( ! isset( $parts[1] ) ) {
		return $address;
	}

	if ( ! sswaf_is_cidr_mask( $parts[1] ) || (int) $parts[1] < 96 ) {
		return $entry;
	}

	return $address . '/' . ( (int) $parts[1] - 96 );
}

/**
 * A CIDR mask as written in a list entry: one to three digits, nothing else.
 */
function sswaf_is_cidr_mask( $mask ) {
	$length = strlen( $mask );
	return $length >= 1 && $length <= 3 && strspn( $mask, '0123456789' ) === $length;
}

/**
 * Why an IP list entry is unusable, or '' when it is fine: a plain IPv4/IPv6 address, or a CIDR
 * range with a digits-only mask no wider than /SSWAF_CIDR_MIN_V4 (IPv4) or /SSWAF_CIDR_MIN_V6 (IPv6).
 * Checked when a list is saved and on every match, so no entry can cover the whole internet.
 */
function sswaf_ip_entry_error( $entry ) {

	if ( ! is_string( $entry ) ) {
		return 'invalid address';
	}

	$entry = sswaf_normalize_ip_entry( $entry );

	if ( false === strpos( $entry, '/' ) ) {
		return filter_var( $entry, FILTER_VALIDATE_IP ) ? '' : 'invalid address';
	}

	list( $address, $mask ) = explode( '/', $entry, 2 );
	$is_ipv4 = (bool) filter_var( $address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );

	if ( ! $is_ipv4 && ! filter_var( $address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
		return 'invalid address';
	}

	if ( ! sswaf_is_cidr_mask( $mask ) || (int) $mask > ( $is_ipv4 ? 32 : 128 ) ) {
		return 'invalid mask';
	}

	$minimum = $is_ipv4 ? SSWAF_CIDR_MIN_V4 : SSWAF_CIDR_MIN_V6;

	if ( (int) $mask < $minimum ) {
		return 'range too broad (minimum /' . $minimum . ')';
	}

	return '';
}

/**
 * Check if an IP matches an entry (exact IP or CIDR range).
 */
function sswaf_ip_match( $ip, $entry ) {

	// Lists from filters or hand-edited files may hold anything; only strings can match.
	if ( ! is_string( $ip ) || ! is_string( $entry ) ) {
		return false;
	}

	// IPv4-mapped spellings ("::ffff:...") of the client and the entry are compared as IPv4. The client
	// is the same for every entry of a list, so its form is remembered; stripos() keeps entries cheap.
	static $last_ip = null;
	static $last_unmapped = null;

	if ( $ip !== $last_ip ) {
		$last_ip       = $ip;
		$last_unmapped = ( false !== stripos( $ip, 'ffff' ) && sswaf_may_be_ipv4_mapped( $ip ) ) ? sswaf_unmap_ipv4( $ip ) : $ip;
	}

	$ip = $last_unmapped;

	if ( false !== stripos( $entry, 'ffff' ) ) {
		$entry = sswaf_normalize_ip_entry( $entry );
	}

	// Exact match
	if ( $ip === $entry ) {
		return true;
	}

	// CIDR match. The entry is parsed once, with the same rules as sswaf_ip_entry_error(): a malformed
	// or too broad range never matches (a broken mask would otherwise read as /0).
	if ( strpos( $entry, '/' ) === false ) {
		return false;
	}

	list( $subnet, $mask ) = explode( '/', $entry, 2 );

	if ( ! sswaf_is_cidr_mask( $mask ) ) {
		return false;
	}

	$mask = (int) $mask;

	// IPv4
	if ( filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
		if ( $mask < SSWAF_CIDR_MIN_V4 || $mask > 32 || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return false;
		}

		$ip_long = ip2long( $ip );
		$subnet_long = ip2long( $subnet );
		$mask_long = -1 << ( 32 - $mask );
		return ( $ip_long & $mask_long ) === ( $subnet_long & $mask_long );
	}

	// IPv6
	if ( filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
		if ( $mask < SSWAF_CIDR_MIN_V6 || $mask > 128 || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return false;
		}

		$ip_bin = inet_pton( $ip );
		$subnet_bin = inet_pton( $subnet );
		if ( false === $ip_bin || false === $subnet_bin ) {
			return false;
		}

		$mask_bin = str_repeat( "\xff", intdiv( $mask, 8 ) );
		if ( $mask % 8 ) {
			$mask_bin .= chr( 0xff << ( 8 - ( $mask % 8 ) ) );
		}

		$mask_bin = str_pad( $mask_bin, 16, "\x00" );
		return ( $ip_bin & $mask_bin ) === ( $subnet_bin & $mask_bin );
	}

	return false;
}

/**
 * Check if an IP is whitelisted (file + filter hook).
 */
function sswaf_is_whitelisted( $ip ) {
	// File-based whitelist (opcache-friendly)
	$file_list = sswaf_load_whitelist();

	foreach ( $file_list as $entry ) {
		if ( sswaf_ip_match( $ip, $entry ) ) {
			return true;
		}
	}

	// Filter hook (for developers adding IPs programmatically)
	$hook_list = apply_filters( 'sswaf_ip_whitelist', array() );

	foreach ( $hook_list as $entry ) {
		if ( sswaf_ip_match( $ip, $entry ) ) {
			return true;
		}
	}

	return false;
}

// ── IP Blacklist (file-based) ────────────────────────────────────────────────

/**
 * Path to the blacklist PHP file in uploads directory.
 */
function sswaf_blacklist_file() {
	return sswaf_list_file( 'ip-blacklist' );
}

/**
 * Load blacklisted IPs/CIDRs from the PHP file.
 * Returns an array of strings (IPs or CIDR notations).
 * Opcache-friendly: the file is a PHP return statement.
 */
function sswaf_load_blacklist() {
	return sswaf_load_list_file( sswaf_blacklist_file(), 'IP blacklist' );
}

/**
 * Save blacklist entries to the PHP file.
 * Accepts an array of IP addresses and/or CIDR notations. Returns true when the file was written.
 */
function sswaf_save_blacklist( $entries ) {
	sswaf_create_list_key();
	return sswaf_save_list_file( sswaf_blacklist_file(), $entries );
}

/**
 * Check if an IP is blacklisted (file + filter hook).
 */
function sswaf_is_blacklisted( $ip ) {
	// File-based blacklist (opcache-friendly)
	$file_list = sswaf_load_blacklist();

	foreach ( $file_list as $entry ) {
		if ( sswaf_ip_match( $ip, $entry ) ) {
			return true;
		}
	}

	// Filter hook (for developers adding IPs programmatically)
	$hook_list = apply_filters( 'sswaf_ip_blacklist', array() );

	foreach ( $hook_list as $entry ) {
		if ( sswaf_ip_match( $ip, $entry ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Writes a blank index.php into a plugin data folder (no directory listing) unless one exists.
 * Protection of the data files is plain PHP: the die guard and names nobody can guess.
 * The plugin creates no hidden files.
 */
function sswaf_add_dir_index( $dir ) {

	$index = rtrim( $dir, '/' ) . '/index.php';

	if ( is_dir( dirname( $index ) ) && ! file_exists( $index ) ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- small static file; if it can't be written, the die guard still protects the data files
		@file_put_contents( $index, "<?php\n// Silence is golden.\n" );
	}
}

function sswaf_init_log_dir() {

	$log_dir = apply_filters( 'sswaf_log_dir', sswaf_log_dir() );

	if ( ! is_dir( $log_dir ) ) {
		wp_mkdir_p( $log_dir );
	}

	sswaf_add_dir_index( $log_dir );

	// Generate a randomized log filename (.php) if not set
	if ( get_option( 'sswaf_log_filename' ) === false ) {
		$random = bin2hex( random_bytes( 8 ) );
		$filename = 'sswaf-' . $random . '.php';
		add_option( 'sswaf_log_filename', $filename );

		// Write the die guard as the very first line
		$log_path = $log_dir . $filename;
		@file_put_contents( $log_path, "<?php if ( ! defined( 'ABSPATH' ) ) exit; ?>\n", LOCK_EX );
	}
}

function sswaf_get_log_path() {

	static $path = null;

	if ( null !== $path ) {
		return $path;
	}

	$log_dir = apply_filters( 'sswaf_log_dir', sswaf_log_dir() );
	$filename = get_option( 'sswaf_log_filename', '' );

	// Fallback if option is missing (shouldn't happen after activation)
	if ( empty( $filename ) ) {
		$filename = 'sswaf-fallback.php';
	}

	$path = $log_dir . $filename;
	return $path;
}

/**
 * The die guard that sits on line 1 of every log file.
 * When accessed via browser/wget, PHP executes and dies.
 * When read by our plugin, we strip this line.
 */
function sswaf_get_log_guard( $timestamp = null ) {
	if ( null === $timestamp ) {
		$timestamp = time();
	}

	return "<?php if ( ! defined( 'ABSPATH' ) ) exit; /* CREATION_TIME: " . (int) $timestamp . " */ ?>\n";
}

/**
 * Empties the log (a fresh guard line with a new CREATION_TIME). Returns true on success or when
 * there is no log yet.
 */
function sswaf_clear_log() {

	$log_file = apply_filters( 'sswaf_log_file', sswaf_get_log_path() );

	if ( ! file_exists( $log_file ) ) {
		return true;
	}

	if ( ! sswaf_write_file_atomic( $log_file, sswaf_get_log_guard() ) ) {
		return false;
	}

	// A new, writable log file: an earlier write failure no longer applies.
	delete_option( 'sswaf_log_write_failed' );
	return true;
}

// ── Logging ──────────────────────────────────────────────────────────────────

/**
 * The log size at which the log is rotated: SSWAF_LOG_MAX after the sswaf_log_max_size filter.
 * A value that is not a positive number falls back to SSWAF_LOG_MAX, a larger one than
 * SSWAF_LOG_MAX_CAP is cut to it.
 */
function sswaf_log_max_size() {
	$size = apply_filters( 'sswaf_log_max_size', SSWAF_LOG_MAX );
	$size = is_numeric( $size ) && (int) $size > 0 ? (int) $size : SSWAF_LOG_MAX;
	return min( $size, SSWAF_LOG_MAX_CAP );
}

function sswaf_log( $rule, $match, $target, $remote_addr ) {

	$logging = get_option( 'sswaf_enable_logging', false );

	if ( ! $logging ) {
		return;
	}

	$log_file = apply_filters( 'sswaf_log_file', sswaf_get_log_path() );
	$max_size = sswaf_log_max_size();

	// Ensure log directory exists (handles edge case: logging enabled before activation ran)
	$log_dir = dirname( $log_file );

	if ( ! is_dir( $log_dir ) ) {
		sswaf_init_log_dir();
	}

	$written = true;

	// Ensure die guard is present (new file or was cleared)
	if ( ! file_exists( $log_file ) || filesize( $log_file ) === 0 ) {
		$written = false !== @file_put_contents( $log_file, sswaf_get_log_guard(), LOCK_EX );
	}

	// Rotate: if log exceeds max size, truncate to keep the last half
	if ( file_exists( $log_file ) && filesize( $log_file ) >= $max_size ) {
		$written = sswaf_rotate_log( $log_file, $max_size ) && $written;
	}

	$timestamp = gmdate( 'Y-m-d H:i:s' );
	$rule_id = isset( $rule['id'] ) ? $rule['id'] : 0;
	$message = isset( $rule['message'] ) ? $rule['message'] : 'Unknown';
	$severity = isset( $rule['severity'] ) ? $rule['severity'] : 0;
	$match_str = is_array( $match ) && isset( $match[0] ) ? $match[0] : (string) $match;

	// Keep the first SSWAF_LOG_MATCH_MAX bytes of a long match, never ending inside a UTF-8 character.
	// Byte-based on purpose: mb_substr() would replace invalid bytes of an attack payload.
	$match_len = strlen( $match_str );

	if ( $match_len > SSWAF_LOG_MATCH_MAX ) {
		$match_str = preg_replace( '/(?:[\xC0-\xDF]|[\xE0-\xEF][\x80-\xBF]?|[\xF0-\xF7][\x80-\xBF]{0,2})\z/', '', substr( $match_str, 0, SSWAF_LOG_MATCH_MAX ) );
		$match_str .= '…(+' . ( $match_len - strlen( $match_str ) ) . ' bytes)';
	}

	// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- logging raw URI for forensics
	$uri = isset( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '-';
	// phpcs:enable WordPress.Security.ValidatedSanitizedInput

	// Sanitize for log injection
	$match_str = str_replace( array(
		"\r",
		"\n",
	), array(
		'\\r',
		'\\n',
	), $match_str );
	// Other control characters (a null byte, a tab) as \xNN, so the log stays plain text.
	$match_str = preg_replace_callback( '/[\x00-\x09\x0B-\x1F\x7F]/', function ( $m ) {
		return sprintf( '\x%02X', ord( $m[0] ) );
	}, $match_str );
	$uri = str_replace( array(
		"\r",
		"\n",
	), array(
		'\\r',
		'\\n',
	), $uri );
	$remote_addr = str_replace( array(
		"\r",
		"\n",
	), '', $remote_addr );

	if ( get_option( 'sswaf_anonymize_ip', false ) ) {
		if ( function_exists( 'wp_privacy_anonymize_ip' ) ) {
			$remote_addr = wp_privacy_anonymize_ip( $remote_addr );
		} else {
			$remote_addr = preg_replace( '/(?<=\.)\d+$/', '0', $remote_addr ); // Fallback for IPv4
		}
	}

	$entry = sprintf( "[%s] [severity:%d] [rule:%d] [ip:%s] [target:%s] [match:%s] [uri:%s] %s\n", $timestamp, $severity, $rule_id, $remote_addr, $target, $match_str, $uri, $message );

	$written = ( false !== @file_put_contents( $log_file, $entry, FILE_APPEND | LOCK_EX ) ) && $written;
	sswaf_note_log_write( $written, $log_file );
}

/**
 * Records whether the log could be written (a full disk, lost permissions), so the settings page and
 * Site Health can report it: sswaf_log_write_failed holds the time of the first failure since the
 * last successful write. It is read from the autoloaded options, so a working log costs no query,
 * and written only when the state changes, so a flood of blocked requests on a full disk writes it
 * once. A failed rotation counts too, even when the entry could be appended after it.
 */
function sswaf_note_log_write( $written, $log_file ) {
	$options = wp_load_alloptions();
	$failed = ! empty( $options['sswaf_log_write_failed'] );

	if ( ! $written && ! $failed ) {
		update_option( 'sswaf_log_write_failed', time(), true );

		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			error_log( 'SecureOwl: the log file could not be written: ' . $log_file ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- intentional debug logging
		}
	} elseif ( $written && $failed ) {
		delete_option( 'sswaf_log_write_failed' );
	}
}

/**
 * Keeps the last half of the log (whole entries) behind its original guard. False when the log
 * could not be read or written back.
 */
function sswaf_rotate_log( $log_file, $max_size ) {

	// A log more than twice the limit (left by an older version with a higher limit, or after the
	// limit was lowered) is not read: reading it would take about twice its size in memory on a
	// request anyone can trigger. It is reset to a fresh guard, as "Clear log" does.
	if ( @filesize( $log_file ) > 2 * $max_size ) {
		return sswaf_write_file_atomic( $log_file, sswaf_get_log_guard() );
	}

	$content = @file_get_contents( $log_file );

	if ( false === $content ) {
		return false;
	}

	// Strip the die guard before processing, but retain the original guard to preserve CREATION_TIME
	$newline_pos = strpos( $content, "\n" );
	$guard = sswaf_get_log_guard();

	// Default new guard
	if ( false !== $newline_pos ) {
		$first_line = substr( $content, 0, $newline_pos + 1 );
		if ( strpos( $first_line, 'exit;' ) !== false ) {
			$guard = $first_line; // Preserve the existing guard
			$content = substr( $content, $newline_pos + 1 );
		}
	}

	// Keep the last half of the file
	$half = (int) ( $max_size / 2 );
	$content = substr( $content, -$half );

	// Find the first complete line
	$newline_pos = strpos( $content, "\n" );

	if ( false !== $newline_pos ) {
		$content = substr( $content, $newline_pos + 1 );
	}

	// Write back with die guard restored
	return false !== @file_put_contents( $log_file, $guard . $content, LOCK_EX );
}

// ── Response Handler ─────────────────────────────────────────────────────────
function sswaf_block_request( $rule, $matches, $target, $remote_addr ) {

	do_action( 'sswaf_before_block', $rule, $matches, $target, $remote_addr );

	sswaf_log( $rule, $matches, $target, $remote_addr );

	// Track hit for rate limiting (if enabled)
	sswaf_rate_limit_record( $remote_addr, $rule );

	$header_status = apply_filters( 'sswaf_header_status', 'HTTP/1.1 403 Forbidden' );
	$header_connection = apply_filters( 'sswaf_header_connection', 'Connection: Close' );

	header( $header_status );
	header( 'Status: 403 Forbidden' );
	header( $header_connection );

	exit();
}

// ── Rate Limiting (optional module) ──────────────────────────────────────────
/**
 * Allowed range and default of each rate-limit setting: array( min, max, default ). The settings
 * form, the save sanitizers and the rate limiter (after the sswaf_rate_limit_* filters) all use it,
 * so a threshold is never 0 and a ban or counter always expires.
 */
function sswaf_rate_limit_bounds() {
	return array(
		'sswaf_rate_limit_ip_threshold'     => array( 3, 100, 10 ),
		'sswaf_rate_limit_ip_window'        => array( 10, 3600, 60 ),
		'sswaf_rate_limit_ip_duration'      => array( 5, 86400, 10 ),
		'sswaf_rate_limit_subnet_threshold' => array( 10, 500, 30 ),
		'sswaf_rate_limit_subnet_window'    => array( 30, 7200, 120 ),
		'sswaf_rate_limit_subnet_duration'  => array( 5, 86400, 10 ),
	);
}

/**
 * A rate-limit setting clamped into its range; an unreadable value becomes the default.
 */
function sswaf_clamp_rate_limit_value( $option, $value ) {
	$bounds = sswaf_rate_limit_bounds();
	list( $min, $max, $default ) = $bounds[ $option ];

	if ( ! is_numeric( $value ) ) {
		return $default;
	}

	return max( $min, min( $max, (int) $value ) );
}

/**
 * The value the rate limiter uses: the stored option, then its filter, then the allowed range.
 */
function sswaf_rate_limit_setting( $option ) {
	$bounds = sswaf_rate_limit_bounds();
	// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- $option is one of the sswaf_rate_limit_* keys of sswaf_rate_limit_bounds()
	return sswaf_clamp_rate_limit_value( $option, apply_filters( $option, get_option( $option, $bounds[ $option ][2] ) ) );
}

/**
 * Log retention in months: 1, 3 or 6. A longer value (possible only outside the settings form)
 * becomes 6, so the cleanup never deletes more than that site expected; anything else becomes 3.
 */
function sswaf_sanitize_log_retention( $value ) {

	if ( ! is_numeric( $value ) ) {
		return 3;
	}

	$months = (int) $value;

	if ( $months > 6 ) {
		return 6;
	}

	return in_array( $months, array( 1, 3, 6 ), true ) ? $months : 3;
}

function sswaf_rate_limit_enabled() {
	return (bool) get_option( 'sswaf_rate_limiting', false );
}

function sswaf_rate_limit_ip_key( $ip ) {
	return 'sswaf_hits_' . md5( $ip );
}

function sswaf_rate_limit_ban_key( $ip ) {
	return 'sswaf_ban_' . md5( $ip );
}

function sswaf_rate_limit_subnet_key( $ip ) {
	// Extract /24 subnet for IPv4, /64 prefix for IPv6
	$subnet = sswaf_get_subnet( $ip );
	return 'sswaf_sub_' . md5( $subnet );
}

function sswaf_rate_limit_subnet_ban_key( $ip ) {
	$subnet = sswaf_get_subnet( $ip );
	return 'sswaf_sban_' . md5( $subnet );
}

/**
 * An IPv4 client reported as an IPv4-mapped IPv6 address ("::ffff:198.51.100.7", as dual-stack
 * sockets do) becomes plain IPv4 again. Otherwise every IPv4 client would share the IPv6 prefix
 * 0000:0000:0000:0000 and one subnet ban or PIN lockout would hit all of them.
 */
function sswaf_unmap_ipv4( $ip ) {

	if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
		return $ip;
	}

	$binary = inet_pton( $ip );

	if ( false !== $binary && "\0\0\0\0\0\0\0\0\0\0\xff\xff" === substr( $binary, 0, 12 ) ) {
		return inet_ntop( substr( $binary, 12 ) );
	}

	return $ip;
}

function sswaf_get_subnet( $ip ) {

	$ip = sswaf_unmap_ipv4( $ip );

	if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
		// /64 prefix: first 4 groups
		$expanded = inet_pton( $ip );

		if ( false !== $expanded ) {
			return substr( bin2hex( $expanded ), 0, 16 );
		}
	}

	// IPv4 /24: first 3 octets
	$parts = explode( '.', $ip );

	if ( count( $parts ) === 4 ) {
		return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0';
	}

	return $ip;
}

/**
 * Check if an IP is currently banned by rate limiter.
 * Returns true if banned (caller should block immediately).
 */
function sswaf_rate_limit_check( $remote_addr ) {

	if ( ! sswaf_rate_limit_enabled() ) {
		return false;
	}

	// Check IP ban
	if ( get_transient( sswaf_rate_limit_ban_key( $remote_addr ) ) ) {
		return true;
	}

	// Check subnet ban (if enabled)
	$subnet_enabled = (bool) get_option( 'sswaf_rate_limit_subnet', false );

	if ( $subnet_enabled && get_transient( sswaf_rate_limit_subnet_ban_key( $remote_addr ) ) ) {
		return true;
	}

	return false;
}

/**
 * Record a block event for rate limiting. Increment counters, apply bans.
 */
function sswaf_rate_limit_record( $remote_addr, $rule ) {

	if ( ! sswaf_rate_limit_enabled() ) {
		return;
	}

	$ip_threshold = sswaf_rate_limit_setting( 'sswaf_rate_limit_ip_threshold' );
	$ip_duration = sswaf_rate_limit_setting( 'sswaf_rate_limit_ip_duration' );
	$ip_window = sswaf_rate_limit_setting( 'sswaf_rate_limit_ip_window' );

	// ── IP-level tracking ────────────────────────────────────────────────
	$hits = sswaf_rate_limit_hit( sswaf_rate_limit_ip_key( $remote_addr ), $ip_window, $ip_threshold );

	if ( $hits >= $ip_threshold ) {
		$ban_key = sswaf_rate_limit_ban_key( $remote_addr );
		set_transient( $ban_key, true, $ip_duration );

		// Log the ban event
		sswaf_log( array(
			'id' => 0,
			'severity' => 2,
			'message' => sprintf( 'Rate limit: IP banned for %ds (%d hits in %ds)', $ip_duration, $hits, $ip_window ),
		), array(
			$remote_addr,
		), 'RATE_LIMIT', $remote_addr );
	}

	// ── Subnet-level tracking ────────────────────────────────────────────
	$subnet_enabled = (bool) get_option( 'sswaf_rate_limit_subnet', false );

	if ( ! $subnet_enabled ) {
		return;
	}

	$sub_threshold = sswaf_rate_limit_setting( 'sswaf_rate_limit_subnet_threshold' );
	$sub_duration = sswaf_rate_limit_setting( 'sswaf_rate_limit_subnet_duration' );
	$sub_window = sswaf_rate_limit_setting( 'sswaf_rate_limit_subnet_window' );

	$sub_hits = sswaf_rate_limit_hit( sswaf_rate_limit_subnet_key( $remote_addr ), $sub_window, $sub_threshold );

	if ( $sub_hits >= $sub_threshold ) {
		$sub_ban_key = sswaf_rate_limit_subnet_ban_key( $remote_addr );
		set_transient( $sub_ban_key, true, $sub_duration );

		$subnet = sswaf_get_subnet( $remote_addr );
		sswaf_log( array(
			'id' => 0,
			'severity' => 2,
			'message' => sprintf( 'Rate limit: subnet %s banned for %ds (%d hits in %ds)', $subnet, $sub_duration, $sub_hits, $sub_window ),
		), array(
			$subnet,
		), 'RATE_LIMIT_SUBNET', $remote_addr );
	}
}

/**
 * Adds one hit to the rate-limit counter $key and returns the new count; a count that reaches
 * $threshold resets the counter. Read, increase and reset run under a per-site MySQL named lock:
 * without it, parallel blocked requests from one client overwrote each other's count (50 parallel
 * hits were counted as 7-9), so a ban came about eight times later than configured. Without named
 * locks, or while the lock is busy, the hit is still counted, unprotected.
 */
function sswaf_rate_limit_hit( $key, $window, $threshold ) {
	global $wpdb;

	// Read/write-splitting database drop-ins would send the lock and the read to a replica.
	if ( method_exists( $wpdb, 'send_reads_to_masters' ) ) {
		$wpdb->send_reads_to_masters();
	}

	$lock_name = 'sswaf_rlk_' . md5( ( defined( 'DB_NAME' ) ? DB_NAME : '' ) . '|' . $wpdb->prefix . '|' . $key );
	$suppress  = $wpdb->suppress_errors( true );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- named lock, no WordPress API exists
	$db_lock = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock_name, 2 ) );
	$wpdb->suppress_errors( $suppress );

	$hits = (int) get_transient( $key ) + 1;

	if ( $hits >= $threshold ) {
		delete_transient( $key );
	} else {
		set_transient( $key, $hits, $window );
	}

	if ( '1' === (string) $db_lock ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- named lock, no WordPress API exists
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
	}

	return $hits;
}

// ── Get Remote IP ────────────────────────────────────────────────────────────

/**
 * Is $ip one of the trusted proxies? Entries may be exact IPs or CIDR ranges (IPv4/IPv6).
 */
function sswaf_is_trusted_proxy( $ip, $trusted_proxies ) {

	foreach ( (array) $trusted_proxies as $entry ) {
		if ( sswaf_ip_match( $ip, $entry ) ) {
			return true;
		}
	}

	return false;
}

function sswaf_get_remote_addr() {

	// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- WAF reads raw server variables for IP resolution
	// Respect common proxy headers if trusted
	$trusted_proxies = apply_filters( 'sswaf_trusted_proxies', array() );
	$remote_addr = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';
	// Dual-stack sockets report IPv4 clients as "::ffff:a.b.c.d"; everything downstream (lists, rate
	// limiting, login lockout, logs) works with the plain IPv4 address.
	$remote_addr = sswaf_unmap_ipv4( $remote_addr );

	if ( ! empty( $trusted_proxies ) && sswaf_is_trusted_proxy( $remote_addr, $trusted_proxies ) ) {
		if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
			$hops = array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) ) );

			// Walk right to left: each proxy appends the address it received the
			// request from, so only the right-most entries are trustworthy. The
			// first hop that is not a trusted proxy is the client; anything to its
			// left was sent by the client and can be forged.
			foreach ( array_reverse( $hops ) as $hop ) {
				if ( ! filter_var( $hop, FILTER_VALIDATE_IP ) ) {
					break;
				}

				$hop = sswaf_unmap_ipv4( $hop );

				$remote_addr = $hop;

				if ( ! sswaf_is_trusted_proxy( $hop, $trusted_proxies ) ) {
					break;
				}
			}
		} elseif ( ! empty( $_SERVER['HTTP_X_REAL_IP'] ) ) {
			$candidate = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_REAL_IP'] ) );

			if ( filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
				$remote_addr = sswaf_unmap_ipv4( $candidate );
			}
		}
	}

	// phpcs:enable WordPress.Security.ValidatedSanitizedInput
	return $remote_addr;
}

// ── Request Body Inspection ──────────────────────────────────────────────────
/**
 * Whether the request body is inspected (at init, where WP auth is available): not under WP-CLI,
 * POST and JSON scanning on, the user cannot edit posts, the client is not whitelisted. The method
 * and the Content-Type do not matter: WordPress REST reads JSON params for every method (also after
 * a _method override) and for more media types than application/json, and plugins decode raw
 * bodies whatever the header says.
 */
function sswaf_body_scan_applies() {
	if ( ! sswaf_inspects_requests() ) {
		return false;
	}

	if ( ! apply_filters( 'sswaf_post_scanning', true ) || ! apply_filters( 'sswaf_json_scanning', true ) ) {
		return false;
	}

	// Privilege-based skip: anyone who can edit posts (Admin/Editor/Author/
	// Contributor/Shop Manager/Super Admin and custom equivalents) gets a pass
	// to avoid FPs on Gutenberg / page builder REST saves. Anonymous and
	// low-privilege roles (Subscriber/Customer) still get scanned.
	// At init the user comes from the login cookie. REST accepts a cookie login only with a valid
	// wp_rest nonce and runs the request as a visitor otherwise (rest_cookie_check_errors()), so on
	// REST the skip needs the nonce too: a page on another site could make a logged-in editor's
	// browser send a request that REST treats as anonymous while the firewall skipped it. Outside
	// REST the cookie alone is enough for WordPress, so the skip needs a request that does not come
	// from another site.
	if ( apply_filters( 'sswaf_json_skip_authenticated', true ) ) {
		$cap = apply_filters( 'sswaf_json_skip_capability', 'edit_posts' );
		if ( $cap && is_user_logged_in() ) {
			if ( ( is_super_admin() || current_user_can( $cap ) ) && ( sswaf_is_rest_request() ? sswaf_has_rest_nonce() : sswaf_is_same_origin_request() ) ) {
				return false;
			}
		}
	}

	// Mirror sswaf_core(): whitelisted IPs bypass all scanning.
	return ! sswaf_is_whitelisted( sswaf_get_remote_addr() );
}

/**
 * Whether the request goes to the REST API, decided at init before WordPress parses it: rest_route
 * in the query or a form field (WP reads both), or the REST prefix (rest_get_url_prefix(), default
 * wp-json) as a path segment, which also covers subdirectory installs, multisite subdirectory sites
 * and index.php/wp-json/. The path is taken like WP::parse_request() takes it: everything before
 * '?', URL-decoded (it also matches the decoded path, so /wp%2Djson/ reaches REST). Not
 * wp_parse_url(): it reads //wp-json/… as the host "wp-json" and fails on ///wp-json/…, both of
 * which reach REST.
 */
function sswaf_is_rest_request() {
	// phpcs:ignore WordPress.Security.NonceVerification -- only checks which API the request is for
	if ( isset( $_GET['rest_route'] ) || isset( $_POST['rest_route'] ) ) {
		return true;
	}

	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- compared only, taken like WP::parse_request()
	$uri    = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
	$parts  = explode( '?', $uri, 2 );
	$path   = rawurldecode( $parts[0] );
	$prefix = '/' . trim( rest_get_url_prefix(), '/' ) . '/';

	return false !== strpos( $path . '/', $prefix );
}

/**
 * Whether the request carries a valid wp_rest nonce, read like rest_cookie_check_errors():
 * _wpnonce first, then the X-WP-Nonce header.
 */
function sswaf_has_rest_nonce() {
	// phpcs:disable WordPress.Security.NonceVerification -- reading the nonce in order to verify it
	if ( isset( $_REQUEST['_wpnonce'] ) ) {
		$nonce = sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) );
	} elseif ( isset( $_SERVER['HTTP_X_WP_NONCE'] ) ) {
		$nonce = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_WP_NONCE'] ) );
	} else {
		return false;
	}
	// phpcs:enable WordPress.Security.NonceVerification

	return false !== wp_verify_nonce( $nonce, 'wp_rest' );
}

/**
 * True unless the browser marks the request as coming from another site. Browsers send
 * Sec-Fetch-Site (same-origin or none: not from another site; cross-site: from another site) and
 * Origin with every POST; Origin, else the Referer's origin, must then be one of the site's origins
 * (the list WordPress uses for admin-ajax CORS, filterable with allowed_http_origins). Scripts
 * cannot set these headers. A request with none of them was not sent by a page on another site.
 */
function sswaf_is_same_origin_request() {
	$fetch_site = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) ) : '';

	if ( 'same-origin' === $fetch_site || 'none' === $fetch_site ) {
		return true;
	}

	if ( 'cross-site' === $fetch_site ) {
		return false;
	}

	// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only compared with the site's origins
	if ( ! empty( $_SERVER['HTTP_ORIGIN'] ) ) {
		$origin = wp_unslash( $_SERVER['HTTP_ORIGIN'] );
	} elseif ( ! empty( $_SERVER['HTTP_REFERER'] ) ) {
		$referer = wp_parse_url( wp_unslash( $_SERVER['HTTP_REFERER'] ) );
		$origin = isset( $referer['scheme'], $referer['host'] ) ? $referer['scheme'] . '://' . $referer['host'] . ( isset( $referer['port'] ) ? ':' . $referer['port'] : '' ) : 'null';
	} else {
		return true;
	}
	// phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

	return '' !== (string) is_allowed_http_origin( (string) $origin );
}

/**
 * The largest JSON body in bytes that is inspected: SSWAF_JSON_MAX_BODY after the
 * sswaf_json_max_body filter. A value that is not a positive number falls back to
 * SSWAF_JSON_MAX_BODY (JSON inspection is switched off with sswaf_json_scanning instead), a larger
 * one than SSWAF_JSON_MAX_BODY_CAP is cut to it.
 */
function sswaf_json_max_body() {
	$size = apply_filters( 'sswaf_json_max_body', SSWAF_JSON_MAX_BODY );
	$size = is_numeric( $size ) && (int) $size > 0 ? (int) $size : SSWAF_JSON_MAX_BODY;
	return min( $size, SSWAF_JSON_MAX_BODY_CAP );
}

/**
 * Whether a body is read as JSON: its first byte after the leading JSON whitespace opens an object,
 * an array or a string. All of the whitespace is skipped, as json_decode() accepts any amount; a
 * body that is only whitespace counts when it was cut at the limit ($truncated).
 */
function sswaf_body_looks_like_json( $body, $truncated = false ) {
	$start = strspn( $body, " \t\r\n" );

	if ( strlen( $body ) === $start ) {
		return $truncated && '' !== $body;
	}

	return false !== strpos( '{["', $body[ $start ] );
}

/**
 * Whether a body is a form that WordPress REST parses but PHP did not put into $_POST, so
 * sswaf_core() never saw it. PHP parses only a POST with a form media type (cut at ';', ',' or a
 * space). REST parses a form body for any method but POST (PUT/PATCH/DELETE, or a POST overridden
 * with _method / X-HTTP-Method-Override) when the Content-Type before ';' is empty, has no '/' or is
 * application/x-www-form-urlencoded (WP_REST_Request::get_content_type(), parse_body_params()).
 */
function sswaf_body_is_unparsed_form( $method, $content_type ) {
	$content_type = (string) $content_type;
	$php_type     = strtolower( substr( $content_type, 0, strcspn( $content_type, ';, ' ) ) );

	if ( 'POST' === strtoupper( (string) $method ) && in_array( $php_type, array( 'application/x-www-form-urlencoded', 'multipart/form-data' ), true ) ) {
		return false;
	}

	$end     = strpos( $content_type, ';' );
	$wp_type = strtolower( trim( $end ? substr( $content_type, 0, $end ) : $content_type ) );

	return '' === $wp_type || false === strpos( $wp_type, '/' ) || 'application/x-www-form-urlencoded' === $wp_type;
}

/**
 * Whether WordPress handles this request as XML-RPC: xmlrpc.php defines XMLRPC_REQUEST before it
 * loads WordPress and reads the raw body, whatever the Content-Type.
 */
function sswaf_is_xmlrpc_request() {
	return defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
}

/**
 * The texts of an XML-RPC body as WordPress reads them (IXR_Message::parse()): the method name,
 * member names and values, base64 values decoded. Null when that parser rejects the body (then no
 * method runs): the same preparation, the XML declaration and a DOCTYPE without declarations are
 * removed and the root must be methodCall, methodResponse or fault. A DOCTYPE with entity
 * declarations never reaches the parser, and external entities are never loaded (no handler).
 * Like IXR, each element's text runs from its opening tag to its closing tag or the next tag.
 * Not xml_parse_into_struct(): it drops the texts of elements nested deeper than 255 levels,
 * which IXR passes on. File contents (base64 in the upload methods) are not inspected, like
 * uploaded files: decoded binary files matched POST rules (19 of 600 real files, e.g. "$ne" in a
 * PNG, "(&(" in a font).
 */
function sswaf_xmlrpc_values( $body ) {
	if ( ! function_exists( 'xml_parser_create' ) ) {
		return null;
	}

	$header = preg_replace( '/<\?xml.*?\?' . '>/s', '', substr( $body, 0, 100 ), 1 );
	$body = trim( substr_replace( $body, $header, 0, 100 ) );
	$header = preg_replace( '/^<!DOCTYPE[^>]*+>/i', '', substr( $body, 0, 200 ), 1 );
	$body = trim( substr_replace( $body, $header, 0, 200 ) );
	$root = substr( $body, 0, strcspn( substr( $body, 0, 20 ), "> \t\r\n" ) );

	if ( ! in_array( $root, array( '<methodCall', '<methodResponse', '<fault' ), true ) ) {
		return null;
	}

	// The handlers are methods of an object, as in IXR_Message (static analysis cannot follow
	// variables that closures change by reference).
	$read = new class() {
		public $values = array();
		public $base64 = array();
		public $method = ''; // IXR calls the last one
		private $text = '';

		public function tag_open() {
			$this->text = '';
		}

		public function tag_close( $parser, $tag ) {
			if ( 'methodName' === $tag ) {
				$this->method = trim( $this->text );
			}

			if ( '' !== trim( $this->text ) ) {
				if ( 'base64' === $tag ) {
					$this->base64[] = $this->text;
				} else {
					$this->values[] = 'value' === $tag ? $this->text : trim( $this->text );
				}
			}
			$this->text = '';
		}

		public function cdata( $parser, $data ) {
			$this->text .= $data;
		}
	};
	$parser = xml_parser_create();
	xml_parser_set_option( $parser, XML_OPTION_CASE_FOLDING, false );
	xml_set_element_handler( $parser, array( $read, 'tag_open' ), array( $read, 'tag_close' ) );
	xml_set_character_data_handler( $parser, array( $read, 'cdata' ) );
	$parsed = xml_parse( $parser, $body, true );

	if ( PHP_VERSION_ID < 80000 ) {
		xml_parser_free( $parser );
	}

	$values = $read->values;
	if ( ! in_array( $read->method, array( 'metaWeblog.newMediaObject', 'wp.uploadFile' ), true ) ) {
		foreach ( $read->base64 as $encoded ) {
			$values[] = base64_decode( $encoded ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- the value XML-RPC passes on
		}
	}

	return $parsed ? $values : null;
}

/**
 * Inspects a request body: $body is at most sswaf_json_max_body() + 1 bytes of it, $content_length
 * the Content-Length header (0 when missing). A body is read as JSON when it looks like JSON, as a
 * form when PHP did not parse it but WordPress REST does (sswaf_body_is_unparsed_form()), or both,
 * and as XML-RPC on an XML-RPC request. Returns null when there is nothing to report,
 * array( 'uninspected' => '<size> bytes' ) for such a body over the limit, or the hit of
 * sswaf_match_rules() for the POST rules against the decoded values.
 */
function sswaf_inspect_request_body( $body, $content_length ) {
	$max       = sswaf_json_max_body();
	$too_large = $content_length > $max || strlen( $body ) > $max;
	$as_json   = sswaf_body_looks_like_json( $body, $too_large );
	$method    = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- raw header inspection, intentional
	$as_form = sswaf_body_is_unparsed_form( $method, isset( $_SERVER['CONTENT_TYPE'] ) ? $_SERVER['CONTENT_TYPE'] : '' );
	$as_xmlrpc = sswaf_is_xmlrpc_request();

	if ( ! $as_json && ! $as_form && ! $as_xmlrpc ) {
		return null;
	}

	if ( $too_large ) {
		return array(
			'uninspected' => ( $content_length > $max ? $content_length : 'more than ' . $max ) . ' bytes',
		);
	}

	// Invalid JSON decodes to null, like JSON null: nothing a handler could read.
	$values = $as_json ? sswaf_flatten_post( json_decode( $body, true ), 0, true ) : array();
	if ( $as_form ) {
		// parse_str() stops at a NUL byte up to PHP 8.5 and throws a ValueError for one from PHP 8.6:
		// the fields before it are read, as PHP and WordPress read them, on every version.
		$form = substr( $body, 0, strcspn( $body, "\0" ) );
		// Like PHP and WordPress, parse_str() reads the first max_input_vars fields and warns about the
		// rest; that warning is up to the client, so the firewall does not let it into the PHP log.
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- client-triggered warning about ignored fields
		@parse_str( $form, $params );
		$values = array_merge( $values, sswaf_flatten_post( $params, 0, true ) );
	}

	if ( $as_xmlrpc ) {
		$values = array_merge( $values, (array) sswaf_xmlrpc_values( $body ) );
	}

	if ( empty( $values ) ) {
		return null;
	}

	$data       = sswaf_load_rules();
	$rules      = isset( $data['rules'] ) ? $data['rules'] : array();
	$post_rules = array();
	foreach ( $rules as $rule ) {
		if ( isset( $rule['target'] ) && 'POST' === $rule['target'] ) {
			$post_rules[] = $rule;
		}
	}

	return sswaf_match_rules( $post_rules, array( sswaf_join_values( $values ) ), 'im' );
}

/**
 * Joins the values of a request body into one subject, so each rule runs once over the body instead
 * of once per value (65,000 one-character values took 0.55 s per request; one pass 27 ms, without
 * PCRE JIT). Neither \s nor a literal crosses the separator "\n\x00\n", so "European union" and
 * "select 5 finalists" in two values do not match together; with the m modifier $ matches at the
 * end and ^ at the start of each value. Line breaks inside a value become spaces, which \s matches
 * the same way, so ^ and $ match nowhere else. Only a negated class (5026, 5031, 5032) could span
 * two values; measured on 60,000 real paragraphs in 11,275 JSON documents: the same documents are
 * blocked as value by value, and every POST attack fixture is still caught between other values.
 */
function sswaf_join_values( $values ) {
	return implode( "\n\x00\n", str_replace( array( "\r", "\n" ), ' ', $values ) );
}

/**
 * Acts on sswaf_inspect_request_body(): a rule hit blocks the request; a body over the limit is not
 * inspected (fail-open) and is logged instead of passing silently, never blocked and never counted
 * toward a ban.
 */
function sswaf_scan_request_body( $body, $content_length, $remote_addr ) {
	$result = sswaf_inspect_request_body( $body, $content_length );

	if ( null === $result ) {
		return;
	}

	if ( isset( $result['uninspected'] ) ) {
		sswaf_log( array(
			'id' => 0,
			'severity' => 4,
			'message' => 'Request body over the inspection limit, not inspected',
		), array(
			$result['uninspected'],
		), 'BODY_UNINSPECTED', $remote_addr );
		return;
	}

	sswaf_block_request( $result['rule'], $result['matches'], 'POST', $remote_addr );
}

// ── Request Body Scanner (runs at init priority 0 for WP auth context) ──────
add_action( 'init', 'sswaf_scan_json_body', 0 );

function sswaf_scan_json_body() {
	if ( ! sswaf_body_scan_applies() ) {
		return;
	}

	// Read whether or not Content-Length or Transfer-Encoding came with it: HTTP/2 and HTTP/3 need
	// neither, and some servers pass PHP such a body without both. Without a body the read returns
	// '' at once.
	$content_length = isset( $_SERVER['CONTENT_LENGTH'] ) ? (int) $_SERVER['CONTENT_LENGTH'] : 0;

	// php://input can be read again later (REST reads it after this).
	// phpcs:ignore WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsUnknown -- reading local request body, not remote URL
	$body = file_get_contents( 'php://input', false, null, 0, sswaf_json_max_body() + 1 );
	if ( false === $body || '' === $body ) {
		return;
	}

	sswaf_scan_request_body( $body, $content_length, sswaf_get_remote_addr() );
}

// ── Core Engine ──────────────────────────────────────────────────────────────
/**
 * Whether this PHP run serves a web request the firewall should inspect. WP-CLI runs are skipped:
 * they carry no web request, and WP-CLI reports REMOTE_ADDR 127.0.0.1, so a ban or blacklist entry
 * for that address used to make every wp-cli command exit silently, the main way to recover a site.
 */
function sswaf_inspects_requests() {
	return ! ( defined( 'WP_CLI' ) && WP_CLI );
}

function sswaf_core() {

	if ( ! sswaf_inspects_requests() ) {
		return;
	}

	$data = sswaf_load_rules();
	$settings = $data['settings'];
	$rules = $data['rules'];

	if ( empty( $rules ) ) {
		return;
	}

	$remote_addr = sswaf_get_remote_addr();

	// ── Whitelist check ──────────────────────────────────────────────────
	if ( sswaf_is_whitelisted( $remote_addr ) ) {
		return;
	}

	// ── Blacklist check ──────────────────────────────────────────────────
	if ( sswaf_is_blacklisted( $remote_addr ) ) {
		$bl_rule = array(
			'id'       => 0,
			'severity' => 2,
			'message'  => 'Request blocked by IP blacklist',
		);
		sswaf_log( $bl_rule, array(
			'blacklisted',
		), 'BLACKLIST', $remote_addr );

		$header_status = apply_filters( 'sswaf_header_status', 'HTTP/1.1 403 Forbidden' );
		header( $header_status );
		header( 'Status: 403 Forbidden' );
		header( 'Connection: Close' );
		exit();
	}

	// ── Rate limit ban check (short-circuits all rule processing) ────────
	if ( sswaf_rate_limit_check( $remote_addr ) ) {
		$ban_rule = array(
			'id' => 0,
			'severity' => 2,
			'message' => 'Request blocked by rate limiter',
		);
		sswaf_log( $ban_rule, array(
			'rate_limited',
		), 'RATE_LIMIT', $remote_addr );

		$header_status = apply_filters( 'sswaf_header_status', 'HTTP/1.1 403 Forbidden' );
		header( $header_status );
		header( 'Status: 403 Forbidden' );
		header( 'Connection: Close' );
		exit();
	}

	// ── Long request check ───────────────────────────────────────────────
	$block_long = isset( $settings['block_long_requests'] ) ? $settings['block_long_requests'] : true;
	$max_req_length = isset( $settings['max_request_length'] ) ? (int) $settings['max_request_length'] : 2000;
	$max_ref_length = isset( $settings['max_referrer_length'] ) ? (int) $settings['max_referrer_length'] : 5000;

	// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- WAF inspects raw request data
	$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '';
	$referrer = isset( $_SERVER['HTTP_REFERER'] ) ? $_SERVER['HTTP_REFERER'] : '';

	// phpcs:enable WordPress.Security.ValidatedSanitizedInput
	if ( $block_long ) {
		if ( strlen( $request_uri ) > $max_req_length || strlen( $referrer ) > $max_ref_length ) {
			$long_rule = array(
				'id' => 0,
				'severity' => 3,
				'message' => 'Request exceeded maximum length',
			);
			sswaf_block_request( $long_rule, array(
				'length_exceeded',
			), 'REQUEST_LENGTH', $remote_addr );
		}
	}

	// ── Group rules by target for efficiency ─────────────────────────────
	$grouped = array();

	foreach ( $rules as $rule ) {
		$target = isset( $rule['target'] ) ? $rule['target'] : '';

		if ( ! isset( $grouped[ $target ] ) ) {
			$grouped[ $target ] = array();
		}

		$grouped[ $target ][] = $rule;
	}

	// ── Check non-POST targets ───────────────────────────────────────────
	$non_post_targets = array(
		'REQUEST_URI',
		'QUERY_STRING',
		'USER_AGENT',
		'REFERER',
		'COOKIE',
	);

	foreach ( $non_post_targets as $target ) {
		if ( ! isset( $grouped[ $target ] ) ) {
			continue;
		}

		$raw_value = sswaf_get_target_value( $target );

		if ( '' === $raw_value || null === $raw_value ) {
			continue;
		}

		$hit = sswaf_match_rules( $grouped[ $target ], array( $raw_value ) );

		if ( null !== $hit ) {
			sswaf_block_request( $hit['rule'], $hit['matches'], $target, $remote_addr );
		}
	}

	// ── Check POST target ────────────────────────────────────────────────
	$post_scanning = apply_filters( 'sswaf_post_scanning', true );

	// phpcs:disable WordPress.Security.NonceVerification.Missing -- WAF inspects all POST data for malicious content, nonce not applicable
	if ( $post_scanning && isset( $grouped['POST'] ) && ! empty( $_POST ) ) {
		$post = $_POST;
		// The uploader's copy of the file name is checked with the uploaded names, below.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- raw upload names and script path, only compared
		if ( isset( $_SERVER['SCRIPT_FILENAME'] ) && sswaf_is_upload_name_copy( $post, $_FILES, $_SERVER['SCRIPT_FILENAME'] ) ) {
			unset( $post['name'] );
		}
		$post_values = sswaf_flatten_post( $post, 0, true );

		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$hit = sswaf_match_rules( $grouped['POST'], $post_values );

		if ( null !== $hit ) {
			sswaf_block_request( $hit['rule'], $hit['matches'], 'POST', $remote_addr );
		}
	}

	// ── Check uploaded file names ────────────────────────────────────────
	// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput -- WAF inspects raw upload names, nonce not applicable
	if ( $post_scanning && isset( $grouped['FILES'] ) && ! empty( $_FILES ) ) {
		$hit = sswaf_match_rules( $grouped['FILES'], sswaf_uploaded_file_names( $_FILES ) );

		// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput
		if ( null !== $hit ) {
			sswaf_block_request( $hit['rule'], $hit['matches'], 'FILES', $remote_addr );
		}
	}

	// Request bodies (JSON, whatever the method) are inspected separately at init priority 0 — see
	// sswaf_scan_json_body(). That needs WP auth context (current_user_can), which isn't initialized
	// at muplugins_loaded.
}

// ── Core Hook (mu-plugin aware) ──────────────────────────────────────────────
if ( defined( 'SSWAF_MU_LOADED' ) && SSWAF_MU_LOADED ) {
	// Loaded early by mu-plugin loader — hook on muplugins_loaded
	// (fires after all mu-plugins are included, before regular plugins)
	add_action( 'muplugins_loaded', 'sswaf_core', 0 );
} else {
	// Fallback: loaded as regular plugin (mu-loader missing or failed)
	add_action( 'plugins_loaded', 'sswaf_core', 0 );
}

// ── Admin Settings ───────────────────────────────────────────────────────────
if ( is_admin() ) {
	$sswaf_settings_file = SSWAF_DIR . 'sswaf-settings.php';
	if ( file_exists( $sswaf_settings_file ) ) {
		require_once $sswaf_settings_file;
	}
}

// ── Login PIN ────────────────────────────────────────────────────────────────
add_action( 'login_form', 'sswaf_login_pin_form' );
add_filter( 'authenticate', 'sswaf_login_pin_check', 31, 3 );

function sswaf_login_pin_form() {
	if ( ! get_option( 'sswaf_login_pin_enabled' ) ) {
		return;
	}
	if ( ! get_option( 'sswaf_login_pin' ) ) {
		return;
	}
	echo '<p class="login-username">';
	echo '<label for="sswaf_pin">' . esc_html__( 'Security PIN', 'secure-owl-firewall' ) . '</label>';
	echo '<input type="password" name="sswaf_pin" id="sswaf_pin" class="input" value="" size="20" autocomplete="off" />';
	echo '</p>';
}

function sswaf_login_pin_check( $user, $username, $password ) {
	if ( ! get_option( 'sswaf_login_pin_enabled' ) ) {
		return $user;
	}
	$stored_hash = get_option( 'sswaf_login_pin', '' );
	if ( empty( $stored_hash ) ) {
		return $user;
	}
	// Only applies to standard login form — not REST API, XML-RPC, or application passwords.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login nonce is verified by WordPress core
	if ( ! isset( $_POST['log'] ) && ! isset( $_POST['user_login'] ) ) {
		return $user;
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login nonce is verified by WordPress core
	$submitted   = isset( $_POST['sswaf_pin'] ) ? sanitize_text_field( wp_unslash( $_POST['sswaf_pin'] ) ) : '';
	$remote_addr = sswaf_get_remote_addr();
	$lock_key    = sswaf_pin_lock_key( $remote_addr, $username );
	$failures    = sswaf_pin_count_attempt( $lock_key );
	$pseudo_rule = array(
		'id'       => 9001,
		'severity' => 2,
		'message'  => 'Invalid login PIN',
	);

	if ( false === $failures ) {
		sswaf_log( $pseudo_rule, '(busy)', 'LOGIN', $remote_addr );
		return sswaf_login_lockout_error();
	}

	// Login-scoped lockout: only this account from this client, never a site-wide ban.
	// The lock ends SSWAF_PIN_LOCKOUT after the last counted failure; refused attempts
	// don't extend it.
	if ( $failures >= SSWAF_PIN_MAX_FAILURES ) {
		sswaf_log( $pseudo_rule, '(locked)', 'LOGIN', $remote_addr );
		return sswaf_login_lockout_error();
	}

	if ( empty( $submitted ) || ! wp_check_password( $submitted, $stored_hash ) ) {
		sswaf_log( $pseudo_rule, '(invalid pin)', 'LOGIN', $remote_addr );
		return sswaf_login_error();
	}

	// Right PIN, wrong credentials: answer exactly like a wrong PIN, so the PIN can't be guessed on its own.
	if ( ! ( $user instanceof WP_User ) ) {
		return sswaf_login_error();
	}

	delete_transient( $lock_key );
	return $user;
}

/**
 * Counts one PIN attempt and returns the failures counted before it. Attempts are counted
 * before the (slow) PIN check and only a fully successful login clears the counter, so it
 * never tells whether the PIN was right. The read + write runs under a short per-key
 * database lock, so parallel requests can't all read the same count and slip past the
 * limit. Returns false when the lock stays busy (a flood on this pair, or a stalled
 * database): the caller refuses the attempt. A database without named locks still counts,
 * just without that protection.
 * A locked-out key is not written, so refused attempts don't extend the lockout.
 */
function sswaf_pin_count_attempt( $lock_key ) {
	global $wpdb;
	// Read/write-splitting database drop-ins would send the lock and the counter read to a replica.
	if ( method_exists( $wpdb, 'send_reads_to_masters' ) ) {
		$wpdb->send_reads_to_masters();
	}
	// A database without named locks answers with an error; never print it on the login page.
	$suppress = $wpdb->suppress_errors( true );
	$lock_name = sswaf_pin_db_lock_name( $lock_key );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- named lock, no WordPress API exists
	$db_lock = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock_name, 2 ) );
	$wpdb->suppress_errors( $suppress );
	if ( '0' === (string) $db_lock ) {
		return false;
	}
	$failures = (int) get_transient( $lock_key );
	if ( $failures < SSWAF_PIN_MAX_FAILURES ) {
		set_transient( $lock_key, $failures + 1, SSWAF_PIN_LOCKOUT );
	}
	if ( '1' === (string) $db_lock ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- named lock, no WordPress API exists
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
	}
	return $failures;
}

/**
 * Name of the MySQL lock that guards a PIN counter. Named locks are server-wide, so the name includes
 * this site's database and table prefix: two sites on one MySQL server, or two sites of a network,
 * never share the lock of a client + account pair. 43 characters (MySQL allows 64).
 */
function sswaf_pin_db_lock_name( $lock_key ) {
	global $wpdb;
	$site = ( defined( 'DB_NAME' ) ? DB_NAME : '' ) . '|' . $wpdb->prefix;
	return 'sswaf_pinl_' . md5( $site . '|' . $lock_key );
}

/**
 * Transient key for the PIN failure counter of one client + account.
 * The login name and e-mail of an account share one counter, and IPv6 clients are
 * counted per /64 (one host usually controls the whole prefix).
 */
function sswaf_pin_lock_key( $remote_addr, $username ) {
	$username = strtolower( trim( (string) $username ) );
	$account  = get_user_by( 'login', $username );
	if ( ! $account && is_email( $username ) ) {
		$account = get_user_by( 'email', $username );
	}
	if ( $account ) {
		$username = strtolower( $account->user_login );
	}
	$client = sswaf_unmap_ipv4( $remote_addr );
	$client = filter_var( $client, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? sswaf_get_subnet( $client ) : $client;
	return 'sswaf_pinf_' . md5( $client . '|' . $username );
}

/**
 * Shown while a client + account is locked out. The lock state is no secret (limits are public),
 * and it reveals neither the PIN nor whether the account exists.
 */
function sswaf_login_lockout_error() {
	return new WP_Error(
		'sswaf_pin_locked',
		__( '<strong>Error:</strong> Too many failed login attempts. Please try again in a few minutes.', 'secure-owl-firewall' )
	);
}

/**
 * The generic login error shared by all login-security layers (no hint about which check failed).
 * Login-layer failures are logged but never fed to the site-wide rate limiter: anyone can
 * trigger them through the login form, so a ban would lock everyone behind a shared IP
 * out of the whole site.
 */
function sswaf_login_error() {
	return new WP_Error(
		'incorrect_password',
		// translators: Link to the lost-password page.
		sprintf( __( '<strong>Error:</strong> The username or password you entered is incorrect. <a href="%s">Lost your password?</a>', 'secure-owl-firewall' ), esc_url( wp_lostpassword_url() ) )
	);
}

// ── Login Honeypot ───────────────────────────────────────────────────────────
add_action( 'login_form', 'sswaf_login_honeypot_form' );
add_filter( 'authenticate', 'sswaf_login_honeypot_check', 30, 3 );

function sswaf_login_honeypot_form() {
	if ( ! get_option( 'sswaf_honeypot_enabled' ) ) {
		return;
	}
	// Off-screen hidden bait field. Bots auto-filling all fields fall into it; humans never see it.
	// Field name "url" is a classic honeypot target for spam/login bots.
	echo '<div style="position:absolute; left:-9999px; top:-9999px; width:1px; height:1px; overflow:hidden;" aria-hidden="true">';
	echo '<label for="sswaf_hp_url">' . esc_html__( 'Leave this field blank', 'secure-owl-firewall' ) . '</label>';
	echo '<input type="text" name="url" id="sswaf_hp_url" value="" autocomplete="off" tabindex="-1" />';
	echo '</div>';
}

function sswaf_login_honeypot_check( $user, $username, $password ) {
	if ( ! get_option( 'sswaf_honeypot_enabled' ) ) {
		return $user;
	}
	// Only applies to standard login form — not REST API, XML-RPC, or application passwords.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login nonce is verified by WordPress core
	if ( ! isset( $_POST['log'] ) && ! isset( $_POST['user_login'] ) ) {
		return $user;
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login nonce is verified by WordPress core
	$bait = isset( $_POST['url'] ) ? sanitize_text_field( wp_unslash( $_POST['url'] ) ) : '';
	if ( '' !== $bait ) {
		$remote_addr = sswaf_get_remote_addr();
		$pseudo_rule = array(
			'id'       => 9002,
			'severity' => 2,
			'message'  => 'Honeypot triggered — automated bot',
		);
		sswaf_log( $pseudo_rule, '(honeypot filled)', 'LOGIN', $remote_addr );
		return sswaf_login_error();
	}
	return $user;
}

// ── Login Speed Limit ────────────────────────────────────────────────────────
add_action( 'login_form', 'sswaf_login_speed_form' );
add_filter( 'authenticate', 'sswaf_login_speed_check', 29, 3 );

function sswaf_speed_hmac( $t, $ip ) {
	return hash_hmac( 'sha256', $t . '|' . $ip, wp_salt( 'nonce' ) );
}

function sswaf_login_speed_form() {
	if ( ! get_option( 'sswaf_speed_limit_enabled' ) ) {
		return;
	}
	$t   = time();
	$ip  = sswaf_get_remote_addr();
	$sig = sswaf_speed_hmac( $t, $ip );
	echo '<input type="hidden" name="sswaf_t" value="' . esc_attr( (string) $t ) . '" />';
	echo '<input type="hidden" name="sswaf_ts" value="' . esc_attr( $sig ) . '" />';
}

function sswaf_login_speed_check( $user, $username, $password ) {
	if ( ! get_option( 'sswaf_speed_limit_enabled' ) ) {
		return $user;
	}
	// Opt-out hook for custom login form integrations.
	if ( apply_filters( 'sswaf_speed_limit_skip', false ) ) {
		return $user;
	}
	// Only applies to standard login form — not REST API, XML-RPC, or application passwords.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login nonce is verified by WordPress core
	if ( ! isset( $_POST['log'] ) && ! isset( $_POST['user_login'] ) ) {
		return $user;
	}

	// Below this point: fail-closed. Any missing/invalid token rejects the login.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login nonce is verified by WordPress core
	$t_raw   = isset( $_POST['sswaf_t'] )  ? sanitize_text_field( wp_unslash( $_POST['sswaf_t'] ) )  : '';
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login nonce is verified by WordPress core
	$sig_raw = isset( $_POST['sswaf_ts'] ) ? sanitize_text_field( wp_unslash( $_POST['sswaf_ts'] ) ) : '';

	$reason = '';
	if ( '' === $t_raw || '' === $sig_raw ) {
		$reason = '(missing token)';
	} elseif ( ! ctype_digit( $t_raw ) ) {
		$reason = '(invalid token)';
	} else {
		$t        = (int) $t_raw;
		$ip       = sswaf_get_remote_addr();
		$expected = sswaf_speed_hmac( $t, $ip );
		if ( ! hash_equals( $expected, $sig_raw ) ) {
			$reason = '(invalid signature)';
		} else {
			$elapsed = time() - $t;
			if ( $elapsed < 0 || $elapsed > SSWAF_SPEED_LIMIT_MAX_AGE ) {
				$reason = '(expired: ' . $elapsed . 's)';
			} elseif ( $elapsed < SSWAF_SPEED_LIMIT_SECONDS ) {
				$reason = '(too fast: ' . $elapsed . 's)';
			}
		}
	}

	if ( '' !== $reason ) {
		$remote_addr = sswaf_get_remote_addr();
		$pseudo_rule = array(
			'id'       => 9003,
			'severity' => 2,
			'message'  => 'Login speed limit triggered',
		);
		sswaf_log( $pseudo_rule, $reason, 'LOGIN', $remote_addr );
		return sswaf_login_error();
	}
	return $user;
}

// ── Login Forms Built With wp_login_form() ───────────────────────────────────
add_filter( 'login_form_middle', 'sswaf_login_form_middle' );

/**
 * wp_login_form() fires the login_form_middle filter instead of the login_form action, so the
 * same fields are added there too (right after the password field, as on wp-login.php).
 * Without them its logins would be rejected while the PIN or the speed limit is enabled.
 */
function sswaf_login_form_middle( $content ) {
	ob_start();
	sswaf_login_pin_form();
	sswaf_login_honeypot_form();
	sswaf_login_speed_form();
	return $content . ob_get_clean();
}

// ── MU-Plugin Loader Management ──────────────────────────────────────────────
function sswaf_get_mu_loader_content() {

	// The loader is minimal: check that the main plugin exists, then require it.
	// SSWAF_MU_LOADED constant tells the engine to hook on muplugins_loaded.
	// The plugin is found under WP_PLUGIN_DIR at run time, by its name there: a stored absolute path
	// made a copy of the site on the same server load the original's file and then its own (a fatal
	// "Cannot redeclare" error on every request). Wherever the loader is written (activation, the
	// settings page, the upgrade check), WordPress has mapped a symlinked plugin directory already,
	// so plugin_basename() gives that name.
	$plugin_file = addcslashes( plugin_basename( SSWAF_FILE ), "\\'" );

	$content = "<?php\n";
	$content .= "/*\n";
	$content .= "\tSSWAF MU-Plugin Loader\n";
	$content .= "\tAuto-generated by Secure Owl Firewall. Do not edit.\n";
	$content .= "\tLoads the firewall engine before regular plugins for earliest protection.\n";
	$content .= "*/\n";
	$content .= "if (!defined('ABSPATH')) die();\n\n";
	$content .= "\$sswaf_plugin = WP_PLUGIN_DIR . '/" . $plugin_file . "';\n\n";
	$content .= "if (file_exists(\$sswaf_plugin)) {\n";
	$content .= "\tdefine('SSWAF_MU_LOADED', true);\n";
	$content .= "\trequire_once \$sswaf_plugin;\n";
	$content .= "}\n";

	return $content;
}

function sswaf_install_mu_loader() {

	$mu_dir = WPMU_PLUGIN_DIR;

	// Create mu-plugins directory if it doesn't exist
	if ( ! is_dir( $mu_dir ) ) {
		$created = wp_mkdir_p( $mu_dir );
		if ( ! $created ) {
			return false;
		}
	}

	return sswaf_write_file_atomic( SSWAF_MU_FILE, sswaf_get_mu_loader_content(), true );
}

function sswaf_remove_mu_loader() {

	if ( file_exists( SSWAF_MU_FILE ) ) {
		return wp_delete_file( SSWAF_MU_FILE );
	}

	return true;
}

function sswaf_mu_loader_active() {
	return file_exists( SSWAF_MU_FILE );
}

// ── Activation / Deactivation ────────────────────────────────────────────────
function sswaf_activate() {

	// Set default options
	if ( get_option( 'sswaf_enable_logging' ) === false ) {
		add_option( 'sswaf_enable_logging', false );
	}

	if ( get_option( 'sswaf_anonymize_ip' ) === false ) {
		add_option( 'sswaf_anonymize_ip', false );
	}

	if ( get_option( 'sswaf_log_retention' ) === false ) {
		add_option( 'sswaf_log_retention', 3 );
	}

	if ( get_option( 'sswaf_disabled_rules' ) === false ) {
		add_option( 'sswaf_disabled_rules', array() );
	}

	// Login Security defaults (PIN + honeypot + speed limit all disabled by default)
	if ( get_option( 'sswaf_login_pin_enabled' ) === false ) {
		add_option( 'sswaf_login_pin_enabled', false );
		add_option( 'sswaf_login_pin', '' );
		add_option( 'sswaf_honeypot_enabled', false );
		add_option( 'sswaf_speed_limit_enabled', false );
	}

	// Rate limiting defaults (module off by default)
	if ( get_option( 'sswaf_rate_limiting' ) === false ) {
		add_option( 'sswaf_rate_limiting', false );
		add_option( 'sswaf_rate_limit_subnet', false );

		foreach ( sswaf_rate_limit_bounds() as $option => $bounds ) {
			add_option( $option, $bounds[2] );
		}
	}

	// Create log directory with protections and randomized filename
	sswaf_init_log_dir();
	// Random IP list file names (moves lists of older versions)
	sswaf_create_list_key();
	// Install mu-plugin loader for early execution
	sswaf_install_mu_loader();

	if ( ! wp_next_scheduled( 'sswaf_daily_log_cleanup' ) ) {
		wp_schedule_event( time(), 'daily', 'sswaf_daily_log_cleanup' );
	}
}

/**
 * Deactivation. The MU loader is one file for the whole network: it is removed on a single site and
 * on network deactivation, and kept when one site of a network deactivates the plugin (it does
 * nothing on sites where the plugin is not active).
 */
function sswaf_deactivate( $network_wide = false ) {

	if ( ! is_multisite() || $network_wide ) {
		sswaf_remove_mu_loader();
	}

	wp_clear_scheduled_hook( 'sswaf_daily_log_cleanup' );

	// Cleanup is intentionally minimal - keep options and log
	// for potential reactivation. Full cleanup in uninstall.php.
}

// ── Upgrade Routine ──────────────────────────────────────────────────────────
add_action( 'admin_init', 'sswaf_upgrade_check' );
function sswaf_upgrade_check() {
	// The upgrade tasks rewrite the log and options: only an administrator's request runs them.
	// admin_init also fires for subscribers' profile pages and for logged-out admin-ajax.php calls.
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$ver = get_option( 'sswaf_version', '0.0.0' );

	if ( version_compare( $ver, SSWAF_VERSION, '<' ) ) {
		// Log file backfill for CREATION_TIME
		$log_file = apply_filters( 'sswaf_log_file', sswaf_get_log_path() );

		if ( file_exists( $log_file ) ) {
			$first_line = @file_get_contents( $log_file, false, null, 0, 100 );

			if ( false !== $first_line && strpos( $first_line, 'CREATION_TIME' ) === false ) {
				$creation = filemtime( $log_file );

				if ( ! $creation ) {
					$creation = time();
				}

				// Fallback
				$content = @file_get_contents( $log_file );

				if ( false !== $content ) {
					$newline_pos = strpos( $content, "\n" );

					if ( false !== $newline_pos ) {
						$first = substr( $content, 0, $newline_pos + 1 );

						if ( strpos( $first, 'exit;' ) !== false ) {
							$content_without_guard = substr( $content, $newline_pos + 1 );
							sswaf_write_file_atomic( $log_file, sswaf_get_log_guard( $creation ) . $content_without_guard );
						}
					}
				}
			}
		}

		// IP lists of older versions have predictable names; their folder may have no index.php.
		// If they could not be moved yet (folder not writable, another request holds the lock), the
		// upgrade is not marked done, so the next administrator request tries again.
		$lists_moved = '' !== sswaf_create_list_key() || array() === sswaf_old_list_files();
		sswaf_add_dir_index( sswaf_log_dir() );
		sswaf_add_dir_index( apply_filters( 'sswaf_log_dir', sswaf_log_dir() ) );

		// Ensure scheduled hooks are present
		if ( ! wp_next_scheduled( 'sswaf_daily_log_cleanup' ) ) {
			wp_schedule_event( time(), 'daily', 'sswaf_daily_log_cleanup' );
		}

		// Loaders of older versions hold an absolute path (see sswaf_get_mu_loader_content()).
		if ( sswaf_mu_loader_active() && sswaf_get_mu_loader_content() !== @file_get_contents( SSWAF_MU_FILE ) ) {
			sswaf_install_mu_loader();
		}

		if ( $lists_moved ) {
			update_option( 'sswaf_version', SSWAF_VERSION );
		}
	}
}

// ── Cron Handlers ────────────────────────────────────────────────────────────
add_action( 'sswaf_daily_log_cleanup', 'sswaf_cron_log_cleanup' );
function sswaf_cron_log_cleanup() {
	$log_file = apply_filters( 'sswaf_log_file', sswaf_get_log_path() );

	if ( ! file_exists( $log_file ) ) {
		return;
	}

	// Read just the first 100 bytes to avoid fopen block and save memory
	$first_line = @file_get_contents( $log_file, false, null, 0, 100 );

	if ( false === $first_line ) {
		return;
	}

	if ( preg_match( '/CREATION_TIME:\s*(\d+)/', $first_line, $match ) ) {
		$creation = (int) $match[1];
		$retention_months = sswaf_sanitize_log_retention( get_option( 'sswaf_log_retention', 3 ) );

		$cutoff = strtotime( "-{$retention_months} months" );

		if ( $creation < $cutoff ) {
			// File is older than retention period, reset it with a new creation time
			@file_put_contents( $log_file, sswaf_get_log_guard(), LOCK_EX );
		}
	}
}
