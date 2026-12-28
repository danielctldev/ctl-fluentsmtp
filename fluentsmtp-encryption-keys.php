<?php
/**
 * Plugin Name: FluentSMTP Encryption Keys (must-use)
 * Description: Gives FluentSMTP its own encryption key and salt, so stored Gmail credentials survive WordPress salt rotation (WP Engine).
 * Version:     2.0.1
 * Author:      ClearToLaunch
 *
 * Requires PHP: 7.0
 * Install: copy this single file to wp-content/mu-plugins/fluentsmtp-encryption-keys.php (no activation).
 * Must-use plugins load before regular plugins, so the constants exist before FluentSMTP boots.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // No direct access.
}

// ---- Per-site values: replace each placeholder line https://api.wordpress.org/secret-key/1.1/salt/ -----------------------
/**
 * Example of a valid key (32+ characters):
 * $fluentsmtp_key = trim( <<<'KEY'
 * &cSITc3xX+d![;@Qt-cH`uO4A!kb?m!+rV%=UPx1rDNMFo(dsL_T-aDF.DCOvDc@
 * KEY
 * );
*/

$fluentsmtp_key = trim( <<<'KEY'
REPLACE_WITH_LOGGED_IN_KEY
KEY
);

$fluentsmtp_salt = trim( <<<'SALT'
REPLACE_WITH_LOGGED_IN_SALT
SALT
);

// Gmail app credentials from 1Password (CTL or Loudly, matching the client type).
$fluentsmtp_gmail_client_id     = 'REPLACE_WITH_GMAIL_CLIENT_ID';
$fluentsmtp_gmail_client_secret = 'REPLACE_WITH_GMAIL_CLIENT_SECRET';
// ---------------------------------------------------------------------------

$fluentsmtp_is_valid = static function ( $value ) {
	return is_string( $value )
		&& strlen( $value ) >= 32
		&& false === strpos( $value, 'REPLACE_WITH_' )
		&& false === strpos( $value, 'put your unique phrase here' );
};

// Gmail app credentials: any non-empty value that is not a placeholder.
$fluentsmtp_is_set = static function ( $value ) {
	return is_string( $value )
		&& '' !== trim( $value )
		&& false === strpos( $value, 'REPLACE_WITH_' );
};

$fluentsmtp_problems = array();

if ( $fluentsmtp_is_valid( $fluentsmtp_key ) && $fluentsmtp_is_valid( $fluentsmtp_salt ) ) {
	// If wp-config.php already defines them, wp-config wins (it loads first).
	// A placeholder is never defined: it would only fail later at Google sign-in.
	if ( ! defined( 'FLUENTMAIL_GMAIL_CLIENT_ID' ) ) {
		if ( $fluentsmtp_is_set( $fluentsmtp_gmail_client_id ) ) {
			define( 'FLUENTMAIL_GMAIL_CLIENT_ID', trim( $fluentsmtp_gmail_client_id ) );
		} else {
			$fluentsmtp_problems[] = 'the Gmail Client ID is still a placeholder or empty';
		}
	}
	if ( ! defined( 'FLUENTMAIL_GMAIL_CLIENT_SECRET' ) ) {
		if ( $fluentsmtp_is_set( $fluentsmtp_gmail_client_secret ) ) {
			define( 'FLUENTMAIL_GMAIL_CLIENT_SECRET', trim( $fluentsmtp_gmail_client_secret ) );
		} else {
			$fluentsmtp_problems[] = 'the Gmail Client Secret is still a placeholder or empty';
		}
	}

	// If wp-config.php already defines them, wp-config wins (it loads first).
	if ( ! defined( 'FLUENTMAIL_ENCRYPT_KEY' ) ) {
		define( 'FLUENTMAIL_ENCRYPT_KEY', $fluentsmtp_key );
	}
	if ( ! defined( 'FLUENTMAIL_ENCRYPT_SALT' ) ) {
		define( 'FLUENTMAIL_ENCRYPT_SALT', $fluentsmtp_salt );
	}
} else {
	// Placeholders or too-short values: define nothing, so FluentSMTP keeps its
	// current behaviour.
	$fluentsmtp_problems[] = 'the key or salt is still a placeholder or shorter than 32 characters, so it is NOT active';
}

if ( $fluentsmtp_problems ) {
	// Warn admins instead of failing silently.
	add_action(
		'admin_notices',
		static function () use ( $fluentsmtp_problems ) {
			if ( ! current_user_can( 'manage_options' ) ) {
				return;
			}
			echo '<div class="notice notice-error"><p><strong>FluentSMTP Encryption Keys (mu-plugin):</strong> '
				. esc_html( implode( '; ', $fluentsmtp_problems ) ) . '. '
				. 'Edit wp-content/mu-plugins/fluentsmtp-encryption-keys.php.</p></div>';
		}
	);
}

unset(
	$fluentsmtp_key,
	$fluentsmtp_salt,
	$fluentsmtp_gmail_client_id,
	$fluentsmtp_gmail_client_secret,
	$fluentsmtp_is_valid,
	$fluentsmtp_is_set,
	$fluentsmtp_problems
);