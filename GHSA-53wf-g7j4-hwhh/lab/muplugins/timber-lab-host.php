<?php
/**
 * Plugin Name: Timber Lab dynamic host
 * Description: Keeps WordPress home/siteurl in sync with the request host so the
 *              lab container works on any published port.
 */

if (!empty($_SERVER['HTTP_HOST'])) {
    $timber_lab_host = 'http://' . $_SERVER['HTTP_HOST'];
    add_filter('option_home', static function () use ($timber_lab_host) {
        return $timber_lab_host;
    });
    add_filter('option_siteurl', static function () use ($timber_lab_host) {
        return $timber_lab_host;
    });
}
