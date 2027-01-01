<?php
/**
 * Minimal PSR-4 autoloader for the Timber library bundled in this theme
 * (Timber\ => timber/src/).
 */

spl_autoload_register(static function ($class) {
    $prefix = 'Timber\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $file = __DIR__ . '/timber/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require $file;
    }
});
