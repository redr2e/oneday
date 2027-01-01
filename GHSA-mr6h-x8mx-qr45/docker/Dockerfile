# Lab image: WordPress + Timber (version chosen by build arg) + a small harness
# that passes request data to Timber::get_post_by(), as described in
# GHSA-mr6h-x8mx-qr45 ("a theme or plugin passes request data to post_type").
#
# The vendor-<version>.tar.gz files are the Composer vendor directories of
# timber/timber 2.1.0 and 2.5.3 (timber + twig + symfony polyfills), so the
# image builds without network access beyond the base image.

FROM wordpress:7.1.5-php8.5-apache

ARG TIMBER_VERSION=2.1.0

COPY vendor-${TIMBER_VERSION}.tar.gz /tmp/timber-vendor.tar.gz
RUN mkdir -p /var/www/html/wp-content/plugins/timber \
 && tar xzf /tmp/timber-vendor.tar.gz -C /var/www/html/wp-content/plugins/timber \
 && rm /tmp/timber-vendor.tar.gz

COPY oneday-harness.php /var/www/html/wp-content/mu-plugins/oneday-harness.php
COPY oneday-setup.php /var/www/html/oneday-setup.php

RUN chmod -R a+rX /var/www/html/wp-content/plugins/timber /var/www/html/wp-content/mu-plugins \
 && chmod a+r /var/www/html/oneday-setup.php
