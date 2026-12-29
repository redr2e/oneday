# apache-modmime-pathinfo-source-disclosure: Apache httpd (2.4.72 tested, ModMimeUsePathInfo On) - unauthenticated script source disclosure

For authorized testing only. Machine-readable version: [poc.json](poc.json).

## Software and versions

- Software: Apache HTTP Server (httpd)
- Vendor: Apache Software Foundation
- Affected: Configuration-dependent; full version range not known. 2.4.72 confirmed with ModMimeUsePathInfo On, AcceptPathInfo On and an AddHandler/AddType script mapping. The find_ct() code is unchanged between 2.4.49 and 2.4.72, but older builds were not tested.
- Fixed: No fixed release named in the sources; configuration change only (keep ModMimeUsePathInfo Off, bind handlers with SetHandler in FilesMatch, or disable AcceptPathInfo for script directories)
- Tested, vulnerable: Apache httpd 2.4.72 (Unix), built from the tarball, with a non-default vulnerable configuration. No real PHP: .php ran as CGI shell scripts or through an Action wrapper that emulates a PHP content-type mapping.
- Tested, fixed: no fixed build was tested

## The bug

With ModMimeUsePathInfo On, mod_mime derives the file extension only from the last path-info segment. A request such as /index.php/<random> therefore loses the handler that AddHandler or AddType mapped to .php. If AcceptPathInfo is also On, the core handler serves the raw script file instead of running it. Handlers bound with SetHandler are not affected, and ModMimeUsePathInfo is Off by default.

- Class: Script source code disclosure through path-info handler confusion (misconfiguration) (CWE-540)
- CVSS: 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

## What an attacker can do with it

An unauthenticated attacker can read the source of server-side scripts. That source can expose credentials, connection strings and application logic.

- Read the raw source of an extension-mapped .php script by requesting /index.php/<random> (shown in the lab)
- Read the raw source of a .cgi script mapped with AddHandler by requesting /index.cgi/<random> (shown in the lab)
- Obtain credentials or connection strings if they are stored in the disclosed scripts (not tested)

### Taking it further

Disclosed source can reveal credentials, connection strings and application logic for follow-up attacks. This needs scripts that contain such data, and it was not tested because the lab used harmless marker scripts. A handler-spoof variant that requests <file>/x.php is known in principle; the template never sends it and it was not tested.

## Preconditions

- Account on the target needed: no
- ModMimeUsePathInfo On (non-default)
- AcceptPathInfo On for the script; the lab variant without this directive returned 404
- The script handler is mapped by extension with AddHandler or AddType, not bound with SetHandler
- Network access to the web server; no account is needed
- A known script path: the template tries only /index.php, /wp-login.php, /info.php, /phpinfo.php and /index.cgi, so other paths must be added
- For the template to match, the source must start with <?php or a #!/ shebang, and the plain request must not return 404 or the same kind of raw source

## Run the PoC

```sh
nuclei -t apache-modmime-pathinfo-source-disclosure.yaml -u http://<host>:<port>
```

### What proves it

On the vulnerable configurations, GET /index.php returns the executed marker EXECUTED_OK_PATHINFO_7f3e, while GET /index.php/<random> returns 200 with the raw script source (#!/bin/sh or <?php). No fixed build was tested. On the same httpd build, the template did not match with ModMimeUsePathInfo at its default Off, with SetHandler in a Files block, or without the AcceptPathInfo directive.

Validation: PARTIAL on 2026-12-17. Fires on the vulnerable build: yes. Silent on the fixed build: not tested.

## Rebuild the lab

The result depends on the configuration, not only on the httpd version. Set AcceptPathInfo On, ModMimeUsePathInfo On and an extension mapping such as AddType cgi-script .php or AddHandler cgi-script .php .cgi; the CGI variants also need Options +ExecCGI. The original lab loaded authz_core, log_config, unixd, mime, dir, cgid, actions and alias. It had no PHP: the application/x-httpd-php variant used Action with a CGI wrapper, so real mod_php and php-cgi are untested. Use a variant without ModMimeUsePathInfo as the negative control.

## References

- https://httpd.apache.org/docs/2.4/mod/mod_mime.html#modmimeusepathinfo
- https://httpd.apache.org/docs/2.4/mod/core.html#acceptpathinfo
