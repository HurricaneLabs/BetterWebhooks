Better Webhooks
===================================

**Better Webhooks** is a Splunk app that implements a more-fully-featured alert action
for sending Webhooks. With it, you can authenticate your Webhooks (with either HTTP
basic auth, a custom HTTP header, HMAC, or an OAuth client credentials token). Additionally, you can customize the HTTP
POST body. 

Release History
----------------

2.1.0
-----
New:

* A ``$$all_results$$`` body token sends every result row as a JSON array, one object per row, with multivalue fields as lists. "Flatten multivalue fields" applies to every row. Type it with two ``$`` on each side, as the other body tokens. See :doc:`alert_action`.
* Each alert has a Max rows setting for ``$$all_results$$``, 1000 when left empty. A search that returns more rows sends nothing and fails the alert; it never sends part of the results. Splunk itself doesn't limit how many rows an alert action gets.
* An alert that doesn't use ``$$all_results$$`` sends what it sent before; the results file is read only when the body uses the token. The known issue below is the exception.

Fixed:

* The docs said ``$$full_result$$`` holds the complete search results. It holds the first result row, as it always has; use ``$$all_results$$`` for every row.

Known issue:

* Splunk fills in ``$result.<field>$`` before the alert action runs, so a result value holding the text ``$all_results$`` is read as the token. An alert whose body uses ``$result.<field>$`` then reads the results file, and over Max rows it fails with "The search returned more than 1000 rows" instead of sending.

2.0.0
-----
Check these before upgrading:

* Requires Splunk 10.4 or later. The credentials page now loads through the page template Splunk ships from 10.4, replacing the app's own Mako template, which 10.4 deprecates. On Splunk 9.x through 10.3, stay on 1.3.0.
* An OAuth credential with an ``http://`` token URL now fails every delivery that uses it, and nothing is sent. Change the token URL to ``https://`` first.
* The OAuth token request now goes through the proxy in ``better_webhooks.conf``, as the webhook does. If your token endpoint is internal and the proxy can't reach it, OAuth deliveries fail with "Failed to obtain OAuth token". The proxy setting has no exclusion list; to send the token request directly, set the proxy in Splunk's environment instead (see :ref:`proxy_exclude`).
* A webhook receiver that answers with a redirect (301, 302, 303, 307 or 308) now fails the alert, and the log says so. Set the alert's URL to the address it redirects to.
* The alert action now gives up after 10 seconds trying to connect or 60 seconds waiting for a reply, and the OAuth token request uses the same limits (it was 300 seconds).
* A webhook, proxy or OAuth token URL that won't parse now fails the alert before any request uses it. Percent-encode a raw ``#``, ``/``, ``?``, ``\`` or ``@`` in a user name or password (``%23``, ``%2F``, ``%3F``, ``%5C``, ``%40``), and a ``[`` or ``]`` in the password of a proxy URL with no scheme (``%5B``, ``%5D``). A URL with a user name or password and a raw ``@`` in its path or query fails too, as does an ``@`` after a ``#``. Teams webhooks (an ``@`` in the path, no user name) are unaffected.
* The log no longer holds the response body (previously at INFO) or the request body (previously at DEBUG); it holds the HTTP status and response size. URLs are logged by host alone (``host=hooks.slack.com``), so a search on ``url=`` in ``_internal`` no longer matches. Credential secrets and a URL's path, query string and password are replaced with ``[REDACTED]`` in error messages.

New:

* An alert can send up to three headers of its own, in the Header 1 to Header 3 rows, and values may use tokens such as ``$result.host$``.
* An alert can use a second stored credential, for receivers that need two, such as an OAuth bearer token plus an API key in a custom header.
* An OAuth credential can send extra parameters with its token request, such as the ``audience`` Auth0 requires or the ``resource`` Azure AD v1 requires.
* A "Flatten multivalue fields" checkbox sends each multivalue field in ``$full_result$`` as one string joined with ``", "`` instead of a JSON list, for receivers that reject a list. It's off by default.
* The header rows, second credential, flatten checkbox and extra token parameters are empty or off by default, so an alert or credential that doesn't use them sends what it sent before.

Fixed:

* The credentials page loads right after the app is installed, with no restart. It no longer fails with "Splunk has failed to locate the template", which a fresh install could show until Splunk restarted, on each search head cluster member too.
* The credential dialogs report failures. A failed edit or delete keeps the dialog open and shows Splunk's error, instead of closing as though it worked, and the page shows an error when it can't load credentials instead of "No credentials found".
* A credential dialog taller than the window scrolls.
* Editing a credential stored in another app with App sharing now saves.
* The credentials page uses ``@splunk/react-ui`` 5, and its script is minified (8.4 MB to 1.25 MB).

Known issue:

* A credential stored in another app with App or Private sharing is offered in an alert's credential list, but the alert action looks credentials up only in Better Webhooks, so an alert using one can fail with "Error grabbing credential". Store a credential that alerts use in Better Webhooks, or give it Global sharing. A Private credential doesn't appear on the credentials page.

1.3.0
-----
* Run the alert action on Python 3.13 (``python.required = 3.13``) for Splunk Cloud 10.7 and Splunk Enterprise 10.2+. Older Splunk versions keep using their default Python 3.
* Add an optional response-body pattern that marks a delivery as failed when the webhook response matches it (thanks amaechler)
* Document resolving certificate verification errors in the troubleshooting guide

1.2.1
-----
* Fix credential lookup URL to include realm prefix, resolving failures on Splunk Cloud (thanks rsrdesarrollo)
* Add OAuth client credentials support (thanks ivohechmann)
* Log webhook response body at INFO level on success, making it visible without debug logging
* Log webhook response body on error responses (thanks plup)
* Document required Splunk capabilities for managing credentials
* Fix credentials page not displaying entries when total Splunk credential count exceeds the server-side limit of 100
* Grant ``sc_admin`` write access in metadata, allowing Splunk Cloud administrators to manage credentials
* Improve error logging when an HMAC credential is misconfigured with an unknown hash function or digest type
* Fix credential lookup failing for credentials whose names contain spaces
* Fix crash on Windows (Splunk on-premises) caused by missing ``win32_setctime`` dependency in vendored loguru
* Fix credential lookup failing when using ``| sendalert`` in SPL (credential name was not being resolved to the correct storage key)
* Document ``| sendalert`` usage in the alert action documentation

1.1.8
-----
* Add support for sending empty POST bodies by using the ``$none$`` token in the body format field. When this token is used, no Content-Type header is sent with the request.
* Refactor HTTP code in the webhook credentials management interface for better error handling and maintainability.
* Fix bug where ampersands (&) in passwords would break HTTP calls due to improper URL encoding.

1.1.7
-----
* Fix bug where HMAC timestamp header being unset in a credential would cause the alert action to fail.

1.1.6
-----
* Adds a proxy setting which can be set in ``better_webhooks.conf`` to apply to all requests made by the alert action.
* Fixes a bug where the credential dropdown was not populated when used as an ES adaptive response action.
* Adds default alert action settings to alert_actions.conf (Thanks Matt Anderson!)

1.1.5
-----
Remove some (accidental) whitespace in the default POST body which can break some JSON
parsers (thanks to Matt Anderson!)

1.1.3/1.1.4
-----------
Changes requested by Splunk Cloud vetting.

1.1.2
-----
Restrict write access in metadata in order to comply with new app vetting requirement.
Add error messages when user is lacking permissions to list/edit credentials.

1.1.1
_____
Add back an apparently-important item to default.meta that was removed in 1.1.0.

1.1.0
_____
Adds the ability to store credentials in different apps, as well as the ability to
set sharing/permissions.

1.0.1
_____
Minor bugfix involving is_configured in app.conf.

1.0.0
_____
Initial release.

Documentation
--------------

.. toctree::

   installation
   credentials
   alert_action
   troubleshooting
   proxy

