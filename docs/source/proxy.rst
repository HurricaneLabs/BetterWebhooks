.. _proxy:

Proxy Support
=============

Since version 1.1.6, Better Webhooks supports sending all outgoing webhook requests through an HTTP or HTTPS proxy. Since version 2.0.0, an OAuth credential's token request goes through it too.

How to Configure
----------------

1. Copy the ``$SPLUNK_HOME/etc/apps/BetterWebhooks/default/better_webhooks.conf`` to the ``local`` directory.
2. Add or update the ``proxy`` setting under the ``[settings]`` stanza. For example:

   ::

       [settings]
       proxy = http://proxy-server-ip:port

   Replace ``http://proxy-server-ip:port`` with the address and port of your proxy server.
3. Save the file and restart Splunk.

Notes
-----
- If the ``proxy`` setting is left blank or omitted, requests go through the proxy in Splunk's environment, if one is set (see :ref:`proxy_exclude`), and otherwise directly.
- The proxy setting applies globally to all requests made by the app: every webhook, and the token request of an OAuth credential.
- The ``proxy`` setting can't exclude an address. If the proxy can't reach your OAuth token endpoint (an internal identity provider, say), OAuth credentials fail with "Failed to obtain OAuth token". To send some addresses directly, see :ref:`proxy_exclude`.
- Authentication for the proxy (if required) can be included in the URL, e.g. ``http://user:password@proxy-server:port``. Percent-encode any ``#``, ``/``, ``?``, ``\``, ``@``, ``[`` or ``]`` in the user name or password, or the URL won't parse (see :ref:`url_wont_parse`).

.. _proxy_exclude:

Sending Some Addresses Directly
-------------------------------

To skip the proxy for some addresses, such as an internal identity provider's token endpoint, set the proxy in Splunk's environment instead of in ``better_webhooks.conf``:

1. Leave ``proxy`` blank in ``better_webhooks.conf``.
2. Add the proxy, and the hosts to reach directly, to ``$SPLUNK_HOME/etc/splunk-launch.conf``. For example:

   ::

       HTTPS_PROXY=http://proxy-server-ip:port
       HTTP_PROXY=http://proxy-server-ip:port
       NO_PROXY=idp.example.internal,localhost

3. Restart Splunk.

The alert action then sends ``https://`` URLs through ``HTTPS_PROXY`` and ``http://`` URLs through ``HTTP_PROXY``, the webhook and the OAuth token request alike, and sends a URL whose host is in ``NO_PROXY`` directly. A ``NO_PROXY`` entry matches any host that ends with it, so ``example.internal`` covers ``idp.example.internal``.

``splunk-launch.conf`` sets these for every process Splunk starts, so other apps' scripts that read them go through the proxy too. Splunk Cloud doesn't let you edit ``splunk-launch.conf``.
