.. _credentials:

Credentials
============


Overview
------------

If you want to pass credentials with your webhooks, you'll need to store them first
by navigating to the app's "Credentials" page. Click "New credential" to add one.
All credentials are encrypted at rest by utilizing Splunk's credential store. 

Once a credential is added, it will be available as an option when you add the
"Better Webhook" alert action to an alert.


Required Permissions
---------------------

Managing credentials requires access to Splunk's credential store. The following
Splunk capabilities are needed:

* ``list_storage_passwords`` — required to read and list credentials
* ``admin_all_objects`` — required to create, update, and delete credentials

By default, the ``admin`` role has both of these capabilities. The ``power`` role
does **not**, and cannot manage credentials without them being explicitly granted.

On **Splunk Cloud**, these capabilities are typically only available to the
``sc_admin`` role. This is a Splunk platform constraint — it is not possible to
grant these capabilities to standard users without involvement from Splunk Cloud
support. If your users need to manage credentials and do not have ``sc_admin``,
you will need to work with Splunk to create a custom role with the appropriate
capabilities.

Types of credentials
---------------------

HTTP Basic Auth
________________

Enter a username and password, and it will be properly sent with your webhooks. Simple as
that.

* **Name**: The name of the credential.
* **Username**: A username.
* **Password**: A password.

Custom HTTP Header
___________________

This allows you to set a specific HTTP header. This is useful for API key
authentication, for instance with an AWS API gateway.

* **Name**: The name of the credential.
* **Header name**: The name of the HTTP header which will be sent with each webhook.
* **Header value**: The content of the HTTP header.

HMAC Secret
_____________

This is the most secure of the three options as it allows you to authenticate the
request *and* prevent the message from being tampered in transit. However there is in
my experience a lack of consistency in how various services implement HMAC. I've tried
to handle the vast majority of use cases. If you need something different, please reach
out.

* **Name**: The name of the credential.
* **HMAC Secret**: The shared secret that the receiver also has. 
* **Hash Function**: The hash function used to calculate the HMAC signature.
* | **Digest type**: This is how the HMAC signature is encoded in the HTTP header. I usually
  | see base64 here but have seen a hex digest once. A sample base64 header would look
  | like
  | :code:`X-HMAC: KEV3NsvZzZjsJV0zNsQ97HVJbPtF6zYceUp1ZTXHPso=`
  | whereas the same signature as a hex digest would look like 
  | :code:`X-HMAC: 28457736cbd9cd98ec255d3336c43dec75496cfb45eb361c794a756535c73eca`
* **HMAC Signature Header**: The header where the HMAC signature will be sent in.
* | **HMAC Timestamp Header**: For added security, some implementations expect the
  | sender to include a second header with the current timestamp. The timestamp is
  | then appended to the body before the signature is calculate. This prevents
  | against replay attacks.
  |
  | If you don't need this functionality, leave this field blank. Otherwise, set it
  | to the name of the header the webhook receiver expects to find the timestamp.
  | If this field is blank, the timestamp won't be sent and won't be added to the
  | body as part of the signature calculation.

OAuth Client Credential
________________________

Before each webhook, the alert action fetches an access token with the OAuth 2.0
client credentials grant and sends it as ``Authorization: Bearer <token>``. The
client ID and secret go to the token URL as HTTP Basic auth.

* **Name**: The name of the credential.
* **Credential ID**: The OAuth client ID.
* **Credential secret**: The OAuth client secret.
* | **Token URL**: The token endpoint, for example
  | :code:`https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`.
  | It must be HTTPS. The client secret is sent to it, so the alert action refuses
  | an ``http://`` token URL and fails the delivery without sending anything.
* **Scope**: The scope to request, if the token endpoint needs one. Otherwise leave it blank.
* | **Extra token parameters**: Anything else the token endpoint needs, written as
  | ``name=value`` pairs joined by ``&``: for example
  | :code:`audience=https://api.example.com` for Auth0, or
  | :code:`resource=<application ID URI>` for Azure AD v1. Percent-encode an ``&``,
  | ``=``, ``+`` or ``%`` inside a value (``%26``, ``%3D``, ``%2B``, ``%25``). It can't
  | set ``grant_type``, ``scope``, ``client_id`` or ``client_secret``. One that won't
  | parse, or that sets one of those, fails the delivery without sending anything.
  | Otherwise leave it blank.

Two credentials on one alert
-----------------------------

An alert can use a second credential, picked in its **Second Credential**
dropdown, for a receiver that wants two kinds of authentication at once: for
example an OAuth bearer token plus an API key in a custom header, as some API
gateways expect.

The two must not set the same header. The exception is the ``Accept`` and
``Content-Type`` headers an OAuth credential sends: they are defaults, and the
other credential may set its own. Basic auth and OAuth both set
``Authorization``, so they can't be combined, and neither can a second
credential that sets ``Authorization`` with a URL that holds a user name and
password. An alert whose credentials clash, or that picks the same credential
twice, fails without sending anything. The log names the header and both
credentials, or the credential picked twice.

In SPL, the parameter is ``param.credential_2``.

.. autosummary::
   :toctree: generated

