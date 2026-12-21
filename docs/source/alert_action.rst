.. _alert_action:

Alert Action
=============

The "Better Webhook" alert action has these parameters: the URL that the
webhook will POST to, an optional credential (see :doc:`credentials`), an
optional second credential, the POST body format, whether to flatten multivalue
fields, the most rows ``$$all_results$$`` sends, an optional failure pattern,
and up to three headers of its own.

Body Format
------------

First of all, if you just need your POST body to look identical to Splunk's stock
webhook alert action, just leave this at the default, which should look like this...

.. code-block::  

   {
      "sid": $$sid$$,
      "search_name": $$search_name$$,
      "app": $$app$$,
      "owner": $$owner$$,
      "results_link": $$results_link$$,
      "result": $$full_result$$
   }      

However, you may want or need to change the format here. For example, if your receiver
expected the Splunk results to be the entirety of the POST request, you could do this
instead:

.. code-block:: 


   $$full_result$$


If your webhook receiver expected the Splunk results to be in a property called
"details", with the webhook name in a property called "title", you could do this:

.. code-block:: 

   {
      "title": $$search_name$$,
      "details": $$full_result$$
   }

If you need to send an empty POST body (useful for simple notification webhooks that
don't require data), you can use the special ``$$none$$`` token (this cannot be combined with other tokens):

.. code-block:: 

   $$none$$

Available Tokens
-----------------

The following tokens are available for use in the POST body format:

* ``$$sid$$`` - The search ID
* ``$$search_name$$`` - The name of the search
* ``$$app$$`` - The app name
* ``$$owner$$`` - The owner of the search
* ``$$results_link$$`` - A link to the search results
* ``$$full_result$$`` - The first result row, as a JSON object (see below)
* ``$$all_results$$`` - Every result row, as a JSON array of objects, up to the alert's Max rows (see below)
* ``$$none$$`` - Special token that sends an empty POST body with no automatic Content-Type header, so the request carries one only if a header row or a credential sets it. With any other body, the automatic ``application/json`` replaces a credential's Content-Type, and a header row can still replace the automatic one.

Only the First Result Row
--------------------------

``$$full_result$$`` holds one row: the first result of the search, the same row
Splunk's stock webhook alert action sends. The other rows aren't sent. To send
every row, use ``$$all_results$$``.

All Result Rows
----------------

Since version 2.1.0, ``$$all_results$$`` sends every row of the search's
results as a JSON array, one object per row, in the order the search returned
them. Each object has the same fields, multivalue fields included, as
``$$full_result$$`` has for the first row:

.. code-block::

   {
      "search_name": $$search_name$$,
      "results": $$all_results$$
   }

A search with no results sends ``[]``. When the alert triggers once per result,
each run sends an array of one row.

Splunk itself doesn't limit how many rows an alert action gets, so the alert's
**Max rows** setting does. It's 1000 when left empty. A search that returns more
rows than that sends nothing and fails the alert, with "The search returned
more than 1000 rows" in the log: the receiver never gets part of a result set.
Raise Max rows, or narrow the search.

Every row goes into one POST body, and some receivers limit its size. Each row
carries every field the search returned, as ``""`` where that row has no value,
so raw events add up fast: 800 events from ``index=_internal`` came to 11 MB.
End the search with ``| table`` and the fields the receiver needs, for example
``| table _time host status``. ``| fields`` isn't enough on its own: it keeps
``_raw`` unless you also add ``| fields - _raw``.

In SPL, the parameter is ``param.all_results_max_rows``; a value that isn't a whole
number of at least 1 fails the alert.

The results file is read only when the body format uses ``$$all_results$$``, so
an alert that doesn't use it sends what it sent before.

Flatten Multivalue Fields
--------------------------

``$$full_result$$`` and ``$$all_results$$`` send a multivalue field as a JSON list, like
``"f": ["a", "b"]``. Some receivers reject a list, such as a Jira Service
Management description field. Tick **Flatten multivalue fields** and each list
is sent as one string instead, its values joined with ``", "``: ``"f": "a, b"``.
A field whose single value Splunk sends as a list is joined too.

It's off by default, so an existing alert sends what it sent before. It changes
only ``$$full_result$$`` and every row of ``$$all_results$$``: Splunk's own ``$result.<field>$`` tokens are filled in
before the alert action runs. In SPL, the parameter is ``param.flatten_mv``,
read as a Splunk boolean: ``1``, ``true``, ``t``, ``yes``, ``y`` or ``on`` turns
it on, and any other value leaves it off.

On a version without the setting, join the field in the search instead:
``| eval f=mvjoin(f, ", ")``.

Failure Pattern
----------------

Some receivers answer with HTTP 200 even when they rejected the message, and put
the error in the response body instead, like the Slack Web API's ``"ok": false``.
Set **Failure Pattern** to a regular expression, and a 2xx response whose body
matches it is logged as a failed delivery. For example:

* ``"ok":\s*false`` for the Slack Web API
* ``"status":\s*"error"`` for receivers that report a status field

The pattern is checked only on 2xx responses; any other status already fails the
delivery. Leave it empty to turn the check off. An invalid pattern is logged and
ignored, so it never fails a delivery on its own. In SPL, the parameter is
``param.body_failure_regex``.

Headers
--------

An alert can send up to three headers of its own, in the **Header 1** to
**Header 3** rows: a name and a value each. For example, to tell the receiver
which host raised the alert, set a row's name to ``X-Alert-Host`` and its
value to ``$result.host$``.

Values can use Splunk tokens. Splunk fills them in before the alert action
runs, so a value can hold anything a search result holds. A line break at
either end of a value is trimmed away. A line break or another character a
header can't carry left inside it, such as an ASCII control character other
than tab, or a character outside Latin-1, fails the alert without sending
anything, since a line break would let the search result add a header of its
own.

A row may replace the two headers the alert action sets itself:
``Content-Type`` (``application/json`` whenever there's a body) and
``User-Agent``. It may also replace the ``Accept`` and ``Content-Type`` an
OAuth credential sends, both ``application/json``. It may not set any other
header a credential sets, such as ``Authorization`` with an OAuth credential, or
``Authorization`` when the URL holds a user name and password, nor a header
another row sets, either. Such an alert fails without sending anything, and
the log names the header and both sources.

A row can't set ``Content-Length``, ``Transfer-Encoding`` or ``Connection``,
which requests sets itself: such an alert fails without sending anything.

Header values are saved with the alert in plain text, like the URL. Put a
secret, such as an API key, in a credential instead.

In SPL, the parameters are ``param.header_1_name`` and
``param.header_1_value``, through ``param.header_3_name`` and
``param.header_3_value``.

Using sendalert in SPL
-----------------------

The alert action can be triggered directly from SPL using the ``| sendalert`` command:

.. code-block::

   index=my_index
   | sendalert better_webhook
       param.url="https://hooks.example.com/webhook"
       param.credential="my_credential_name"
       param.credential_2="my_api_key"
       param.header_1_name="X-Source"
       param.header_1_value="splunk"
       param.body_format="$$none$$"

Pass ``param.credential`` and ``param.credential_2`` as the credential **name** as it appears
on the credentials page — not the full internal storage key. ``param.body_format`` accepts the
same tokens listed above and behaves identically to the GUI field.

Adaptive response (Enterprise Security)
----------------------------------------
At the time of writing, this app doesn't completely work with Enterprise Security
"adaptive response" actions. You will be able to add the Better Webhook action and set
a URL as well as a format template, but auth will not save. A workaround for this is to,
after adding the adaptive response action, navigate to the search in the 
"Searches, Reports, and Alerts", click "Edit Alert", and add the authentication there.

A warning about tokens
-----------------------
You may notice the odd double-dollar-sign tokens in these POST bodies. These are *not*
built-in Splunk tokens and are instead implemented by the alert action themself. This
is because the default alert action tokens can potentially be non-JSON and thus 
inadvertently make the entire payload invalid JSON. For example, if you tried to use
:code:`$name$` to send the search name in your webhook, a search with a :code:`"` in its name
would result in invalid JSON. These "custom" tokens do not have this issue, but if you
are confident the tokens you are using will result in valid JSON, feel free to use any
alert action tokens.


.. autosummary::
   :toctree: generated

