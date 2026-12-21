[better_webhook]

param.user_agent = <string>
* Configure value of the User-Agent header sent to the webhook receiver.

param.url = <string>
* Specified URL to send JSON payload via HTTP POST (ex., https://your.server.com/api/v1/webhook).

param.body_format = <string>
* Format of JSON POST body. For a POST body identical to the stock Splunk Webhook action, leave this at the default value.

param.flatten_mv = <boolean>
* Whether $$full_result$$ and every row of $$all_results$$ send each
  multivalue field as one string, its
  values joined with ", ", instead of a JSON list. For receivers that reject a
  list, such as a Jira Service Management description field.
* A field with a single value in a list is joined too.
* Only $$full_result$$ and $$all_results$$ change. Splunk's own $result.<field>$ tokens are
  filled in before the alert action runs.
* Read as a Splunk boolean: 1, true, t, yes, y or on (any case) is on; any
  other value is off.
* Defaults to empty (off).

param.all_results_max_rows = <integer>
* The most result rows $$all_results$$ sends. A search that returns more fails
  the alert and sends nothing; the webhook never gets part of a result set.
* Splunk doesn't limit the rows an alert action gets, so this does.
* Read only when the body format uses $$all_results$$.
* Must be a whole number of at least 1; any other value fails the alert.
* Defaults to empty, which means 1000.

param.credential = <string>
* The saved credential to use.

param.credential_2 = <string>
* An optional second saved credential, for receivers that need two, such as
  an OAuth bearer token plus an API key in a custom header.
* It must not set a header the first credential, a header row or the URL's
  user info sets, and must not be the first credential again. Such an alert
  fails without sending anything.
* The Accept and Content-Type an OAuth credential sends are defaults the other
  credential or a header row may replace.
* Defaults to empty (none).

param.body_failure_regex = <string>
* Optional regular expression matched against the response body of a 2xx
  response. A match is treated as a failed delivery.
* Use this for receivers that report errors in the response body of an
  otherwise successful HTTP response, e.g. "ok":\s*false for the Slack Web
  API or "status":\s*"error".
* An invalid pattern is logged and ignored; it never fails a delivery.
* Defaults to empty (disabled).

param.header_1_name = <string>
param.header_1_value = <string>
param.header_2_name = <string>
param.header_2_value = <string>
param.header_3_name = <string>
param.header_3_value = <string>
* Optional headers sent with every webhook: a name and a value each.
* A row with an empty name is skipped; a value with no name fails the alert,
  and so does a name that isn't a valid header name, or a name used by two
  rows.
* A value may use Splunk tokens. Once they're filled in, a line break at
  either end of a value is trimmed away; a line break or another character a
  header can't carry left inside it fails the alert without sending anything.
* A row may replace the automatic Content-Type and User-Agent headers, and the
  Accept and Content-Type an OAuth credential sends, but not a header a
  credential sets otherwise, or the Authorization from a URL's user info.
* A row can't set Content-Length, Transfer-Encoding or Connection: requests
  sets those itself, and such a row fails the alert.
* Stored in plain text with the alert. Put a secret in a credential instead.
* Defaults to empty (no header).
