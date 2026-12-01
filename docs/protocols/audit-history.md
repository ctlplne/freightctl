# Operator audit history

`event-metadata-history-v1` searches immutable recorded actions in the current
tenant/partner scope. The existing root `audit_read` permission is required,
including before returning results. This is privileged operator audit access;
ordinary read/receive permission grants none of it.

`POST /v1/tenants/{tenant}/partners/{partner}/audit/history/search` uses ordinary
authentication and strict8KiB JSON. Required `limit` is1–100. Optional exact
`actor_id`, `resource_id`, up to16 literal `kinds`, and UTC `from`/`until` filter
the search. Instants have at most six fractional digits; the time interval is
inclusive at `from`, exclusive at `until`. No raw payload, content, path, credential,
request key, arbitrary SQL or authority option is accepted.

Results contain event ID,actor ID,kind,resource ID and recorded UTC time only.
They show what the service recorded; they do not prove bytes, receiver persistence
or business processing. The existing signed snapshot export remains separate.

`next` is a bounded opaque keyset pointer ordered by recorded time then event ID.
It binds normalized filters and the authenticated tenant/partner/actor,authority
revision and root digest. It is not a capability or a durable notification cursor.
Every page reauthenticates. Pages are independent observations, not one fixed
snapshot; refresh starts again. Recorded time is not a promise of causal order or
a monotonic clock. Full repeatable evidence uses the existing snapshot export.

`freightctl audit-history -request-file <protected-json>` uses ordinary protected
credential/database references and the same service. The browser's Audit history
workspace is visible only under explicit root `audit_read`; administrator,read,
receive or write permission alone does not imply it. Search is explicit,with
actor,event-type,resource and UTC range fields plus next-page navigation.

The browser pins copied normalized filters,checks scope/reader/filter/time/order
and exact last-row cursor bindings,and rejects raw payload or unknown stronger
outcome fields. It verifies the same canonical cursor format as Go using a shared
fixture. Current actor,authority,root,permissions and session are checked before,
inside and after the request. Context change hides stale rows and aborts reads.

The native operator profile adds three search states to the existing28-state
artifact/copy journey:actor/event search,next page and exact file lookup. A
separately granted audit reader must see the two original sender acceptances and
the exact original file/event binding. Ordinary recipients have no history
control. All31 accessibility states and actual PG/Chrome outcomes remain owed.

Use actual PostgreSQL and served public-interface proofs for native claims.
Parsing,source presence and compilation do not qualify operator outcomes.

## Activity counts

`POST /v1/tenants/{tenant}/partners/{partner}/audit/activity/report` and
`freightctl audit-report --request-file <protected-json>` use the same root
`audit_read` grant as history. The request names one to sixteen event `kinds`,
required UTC `from` and `until`, and optional exact `actor_id` and
`resource_id`. The interval includes `from` and excludes `until`; its maximum
width is 31 days. The JSON control is at most 8 KiB. For example:

```json
{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["FileAccepted","DeliveryTransitioned"]}
```

PostgreSQL counts the selected immutable event rows in one statement under
tenant and partner row security. Every requested kind appears in sorted order,
including a zero count when none matched. `total` is the sum of those counts;
it is a count of recorded actions, not transferred files or receiver business
outcomes. The response names the scope, reader, exact time range, source table,
observation time and `single-statement-snapshot`. It omits event payloads.
`audit-history` with the same filters can independently recount individual
event IDs. A later request is a new observation and can differ when new events
are committed; use the signed snapshot export when a fixed evidence set is
required. The browser Audit history workspace also offers this report under
the same root permission and session checks. Enter comma-separated event
types, a UTC range and optional exact IDs; its table keeps zero-count kinds
visible. The report's actor and resource fields have distinct labels from the
history search controls. The native artifact-exchange browser journey now
requires the report to recount two recorded acceptances and one exact file
through real PostgreSQL and HTTPS; its source replay is still due. Saved
definitions, scheduled exports, signed fixed snapshots and complete J12
qualification remain open.
