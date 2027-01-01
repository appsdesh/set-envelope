---
title: SET Envelope
abbrev: SET Envelope
category: std
docname: draft-deshpande-secevent-set-envelope-latest
submissiontype: IETF
v: 3
area: "Security"
author:
- fullname: Apoorva Deshpande
  organization: Okta
  email: apoorva.deshpande@okta.com
normative:
  RFC2119: null
  RFC8174: null
  RFC6838: null
  RFC7515: null
  RFC7519: null
  RFC8259: null
  RFC8417: null
  RFC8725: null
  RFC8935: null
  RFC8936: null
  RFC9110: null
  RFC9325: null
  RFC9457: null
  MULTI:
    title: Push-Based Delivery For Multiple Security Event Tokens (SET) Using HTTP,
      revision 05
    target: https://datatracker.ietf.org/doc/html/draft-deshpande-secevent-http-multi-set-push-05
    author:
    - org: A. Deshpande and A. Parecki
informative:
  FIPS204:
    title: Module-Lattice-Based Digital Signature Standard
    target: https://doi.org/10.6028/NIST.FIPS.204
    author:
    - org: NIST
  CAEP:
    title: OpenID Continuous Access Evaluation Profile 1.0
    target: https://openid.net/specs/openid-caep-1_0.html
    author:
    - org: OpenID Foundation
  SSF:
    title: OpenID Shared Signals Framework 1.0
    target: https://openid.net/specs/openid-sharedsignals-framework-1_0.html
    author:
    - org: OpenID Foundation
...

--- abstract

This document defines the Security Event Token Envelope (SET Envelope), a signed envelope for delivering independent security events, including events about different subjects, under one issuer signature. It profiles the event claims of RFC 8417 and extends the multiple-SET push protocol with an alternative representation. The same envelope can be returned by a polling endpoint. Each record retains a stable identifier for acknowledgement, error reporting and retransmission. Signature verification applies to the complete envelope. Acceptance applies to individual records.

--- middle

# Introduction

A single administrative action may revoke thousands of sessions. A Transmitter can put independently signed Security Event Tokens (SETs) in one HTTP request using {{MULTI}}. This saves HTTP exchanges but still requires one signature per SET. When signatures account for most of the transmitted bytes, grouping the requests alone provides limited relief.

Migration to post-quantum signatures makes compact delivery particularly important. For example, an ML-DSA-44 signature occupies 2,420 octets {{FIPS204}}. Its unpadded base64url representation occupies 3,227 octets in a compact JWS. For a burst of 1,000 revocations, individually signed SETs devote 3,227,000 octets to signatures alone. One SET Envelope carrying those records uses 3,227 signature octets, saving approximately 3.22 MB before transport compression. These figures describe signature fields only. Actual message sizes depend on the event data, headers and framing.

Smaller messages can help Transmitters stay within Recipient byte limits during bursts. Each envelope also requires only one signature generation and verification. The format is independent of the signature algorithm. This example neither mandates ML-DSA nor assumes a particular processing speed.

For N records and an encoded signature of S bytes, one envelope removes (N − 1) × S signature bytes before accounting for changes in headers, claims and framing.

This benefit comes at a cost. A Recipient cannot show a third party proof of one record without disclosing the signed envelope. Deployments that need independent verification should retain the individually signed mode.

## Relationship to existing specifications

{{RFC8417}} Sections 2 and 2.2 describe a SET about one logical event. Multiple event identifiers can describe related aspects of that event. Independent events cannot share that claim, even if they concern the same subject. {{RFC8417}} also uses “envelope” for the top-level claims of a SET. This document uses **SET Envelope** for a signed JWT containing shared claims and an array of event records.

The record model profiles {{RFC8417}} claims. Neither the enclosing JWS nor an extracted record is a standalone {{RFC8417}} SET. A record has no independent JOSE header or signature. The shared claims apply to every record. The outer JWT uses a distinct type. This specification does not update {{RFC8417}} or change the behavior of existing {{RFC8935}}, {{RFC8936}} or {{MULTI}} endpoints.

## Conventions

BCP 14 ({{RFC2119}} and {{RFC8174}}) applies to uppercase requirement words only. Issuer, Transmitter and Recipient have the meanings in {{RFC8417}} and {{RFC8935}}. A Receiver in {{SSF}} is a Recipient. A feed is one prearranged delivery relationship. A delivery unit is an individual SET in ordinary mode or a record in envelope mode.

# Establishing a delivery relationship

Peers MUST agree on the endpoint, direction, representation, authenticated peer identities, authorized issuer, audience, feed identifier, event profiles, signing policy, time tolerances and retry horizon before delivery. Discovery is outside scope. Each endpoint and credential combination MUST select exactly one feed and representation. A Recipient MAY support both representations on separately configured endpoints.

* Ordinary mode uses the `sets` map from {{MULTI}} or {{RFC8936}}. Each value is a complete serialized SET.
* Envelope mode uses the `batch` member defined below. Support for ordinary multi-SET push or polling does not imply support for envelope mode.

Peers MUST reject a mixed representation. They MUST NOT infer support from a successful HTTP status, silently downgrade, or send an envelope to an existing single-SET endpoint. Profiles requiring a signature on each SET MUST explicitly permit this alternative before it can be used.

# SET Envelope

## Protected header and claims

The media type of a signed SET Envelope is `application/set-envelope+jwt`. This profile uses the existing JOSE `typ` protected header parameter ({{RFC7515}} Section 4.1.9) with the application prefix omitted. The Recipient MUST require the exact value `set-envelope+jwt` in the protected header and reject absent or different values, including `secevent+jwt`, before accepting any record. A payload member cannot satisfy this check. The media type identifies the compact token inside the transport's `batch` member. The HTTP wrapper media types in Sections 5 and 6 remain unchanged.

The Issuer MUST produce one compact JWS ({{RFC7515}}) over the UTF-8 encoding of the JSON object defined below. The protected header MUST contain `typ` equal to `set-envelope+jwt`, an agreed asymmetric signature `alg` and a `kid` identifying an issuer key. Unsecured JWTs, MACs, detached payloads and unencoded payloads are prohibited. The Issuer MUST be authorized to assert every record. A forwarding Transmitter cannot replace an original issuer's signature while preserving that issuer's provenance.

The payload MUST be one JSON object. It MUST contain `iss` and `aud` (each a nonempty string), `iat` (the NumericDate of envelope issuance) and `records` (a nonempty array of event records). It MAY contain `count`. No other outer members are permitted, including `jti`. Object member names MUST be unique. Member order is immaterial. Record order implies no processing order.

If present, `count` MUST be a positive JSON integer equal to the number of elements in `records`. Each record counts once, regardless of the number of event URIs it contains. A Recipient MUST reject the entire envelope before acknowledging any record if the count is invalid or inconsistent. Recipients MUST enforce limits on the actual array length and body size independently of `count`. Empty exchanges use the transport's null batch. When regrouping records, recompute `count` or omit it.

## Event records and identifiers

Each record MUST contain a nonempty case-sensitive string `jti` and a nonempty `events` object. A record MUST NOT repeat `iss`, `aud` or `iat`, even with matching values. The Recipient uses the verified shared claims together with each record for validation. Each event URI maps to an object. Independent events MUST occupy separate records, even when their subjects or event types match. Records MAY carry `toe`, `txn` and claims allowed by the applicable profile. For Section 8 each record MUST include its own `sub_id`. The envelope-specific members `records` and `count` MUST NOT appear inside a record.

The Issuer MUST allocate a unique `jti` per event record within the feed. The Transmitter MUST preserve that identifier and the complete record on retransmission, including when reordering, regrouping or re-signing. No prefix or batch-derived identifier is required. A corrected event after a terminal rejection MUST receive a fresh identifier.

The Recipient MUST key replay state by configured issuer, authenticated feed context and record `jti`. Feed context comes from the delivery relationship, never from a new claim. Deployments MUST bind distinct replay domains to distinct signed audiences or issuer keys. Delivery paths for the same feed MUST share replay state. Only record identifiers may appear in `ack` or as keys in `setErrs`. Neither an HTTP request identifier nor a signature identifies an event.

## CAEP example

The following envelope carries Session Revoked and Token Claims Change from {{CAEP}} Sections 3.1 and 3.2. The first event revokes session A. The second reports a new role for a different subject, a JWT identified by its issuer and token ID. The examples use CAEP's `event_timestamp` for occurrence time and omit the optional `toe`. The outer `iat` dates the envelope. The event definitions come from CAEP 1.0. This document proposes the batch format.

~~~json
{"typ":"set-envelope+jwt","alg":"ES256","kid":"k1"}
~~~

~~~json
{
  "iss": "https://issuer.example",
  "aud": "https://receiver.example",
  "iat": 1798632003,
  "count": 2,
  "records": [
    {
      "jti": "e-1",
      "sub_id": {
        "format": "opaque",
        "id": "session-A"
      },
      "events": {
        "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
          "event_timestamp": 1798632000
        }
      }
    },
    {
      "jti": "e-2",
      "sub_id": {
        "format": "jwt_id",
        "iss": "https://issuer.example",
        "jti": "token-B"
      },
      "events": {
        "https://schemas.openid.net/secevent/caep/event-type/token-claims-change": {
          "event_timestamp": 1798632001,
          "claims": {
            "role": "viewer"
          }
        }
      }
    }
  ]
}
~~~

The Recipient acknowledges `e-1` and `e-2`. The nested `sub_id.jti` identifies the affected token and MUST NOT be used for acknowledgement or event deduplication. The restriction on repeated shared claims applies only to direct members of a record.

# Validation and disposition

1. Authenticate the HTTP peer and authorize the feed. Bound the body before parsing. Reject malformed framing, duplicate JSON names and unsupported representations.
2. For a nonempty batch, enforce the expected type and algorithm using local policy. Verify the signature over the original encoded input using a trusted key for the configured issuer. Validate the envelope, record array, optional count and limits per Section 3.1. Verify the shared issuer and audience against the authenticated delivery context and enforce the envelope age and future clock skew limits before trusting any ID.
3. Before accepting any record, ensure every record in `records` is an object with a usable, distinct record ID and no repeated shared claims. Reject the entire envelope for a failure through this step. Never acknowledge IDs obtained from an unverified payload.
4. Validate each remaining record independently against Section 3.2 and its authorized event profile, including subject, timing and event payload. Apply {{RFC8935}} Section 2 validation to the record claims with the verified batch signature supplying issuer authentication. An invalid event payload affects only that record. A valid record MUST NOT be rejected solely because another record fails this step.
5. Durably accept a valid unit before reporting success. Persist each terminal outcome with the issuer, feed and unit ID. A duplicate with the same content MUST return its previous outcome without repeating application processing. Conflicting content under an existing ID MUST NOT replace the original. Reject the conflicting delivery, log the conflict and reconcile out of band. Implementations MUST check for known conflicts before committing any new outcome in that delivery.

An acknowledgement covers validation and custody. Subsequent business decisions, such as whether a session existed, MUST NOT be reported as delivery errors. Recipients SHOULD report outcomes promptly. A temporarily unavailable Recipient can defer an outcome while it retains the pending unit.

# Multiple-event push

## Request

A push Recipient MUST provide a dedicated HTTPS POST endpoint. As in {{MULTI}}, a Transmitter MUST send `Content-Type: application/secevents+json` and `Accept: application/json`. It MAY send `Accept-Language`. This use of the proposed {{MULTI}} media type requires explicit agreement on the extension. HTTP examples omit framing and credentials. Angle-bracket strings stand for complete compact tokens.

~~~http
POST /push/batch HTTP/1.1
Host: receiver.example
Content-Type: application/secevents+json
Accept: application/json
Accept-Language: en

{"batch":"<compact JWS for the example envelope>"}
~~~

Ordinary mode requires a `sets` object mapping each SET's exact `jti` to its serialized value. Validate each map key against the corresponding SET. Envelope mode requires exactly one `batch` member containing one compact JWS string or JSON null. This limits each nonempty envelope request to one signature.

~~~json
{"sets":{"s1":"<SET s1>","s2":"<SET s2>"}}
~~~

For an empty exchange send `{"sets":{}}` in ordinary mode or `{"batch":null}` in envelope mode. While outcomes remain pending the Transmitter SHOULD periodically send empty exchanges during idle periods. Empty exchanges require the same HTTP authentication and authorization. They carry no event and need no issuer signature.

## Accepted request

The Recipient MUST return HTTP 202 with `Content-Type: application/json` for an accepted request, including an empty exchange. The required `ack` array contains successful unit IDs and MAY be empty. Optional `setErrs` maps rejected unit IDs to objects containing required string `err` and optional string `description`. An ID MUST occur at most once across both collections. Only record IDs are used in envelope mode. A 202 alone settles no unit.

~~~http
HTTP/1.1 202 Accepted
Content-Type: application/json

{"ack":["e-1"]}
~~~

A later empty exchange can return the following result if e-2 was also accepted after validation.

~~~json
{"ack":["e-2"]}
~~~

Alternatively, if the second record lacked a required subject, the response could be as follows.

~~~http
HTTP/1.1 202 Accepted
Content-Type: application/json
Content-Language: en

{"ack":["e-1"],"setErrs":{"e-2":{
  "err":"invalid_request","description":"Missing subject"
}}}
~~~

Results MAY refer to earlier requests on the same authenticated feed. The Transmitter MUST ignore unknown IDs and MUST NOT settle pending units using a malformed or contradictory response. Use applicable {{RFC8935}} Section 2.4 codes. Authentication and access failures apply to the exchange and MUST NOT appear in `setErrs`.

If descriptions are supplied, the response MUST identify their language with Content-Language. Honor Accept-Language when supported and otherwise use English. Avoid subject identifiers and implementation details.

## Rejected request

For whole-request failure, return an appropriate HTTP error and no unit dispositions. The Recipient SHOULD provide {{RFC9457}} problem details using `application/problem+json`. The optional `err` extension carries a short code. Use 400 for malformed requests or invalid envelopes, 401 with an applicable challenge for failed authentication, 403 for denied access, 413 for capacity violations and 415 for unsupported media. Applicable codes include `invalid_request`, `authentication_failed`, `access_denied` and `too_many_sets`. Use 429 or 503 for temporary overload and honor Retry-After when present.

~~~http
HTTP/1.1 413 Content Too Large
Content-Type: application/problem+json

{"title":"Record limit exceeded","status":413,
 "err":"too_many_sets"}
~~~

# Poll delivery

The Recipient POSTs JSON over HTTPS to the configured polling endpoint with Content-Type and Accept set to application/json. Ordinary mode follows {{RFC8936}} unchanged. Envelope mode uses its request parameters with the following explicit changes. All outcome IDs refer to records. The Transmitter MUST authenticate and authorize the Recipient before applying any outcomes. Invalid request framing or contradictory outcomes invalidate the request before any state change.

~~~json
{"maxEvents":2,"returnImmediately":true}
~~~

A successful poll returns HTTP 200 with an application/json body. The required `batch` replaces `sets`. The optional boolean `moreAvailable` defaults to false and indicates further outstanding units available beyond this response.

~~~json
{"batch":"<compact JWS for the example envelope>","moreAvailable":true}
~~~

The Recipient reports outcomes in subsequent polls using the same `ack` and `setErrs` semantics as push. Both members are optional here. The following acknowledgement-only request settles one record and leaves the other pending.

~~~json
{"ack":["e-1"],"maxEvents":0}
~~~

~~~json
{"batch":null,"moreAvailable":true}
~~~

A nonnegative integer `maxEvents` bounds the number of records returned, including retries. Omission imposes no additional limit beyond configured capacity. Zero MUST cause an immediate empty response after processing outcomes. A true `returnImmediately` requests short polling. Otherwise the server MAY wait up to the agreed long-poll timeout. On timeout without events it returns a null batch. A server MUST NOT delay an acknowledgement-only response waiting for new events.

If the returned envelope fails whole-envelope validation, the Recipient MUST discard it and MUST NOT send record dispositions for it. Previously submitted outcomes may already have been applied. Repeat them safely if uncertain. The Transmitter retains unresolved units under Section 7. Repeated failures SHOULD trigger a pause and operator notification. There is no negative acknowledgement for the entire envelope in this version. Poll request failures follow {{RFC8936}}. A server unable to fit even one eligible record SHOULD report a configuration failure using 409 problem details and alert the operator, avoiding an endless empty poll.

# Reliability, flow control and retention

The Transmitter MUST track outstanding units separately for each Recipient and feed. The following rules apply to push and to selection for subsequent polls.

* **Pending.** Omission from both outcome collections leaves the unit pending. After a reasonable response interval the Transmitter SHOULD retry. It MUST continue delivery attempts until a terminal outcome or the agreed attempt or retention limit. For polling, delivery opportunities depend on the Recipient polling again.
* **Accepted.** On `ack`, the Recipient assumes responsibility for any required retention. The Transmitter may release the unit.
* **Rejected.** A `setErrs` entry ends delivery for that ID. A corrected reissue MUST use a fresh unit ID. No terminal ID may be sent again intentionally. Late duplicate outcomes are harmless.
* **Exhausted.** On reaching a configured attempt, age or storage ceiling the Transmitter MAY discard unresolved units. It SHOULD record the loss and notify the operator. This protocol does not guarantee exactly-once processing.

For a lost response, retry unchanged units with the same IDs. A Transmitter MAY replay an identical still-valid envelope if all its records remain pending. Otherwise it MUST sign a fresh envelope containing only pending records. An unchanged compact JWS retains its original `iat`. A newly issued envelope MUST use its own issuance time and preserve the original issuer, audience and all inner fields, including `jti` and any `toe`. Regrouping MUST NOT restart the retry horizon. For example, after e-1 succeeds and e-2 remains pending, the next envelope can contain only e-2. If e-2 instead received a terminal error, a correction could use e-3. Recipients MUST retain deduplication state across regrouping for at least the retry horizon plus permitted clock skew and maximum accepted envelope age.

Peers SHOULD agree offline on maximum attempts, retry intervals, count, bytes, queue lifetime and delay before flushing. Transmitters SHOULD disclose local ceilings. Recipients SHOULD document limits on both delivery units and total body octets. The Transmitter MUST obey communicated limits in both directions. Count the complete UTF-8 JSON body before content coding, including the serialized token and framing within JSON. This version disallows HTTP content coding. A poll response is subject to the Recipient's configured byte ceiling even if maxEvents would allow more.

After 413, reduce the batch and sign each new grouping. If one unit alone exceeds capacity, isolate it and report the configuration problem. Never truncate an event. Back off with jitter after transient failures. Correct authorization or structural errors before retrying. Do not allow one failing unit to indefinitely obstruct unrelated delivery.

Flush when the next unit would exceed capacity, the count threshold is reached, or the oldest unit reaches its latency budget, whichever occurs first. Transmitters MUST NOT delay urgent signals to fill a batch. A high-priority revocation can be sent alone.

# Application to Shared Signals

An SSF binding would associate the authenticated delivery context with the stream identifier and validate the configured issuer and audience. Each record carries the primary subject at the top level of the record claims using `sub_id`. Apply event selection, subject filtering and authorization independently before grouping records. A complex identifier still describes the subject of its own record. No correlation between records is implied.

An SSF deployment MUST explicitly agree to this binding and any changes to profile signature requirements. Existing delivery method identifiers alone do not convey consent. Until a binding defines verification behavior, peers SHOULD keep stream verification on an agreed conventional path. This document defines no SSF metadata or discovery extensions.

# Security considerations

Use HTTPS with current TLS practices ({{RFC9325}}). The client MUST validate the intended server identity and certificate before disclosing events, credentials or outcomes. Both endpoints MUST authenticate and authorize their peer, including for empty exchanges. Mechanisms such as mutual TLS or scoped access tokens are deployment choices. A JWS does not authenticate the party sending acknowledgements.

Follow {{RFC8725}}. Use mutually exclusive validation rules for envelopes, individual SETs, access tokens and identity tokens. Reject unexpected types, algorithms, keys and unsupported critical headers. Never fetch keys from token-selected locations. Bound key lookups, signatures per interval, nesting, field lengths, decoded size and queue depth. Maintain verification keys through the agreed delivery window subject to revocation policy.

A valid signature covers the entire original JWS payload. Reordering, splitting or editing records requires a new signature from an authorized issuer. A Recipient MUST NOT treat a detached record as independently signed. On replay, verify the envelope and return stored dispositions without repeating side effects. The outer `iat` dates the envelope only. It MUST NOT be used as the event occurrence time or included in replay keys or record content comparisons. If occurrence time is needed, use the inner `toe` or the event profile’s timestamp. Without either, event age cannot be inferred from a fresh signature. Atomically reserve each unseen ID before processing. Concurrent retries MUST wait for the stored outcome or remain pending.

# Privacy considerations

A batch reveals co-occurrence and may expose unrelated subjects during logging, forwarding, audit or deletion. Group only records with compatible access controls, retention and disclosure policies. Do not cross tenants or audiences. Minimize retention of complete batches and restrict access to replay caches. Where separate audit or deletion obligations conflict, use individually signed SETs. Signatures provide no confidentiality. Avoid raw payloads in logs and diagnostic responses.

# IANA considerations

## SET Envelope media type

IANA is requested to register the following entry in the Media Types registry under application, following {{RFC6838}} Section 5.6. This template describes the intended permanent registration. A provisional request under Section 5.2.1 is a separate step during development.

| Field | Value |
|---|---|
| Type name | application |
| Subtype name | set-envelope+jwt |
| Required parameters | None |
| Optional parameters | None |
| Encoding considerations | Binary. A compact JWS can exceed 998 octets on a single line. |
| Security considerations | Sections 4 and 9, including type separation and replay protection |
| Interoperability considerations | Section 2. Both parties must explicitly select envelope mode. |
| Published specification | This document, Section 3 |
| Applications that use this media type | Security event issuers, transmitters and recipients using push or poll delivery |
| Fragment identifier considerations | None |
| Additional information | No deprecated aliases, magic numbers, filename extensions or Macintosh file type codes |
| Person and email address for further information | Apoorva Deshpande, apoorva.deshpande@okta.com |
| Intended usage | COMMON |
| Restrictions on usage | None |
| Author | Apoorva Deshpande |
| Change controller | IETF upon publication on the IETF stream |
| Provisional registration | No (permanent template) |

## Other registries

This document reuses the JOSE header parameter `typ` and the structured syntax suffix `+jwt`. No new JOSE header parameter or suffix is requested. The envelope claims `records` and `count` remain provisional pending separate review. The push wrapper media type is defined by {{MULTI}}.

--- back

# Questions for working group review

1. Should the envelope be standardized independently of its two delivery bindings so that {{MULTI}} can advance on its own?
2. Can all deployments provide distinct audiences or verification keys for separate replay domains?
3. Should a polling response include an opaque transport receipt outside the signed token to report an unverifiable batch without trusting any JWT claims?
4. Should count and byte limits be advertised through SSF stream configuration? Which limits are directional?
5. Is independent evidence for one record a requirement? If so, is retaining ordinary mode sufficient?

# Acknowledgements

The transport design builds on work with Aaron Parecki. Thomas Darimont suggested amortizing signature overhead in the Shared Signals discussion. TomSatoGH highlighted the need to preserve individual outcomes and the trade-off for independent proof.

Discussion originated in [Shared Signals issue 373](https://github.com/openid/sharedsignals/issues/373).
