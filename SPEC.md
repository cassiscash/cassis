# Cassis protocol specification

Status: draft. Sections marked TODO are not specified yet; until they
are, the code in `cassis-core` is the reference.

## 1. Parties and keys

- **Payer**: pays an invoice.
- **Router**: forwards a payment from one network to another, taking
  an incoming HTLC and funding an outgoing one.
- **Payee**: receives the payment.
- **Gateway**: optional; is paid in the payee's place and pays the
  payee with an HTLC on a network the payee named, so the payee can be
  offline.
- **Preimage servers**: optional; a group of one or more servers an
  offline payee names, which attest the payment hashes of its invoices
  and release each preimage to the gateway only once the gateway has
  locked an HTLC to the payee. To the gateway the group acts as one: it
  talks to any of its servers. See section 5.

Every party is identified by its iroh endpoint key, an Ed25519 public
key (32 bytes). All Cassis signatures are Ed25519 signatures (64 bytes)
by these keys.

A party receives and serves (`cop:` URIs included) at one stable key,
its receiver key, which its invoices name. It talks to every other party
from a key of its own for that party, the same each time, so no two
parties can link it, and no party links it to its receiver key unless it
is given an invoice. No key is ephemeral. A router holds a reservation
for the key that PREPAREd it, so a payer talks to each router from the
same key for the whole payment.

## 2. Transport

Peers talk over iroh with the ALPN `cassis-hop/13`. Each request is one
JSON message on its own stream, answered by exactly one response.

A payment over a route of `n` routers runs:

1. **PREPARE** every router concurrently. Each checks the terms and its
   liquidity, and answers with the target its incoming HTLC must be
   locked to. The payee (or its gateway) is told of the HTLC it will be
   committed and may refuse.
2. The payer funds the first HTLC, then **EXECUTE**s the routers in
   order: each verifies its incoming HTLC, funds its outgoing one and
   returns that HTLC's descriptor.
3. **COMMIT** to the payee with the last descriptor: the payee verifies
   and claims its HTLC and returns the preimage.
4. **SETTLE** fans the preimage out to the routers.

Requests between payees, gateways and preimage servers, to receive
offline, use ALPNs of their own (section 5).

**DISCARD** releases the PREPARE reservations of an aborted attempt.
EXECUTE and COMMIT may answer *pending* while their incoming HTLC
becomes final; the payer repeats the same request until it gets the
outcome.

TODO: the exact JSON shape of each request and response.

### 2.1 Fees

A route announces its fees in five tags, in msat unless noted:

- `conditional_incoming_fee`: taken in the HTLC, so only when the
  payment succeeds; by default it covers claiming the incoming HTLC;
- `conditional_relative_fee`: the same, in parts per million of the
  amount the hop forwards;
- `upfront_always_outgoing_fee`: charged from **credits** the payer
  holds with the router, keyed by the iroh key the payer PREPAREs from,
  once for every hop it EXECUTEs and funds an outgoing HTLC for,
  whatever comes of the payment; by default it covers funding the
  outgoing HTLC;
- `upfront_failure_fee`: charged like the one above, but given back
  once the hop settles; by default it covers refunding the outgoing
  HTLC, which a settled hop never does;
- `upfront_hold_fee`: charged like the ones above for the time the
  router's funds are locked, in parts per million of the amount the hop
  forwards per hour, from PREPARE to the outgoing expiry. Once the hop
  settles, the part for the time left is given back:

```
hold fee  = floor(ppm * amount msat * window secs / 3600 / 1000000)
kept      = ceil(hold fee * held secs / window secs), at most the hold fee
```

  `held secs` runs from the funding of the outgoing HTLC until the
  router learns the preimage.

The payer works out what it pays when: the upfront fees are the sum of
the last three, of which the first and the part of the third for the time
held are lost when the payment succeeds; the conditional fees are taken
in the HTLC amounts, the relative one on the amount the hop forwards. The
upfront fees are not part of the HTLC amounts.

| Network kind                      | Funding  | Refund   | Claim    |
|-----------------------------------|----------|----------|----------|
| Bitcoin                           | 250 sat  | 250 sat  | 250 sat  |
| Liquid                            | 27 sat   | 27 sat   | 27 sat   |
| Rootstock                         | 50 sat   | 50 sat   | 50 sat   |
| Citrea                            | 10 sat   | 10 sat   | 10 sat   |
| WBTC on Solana, WBTC on Starknet  | 25 sat   | 25 sat   | 0        |
| Lightning                         | 2 sat    | 0        | 0        |
| Cashu                             | 1 sat    | 0        | 0        |
| Licash                            | 1 sat    | 1 sat    | 0        |
| Fedimint, Arkade, Bark            | 0        | 0        | 0        |

The defaults are the claim cost of `from` for `conditional_incoming_fee`,
the funding and refund costs of `to` for `upfront_always_outgoing_fee`
and `upfront_failure_fee`, and 0 ppm per hour for `upfront_hold_fee`. A
hop from or to Lightning charges nothing upfront by default: its
`conditional_incoming_fee` covers the funding cost too.

The announcement's `iroh` tag names the endpoint the router answers at,
and its `iroh_proof` tag holds that endpoint's signature (3.2) over the
router's node key, in hex. Payers ignore an announcement without a valid
one: otherwise anyone could announce another router's endpoint.

A PREPARE may carry `upfront_refueling_msat` (default 0): part of its
`amount_msat` the router keeps for the payer's credits, neither
forwarded nor a fee, so that

```
amount_msat >= outgoing_amount_msat + conditional fees + upfront_refueling_msat
```

The router adds it to the credits once it learns the preimage, so only
when the payment completes.

It may also carry `upfront_pending`, what the payer is not sure the
credits reflect: `payments`, the hashes it paid to buy credits, and
`operations`, the hops it EXECUTEd; at most 256 together.

A PREPARE the router accepts answers with:

- `target`: what the incoming HTLC locks to;
- `incoming_delta_secs`: the margin the router needs as the payee of a
  credit purchase on that network, without the outgoing lag its announced
  margin includes. When missing, the default of the network's kind;
- `upfront`, an object with:
  - `always_outgoing_fee_msat`: what EXECUTE will charge whatever comes
    of the hop, at most the announced;
  - `failure_fee_msat`: what it charges on top, given back once the
    router learns the preimage, at most the announced;
  - `hold_fee_msat`: what it charges on top for the time held, at most
    the announced;
  - `credits_msat`: the payer's credits, bought less charged;
  - `credited`: which of the pending `payments` it credited;
  - `charges`: for each of the pending `operations` it EXECUTEd,
    `operation_id`, `charged_msat`, `given_back_msat` (fees given back and
    refueling credited) and `closed`, once neither changes anymore. All as
    of the same moment as `credits_msat`;
  - when the credits, less the fees the payer's other pending PREPAREs
    hold, do not cover the fees: `payment_hash` and `payment_metadata`.
    Otherwise the PREPARE holds the fees.

EXECUTE charges the three fees as it journals the hop, and fails without
forwarding when the credits do not cover them. A hop that fails before
it funds the outgoing HTLC gives them back: it was not forwarded
(`NetworkUnavailable`), its incoming HTLC did not verify in time
(`IncomingRejected`, `ExpiredWhileVerifying`), or funding the outgoing
one did not start or was refused (`InvalidOutgoingTarget`,
`JournalingFailed`, `OutgoingFundingRefused`). It keeps them once
it may have funded one (`InterruptedWhileFunding`,
`PreimageNotReceived`, `ClaimFailed`, or `Executed`), less
the failure fee and the hold fee of the time left, and plus the
refueling, once it learns the preimage.

The payer journals every purchase and EXECUTE before it sends it, and
lists it as pending until the router reports it credited or closed. It
expects no less than the credits last reported, changed by what the
router reports of each pending entry, as long as that is within what the
payer knows: a purchase the router answered is credited, a hop that funded
nothing charges nothing, and one that settled gives back what it owes
within an hour of the payment succeeding. More than that is no fault.

To buy credits the payer pays the router an invoice it builds itself:
direct, unsigned, payable at the PREPARE `target` (any network but
Lightning, whose targets are per payment) with the PREPARE
`incoming_delta_secs` as its margin, under `payment_hash`,
for the amount it chooses, with the metadata

```
bytes16 "cassis/upfront/1"
bytes32 nonce
u64     amount msat     -- appended by the payer
```

of which the router hands out the first two fields. The preimage is
`SHA-256("cassis/upfront/1" || nonce || secret)`, `secret` known to the
router only, so the router keeps no record of the hashes it hands out.
On COMMIT it derives the preimage, verifies an HTLC of at least the
amount, journals whom to credit, claims the HTLC, and credits the amount to
the committing peer, once per hash, before it answers. A claim something
interrupted is finished from the journal.

## 3. Signatures

### 3.1 Canonical encoding

A signature never covers JSON or any other serialization of a message.
It covers a sequence of bytes built field by field, in the order this
section lists, with these rules:

| Notation  | Encoding                                                        |
|-----------|-----------------------------------------------------------------|
| `u8`      | 1 byte                                                          |
| `u64`     | 8 bytes, big-endian                                             |
| `bytes32` | 32 raw bytes (hashes, ids, nonces)                              |
| `key`     | 32 raw bytes: an Ed25519 public key                             |
| `sig`     | 64 raw bytes: an Ed25519 signature                              |
| `bytes`   | 4-byte big-endian length, then the bytes                        |
| `str`     | as `bytes`, over the string's UTF-8                             |
| `count`   | 4-byte big-endian number of items, then each item               |
| `option T`| `0x00` if absent; `0x01` then `T` if present                    |
| `target`  | what an HTLC locks to; see below                                |

`target` is a tag byte followed by its value:

| Tag    | Value                                                  | Networks                         |
|--------|--------------------------------------------------------|----------------------------------|
| `0x00` | 32 bytes: x-only secp256k1 key                         | Cashu, Fedimint, Arkade, Bitcoin |
| `0x01` | 33 bytes: compressed secp256k1 key                     | Liquid, Rootstock, Citrea, Bark  |
| `0x02` | `str`: a BOLT11 hold invoice                           | Lightning                        |
| `0x03` | 32 bytes: Ed25519 key (a Solana address)               | WBTC on Solana                   |
| `0x04` | 32 bytes: big-endian Starknet account address          | WBTC on Starknet                 |
| `0x05` | 99 bytes: licash address (three compressed keys)       | Licash                           |
| `0x06` | `str`: a Spark address                                 | Spark                            |

Every message starts with its **domain**, written as a `str`. The
domain names the statement and its version, so a signature over one
kind of statement can never be read as a signature over another.

Times are unix seconds. Amounts are millisatoshis.

### 3.2 What is signed

| Statement            | Signed by        | Domain                             |
|----------------------|------------------|------------------------------------|
| Receive authorization| payee            | `cassis/receive-authorization/v4`  |
| Preimage issuance    | preimage server  | `cassis/preimage-issuance/v3`      |
| Invoice (gateway)    | gateway          | `cassis/invoice/gateway/v4`        |
| Invoice (payee)      | payee            | `cassis/invoice/payee/v4`          |
| Gateway metadata     | gateway          | `cassis/gateway-metadata/v2`       |
| Route endpoint       | router           | `cassis/route-endpoint/v1`         |

Route announcements are Nostr events and are signed as NIP-01 says;
they are not covered here, but for the endpoint they name, whose iroh key
signs the router's Nostr key:

```
str     "cassis/route-endpoint/v1"
32 raw bytes: the x-only secp256k1 key that signs the announcement
```

### 3.3 Receive authorization

The payee lets a gateway and preimage servers act for it, within
limits.

```
str     "cassis/receive-authorization/v4"
u8      kind: 0x00 single, 0x01 standing
key     payee
key     gateway
u8      preimage threshold
count   preimage servers, each: key
option  str      description
u64     valid from
u64     valid until
u64     min amount msat
u64     max amount msat
u64     min final timeout secs
count   destinations, each:
  str     network id
  target  claim key
```

A *single* authorization covers one invoice the payee builds and signs
itself; a *standing* one lets the gateway issue invoices alone.

The authorization's **id** is the SHA-256 of these bytes. Other
statements refer to the authorization by its id.

The listed preimage servers act as one **group** (5.3). The **threshold**
`t` is how many distinct servers of the group must each attest a payment
hash before an invoice may be made for it (3.5), and must each verify
the gateway's HTLC to the payee before its preimage is released.

A verifier rejects an authorization whose payee, gateway and preimage
servers are not all distinct keys, whose threshold is 0 or above the
number of servers, whose `valid from` is not before
`valid until`, whose min amount is zero or above its max, whose min
final timeout is zero, or which names no destination.

### 3.4 Preimage issuance

A preimage server attests that its group issued a payment hash under
an authorization, and that it will take part in releasing the preimage
once the gateway pays the payee.

```
str     "cassis/preimage-issuance/v3"
key     preimage server
bytes32 authorization id
bytes32 payment hash
u64     amount msat
option  bytes32  SHA-256 of the invoice metadata
```

The issuance also carries **server data**: whatever the server wants
back at release to find the preimage again without keeping state (a
nonce it derives the preimage from, say), opaque to everyone else. The issuance signature does
not cover it (wrong server data only makes the server refuse), but
invoice signatures do.

### 3.5 Invoice

An invoice has one of three receivers:

- **direct**: issued and signed by the payee, which is paid at its own
  endpoint;
- **gateway**: issued by a gateway for a payee that is online when the
  invoice is made; signed by the gateway, then by the payee;
- **delegated**: issued and signed by the gateway alone, under the
  payee's standing authorization and with the preimage servers'
  issuances of its hash.

Both invoice signatures cover the same **terms**:

```
bytes32 payment hash
u64     amount msat
u64     expires at
count   networks, each:
  str     network id
  target  what the payer locks to on that network
  option  u64  minimum incoming delta secs
option  str    description
option  bytes  metadata
option  str    iroh relay
u8      receiver: 0x00 direct, 0x01 gateway, 0x02 delegated
key     payee
-- gateway and delegated receivers only:
key     gateway
-- delegated receiver only:
u8      preimage threshold
count   preimage servers, each: key
bytes32 payee authorization id
sig     payee authorization signature
count   issuances, each:
  key     preimage server
  bytes32 authorization id
  bytes32 payment hash
  u64     amount msat
  option  bytes32  metadata hash
  option  bytes    server data
  sig     signature
```

The **gateway** signs (gateway and delegated receivers):

```
str     "cassis/invoice/gateway/v4"
<terms>
```

The **payee** signs (direct and gateway receivers):

```
str     "cassis/invoice/payee/v4"
<terms>
-- gateway receiver only:
option  sig    gateway signature
```

So on a gateway invoice the payee's signature wraps the gateway's. A
delegated invoice carries no payee signature: the payee's standing
authorization stands in for it.

A verifier of a delegated invoice also checks that the authorization is
valid and standing, names the invoice's payee, gateway, threshold and
preimage servers, allows its amount and description, and contains its
expiry; and, **for each issuance on its own**, that it is signed by a
server the authorization lists, under that authorization, for the
invoice's payment hash, amount and metadata. It requires at least the
threshold of such issuances, by distinct servers.

The issuances a gateway or online payee holds for an invoice it is
making are checked the same way.

### 3.6 Gateway metadata

The metadata of every invoice a gateway issues carries the preimage
servers' issuances and the gateway's own terms, sealed with a key
only the gateway holds. Payers hand it back with PREPARE and COMMIT,
and the gateway checks its signature before opening it.

```
str     "cassis/gateway-metadata/v2"
bytes   issuances, in any encoding the gateway reads back
bytes   sealed terms
```

The sealed terms are opaque to everyone but the gateway and need no
canonical form.

## 4. HTLCs

TODO: for each network, the exact HTLC the payer, routers and gateway
create: script or contract, how the payment hash, claim key, refund key
and expiry appear in it, and what a descriptor carries to find and
verify it.

- Bitcoin
- Liquid
- Rootstock
- Citrea
- WBTC on Starknet
- WBTC on Solana
- Arkade
- Bark (HTLC VTXOs, whole in the descriptor)
- Cashu
- Fedimint
- Licash (hash locks at a hub)
- Spark (an HTLC transfer between users, by its id at the operators)
- Lightning (hold invoices)

## 5. Receiving offline

A payee that is offline is paid through a **gateway** and a **group of
preimage servers** it authorizes (3.3). This section specifies the
requests between them, so that any payee wallet works with any gateway
and any preimage server group. How payers pay the gateway is the payment
of section 2, unchanged: to a payer, a gateway is a payee.

### 5.1 The invariant

The gateway learns a payment's preimage, and so can claim what the payer
locked to it, only after at least `t` servers of the group have each
checked, on the network and on its own, that the gateway locked at least
the invoice's amount in an HTLC to one of the **destinations the payee
signed** in its authorization, refundable no sooner than the payee
asked.

Hence:

- nobody but the payee, signing a new authorization, can change where a
  payment goes: not the gateway, nor whoever holds its management link
  (5.6);
- a gateway that misbehaves can refuse service, but not steal;
- stealing a payment takes the gateway and enough dishonest servers to
  produce the preimage without the HTLC; how many that is depends on how
  the group holds its preimages, which the payee weighs when it picks the
  group.

At a glance, with a group of A and B and a threshold of 2:

```
Payee                 A           B                Gateway                 Payer
  | GatewayAuthorize -------------------------------->|                       |
  | <------------------- portal, management link -----|                       |
  |   ... offline ...                                 |<-- opens the portal --|
  |                     |<-- PreimageIssue -----------|                       |
  |                     |<==========>| attest H       |                       |
  |                     |--- H, attestations of A, B ->| check each one        |
  |                     |            |                 |--- delegated invoice->|
  |                     |            |                 |<== PREPARE, COMMIT ===|
  |                     |            |                 | fund HTLC to payee    |
  |                     |            |<-- PreimageRelease (A, B or both) ----- |
  |                     |<==========>| each verifies the HTLC                  |
  |                     |            |--- preimage --->| check hash, claim,    |
  |                     |            |                 | answer COMMIT         |
  |   ... online again ...                             |                       |
  | PreimagePayments -->|                              |                       |
  | claim each HTLC on its network                     |                       |
```

`<==>` is the group talking internally, which this specification leaves
to the group (5.3).

### 5.2 Messages

These requests do not travel on `cassis-hop`. Each role has its own
ALPN:

| ALPN                       | Served by        | Requests |
|----------------------------|------------------|----------|
| `cassis-gateway/1`         | gateways         | 5.5      |
| `cassis-preimage-server/1` | preimage servers | 5.4      |

A gateway also serves `cassis-hop`, on the same endpoint, for the
payments of section 2. Requests sent on an ALPN that does not carry them
are refused.

As on `cassis-hop`, each request is one JSON message on its own stream,
answered by one response. The sender is the key its connection
authenticates; requests marked *payee only* or *gateway only* are refused
from any other key, so none of them carries a signature of its own.

A request is a JSON object with a single member named after the request,
holding its fields; a response likewise. Fallible responses hold
`{"Ok": ...}` or `{"Err": "<reason>"}`. A request whose outcome waits on
something not final yet (an HTLC getting confirmations) is answered
`"Pending"`, and the sender repeats it until it gets the outcome.

Encodings in JSON: keys, hashes and ids as 64 lowercase hex characters,
signatures as 128, amounts in millisatoshis and times in unix seconds as
numbers, metadata and other bytes as padded base64. An endpoint's
address is `{"id": <key>, "relay": <iroh relay URL> | null}`; the
authorization signs keys only, so requests carry the relays as hints.

An authorization (3.3) in JSON:

```json
{
  "kind": "Standing",
  "payee": "<key>",
  "gateway": "<key>",
  "preimage_threshold": 2,
  "preimage_servers": ["<key A>", "<key B>"],
  "description": null,
  "valid_from": 1764950400,
  "valid_until": 1796486400,
  "min_amount_msat": 1000,
  "max_amount_msat": 100000000,
  "min_final_timeout_secs": 86400,
  "destinations": [{"network": "cashu::mint.example.com", "target": "<x-only key hex>"}],
  "signature": "<hex>"
}
```

An issuance (3.4) in JSON:

```json
{
  "preimage_server": "<key>",
  "authorization": "<authorization id>",
  "payment_hash": "<hex>",
  "amount_msat": 21000000,
  "metadata_hash": "<hex>" | null,
  "server_data": "<base64>" | null,
  "signature": "<hex>"
}
```

Both ALPNs answer `Info` (5.4.1, 5.5.1), so a wallet can check what a
gateway or server supports before naming it in an authorization.

#### 5.2.1 Addresses to share

Gateways and preimage servers are given to people as URIs, each role with
a scheme of its own, so one cannot be taken for the other:

```
cassis-gateway://<key>[?_relay=<relay>]
cassis-preimage-server://<key>[?_relay=<relay>]
```

`<key>` is the 64 lowercase hex characters of the endpoint's key and
`<relay>` its iroh relay URL, percent-encoded. Unknown query parameters
are ignored.

A web address (with or without a scheme, `gateway.example.com` or
`https://example.com/gateway`) can stand for either, as it can for a
`cop:` URI. The page publishes the URI in its HTML `<head>`:

```html
<link rel="cassis-gateway" href="cassis-gateway://<key>?_relay=<relay>">
<link rel="cassis-preimage-server" href="cassis-preimage-server://<key>">
```

A wallet that needs one of them:

- fetches the page over HTTPS only, redirects included, with limits on
  time, size and redirects, and neither renders it nor runs its scripts;
- takes the first `<link>` in the `<head>` whose `rel` has the role it
  needs and whose `href` is a valid URI of that role;
- does this once, when the payee registers, and keeps the key: the page
  is not asked again, so changing it later moves no payee elsewhere.

One page may publish both roles. It should be served with
`Access-Control-Allow-Origin: *`, or wallets that run in a browser cannot
read it. Whoever controls the page when a payee registers picks the key it
gets.

### 5.3 Preimage server groups

The servers an authorization lists form a group that, to the gateway,
acts as one: the gateway may send any request of 5.4 to **any one**
server of the group, and that server answers for the group, talking to
the others as it needs to. How the servers make, split, store and
combine their preimages, and how they talk among themselves, is the
group's business: one server may HMAC a nonce under a secret only it
holds, two may compute each hash together by MPC so that neither knows
its preimage until both reveal their parts.

What this specification fixes is what the gateway and payers can check:

- an issued hash comes with an issuance (3.4) signed by each of at least
  `t` servers of the group, which they check one by one (3.5);
- whatever server is asked, it releases a whole preimage, which the
  gateway checks against the payment hash.

And what each server of the group promises:

- it signs an issuance only for a hash its group can release, and at
  most once per hash, for one amount and metadata;
- it takes part in releasing a preimage only once it has itself verified,
  on the network, the HTLC the gateway funded to the payee (5.4.3).

A group with one server and a threshold of 1 is a single preimage server.

### 5.4 Preimage server requests

#### 5.4.1 `Info`

```json
{"Info": {}}
```

answered

```json
{"Info": {
  "group": {"threshold": 2, "servers": [{"id": "<key A>", "relay": "..."}, {"id": "<key B>", "relay": "..."}]},
  "networks": ["cashu::mint.example.com", "liquid"]
}}
```

`group`: the servers this one acts with, itself included, and the
threshold to put in authorizations naming them. `networks`: those every
server of the group verifies HTLCs on. The server refuses authorizations
whose servers and threshold are not its group's, or that pay the payee
on none of its networks.

#### 5.4.2 `PreimageIssue` — payee only (single authorization), gateway only (standing)

```json
{"PreimageIssue": {
  "authorization": { ... },
  "amount_msat": 21000000,
  "metadata": "<base64>" | null
}}
```

The server checks the authorization (signed by the payee, naming its
group, valid now, not revoked), the sender (the payee for a single
authorization, its gateway for a standing one) and the amount against
its bounds. It then gets a fresh payment hash from its group, attested by
at least `t` servers of it, its own issuance included, each server having
checked the same, and answers

```json
{"PreimageIssued": {"Ok": {
  "payment_hash": "<hex>",
  "issuances": [{ ... }, { ... }]
}}}
```

If the server or its group fails, the sender asks another server of the
group. A hash issued once is never issued again, so a retry may get a
different one.

#### 5.4.3 `PreimageRelease` — gateway only

```json
{"PreimageRelease": {
  "authorization": { ... },
  "issuances": [{ ... }, { ... }],
  "metadata": "<base64>" | null,
  "network": "cashu::mint.example.com",
  "htlc": {"payment_hash": "<hex>", "amount_msat": 21000000, "expiry": 1765555200, "descriptor": { ... }}
}}
```

`issuances`: those the invoice carries, server data included. The server
that receives it checks, and has every server it needs for the release
check on its own:

1. the authorization, as for an issue, and that the sender is its
   gateway;
2. that the issuances are the group's, under that authorization, for the
   HTLC's payment hash, and that `metadata` is what it was issued for;
3. that the HTLC pays the destination the authorization names for
   `network`, locks at least the issued amount, and cannot be refunded
   before `min final timeout` from now;
4. on the network, that the HTLC exists and is final.

Until enough servers have, it answers `"Pending"`. Then the group logs
the payment for the payee (5.4.4), the server builds the preimage and
answers

```json
{"PreimageReleased": {"Ok": "<preimage hex>"}}
```

The gateway may send the same release to several servers of the group at
once, or to another one when the first is slow or fails; a repeated
release is answered the same. A revoked authorization does not stop a
release: the invoice was issued before the revocation, and the gateway,
paid under it, must be able to settle.

#### 5.4.4 `PreimagePayments` — payee only

```json
{"PreimagePayments": {"since": 1765468800}}
```

answered with what the group released for the sender as payee since
then, oldest first, with each preimage:

```json
{"PreimagePayments": {"Ok": [
  {"Received": {
    "payment_hash": "<hex>",
    "network": "cashu::mint.example.com",
    "amount_msat": 21000000,
    "expiry": 1765555200,
    "descriptor": { ... },
    "preimage": "<hex>",
    "metadata": "<base64>" | null,
    "at": 1765468800
  }}
]}}
```

The payee may ask any server of the group, and asks another when one
fails. It then claims each HTLC before its `expiry`.

#### 5.4.5 `PreimageRevoke` — payee only

```json
{"PreimageRevoke": {"authorization": "<authorization id>"}}
```

answered `{"PreimageRevoked": {"Ok": null}}`. From then on this server
attests no hash under that authorization. The payee sends it to every
server of the group itself, rather than trusting one to pass it on: once
more than `n − t` of them have it, no invoice can be made under the
authorization any more, whatever the gateway does.

### 5.5 Gateway requests

#### 5.5.1 `Info`

```json
{"Info": {
  "networks": ["cashu::mint.example.com", "liquid", "lightning"],
  "terms": {
    "max_final_timeout_secs": 2592000,
    "max_authorization_secs": 31622400,
    "default_invoice_expiry_secs": 3600
  },
  "preimage_servers": {"accept_any": false, "accepted": [{"id": "<key>", "relay": null, "name": "..."}]},
  "fees": "free text",
  "fiat": ["EUR", "USD"],
  "management": true
}}
```

`networks`: where payers can pay the gateway. `fees` is informational:
how a gateway charges is its own business (5.6). `fiat`: the ISO 4217
codes its portals convert amounts from now (5.5.4). `management`: whether
it hands out management links.

#### 5.5.2 `GatewayAuthorize` — payee only

Registers a standing authorization.

```json
{"GatewayAuthorize": {
  "authorization": { ... },
  "preimage_server_addrs": [{"id": "<key A>", "relay": "..."}, {"id": "<key B>", "relay": "..."}],
  "profile": {"name": "Ana", "image": "https://...", "message": "Thanks!"} | null
}}
```

`preimage_server_addrs`: the address of every server the authorization
lists. The gateway checks that the authorization names it, that its
terms are within the gateway's, that it can pay on at least one
destination, that it accepts the servers, and that they answer `Info`
with the authorization's group.

`profile`: how the payee asks to be shown to payers, each field a string
or null. `name` has at most 80 characters and `message` 640; `image` is
an `https:` or `data:image/` URL of at most 64 KiB. A profile replaces
the one the gateway has; null leaves it. Showing it is up to the
gateway, which may cut or drop any of it, and does not refuse an
authorization over it. It is not part of what the payee signs, and
wallets ask the user before sending one.

It answers

```json
{"GatewayAuthorized": {"Ok": {
  "authorization": "<authorization id>",
  "management": "https://gateway.example/manage?token=<secret>" | null,
  "portal": "cop://<gateway key>?_relay=...#payee=<key>" | null
}}}
```

`portal`: the payee's default portal (5.5.4), null if the gateway has it
turned off. Registering again replaces the addresses and answers the
current links.

#### 5.5.3 `GatewayPayee` — anyone

```json
{"GatewayPayee": {"payee": "<key>"}}
```

answered

```json
{"GatewayPayee": {"Ok": {
  "authorizations": [{
    "id": "<authorization id>",
    "valid_until": 1796486400,
    "min_amount_msat": 1000,
    "max_amount_msat": 100000000,
    "description": null,
    "networks": ["cashu::mint.example.com"]
  }],
  "accepting": true,
  "portal": "cop://<gateway key>?_relay=...#payee=<key>" | null,
  "profile": {"name": "Ana", "image": null, "message": null} | null
}}}
```

`accepting`: whether an invoice can be made now (an authorization is
valid, the payee did not pause it from the dashboard, ...). `portal` is
as in 5.5.2. `profile` is what the gateway shows of the payee, as
registered or as changed from the dashboard: payers must not take it as
authenticated.

#### 5.5.4 The default portal — anyone

Not a request: a Cassis Order Protocol portal on the gateway's endpoint,
where anyone gets invoices paying the payee, made under its standing
authorizations. Gateways should serve one for every payee that has any.
Its URI is what the payee hands out, as a link or a QR code:

```
cop://<gateway key>[?_relay=<relay>]#payee=<payee key>
```

Whoever opens it names an amount and is sent a delegated invoice in
COP's `invoice` message. The rest of the page is the gateway's business:
the payee's profile, other currencies, a note.

These parameters may be added to the URI, by the payee or by whoever has
it, such as a shop:

- `amount_msat`: the amount, in decimal. The portal sends the invoice
  straight away or, if it cannot, ends the flow with the reason in
  `close`.
- `fiat`: an ISO 4217 code, such as `EUR`. The portal takes the amount in
  that currency and converts it.
- `amount_fiat`: with `fiat`, the amount in that currency, in decimal
  with an optional `.` (`4.50`). The portal converts it and sends the
  invoice straight away, or ends the flow, as for `amount_msat`.
- `description`: what the invoice says.

`amount_msat` excludes the other two, and `amount_fiat` needs `fiat`: a
portal ends the flow of a URI that breaks this. The gateway converts at
its own rate when it makes the invoice, whose amount stays the same from
then on. One that has no rate for the currency ends the flow if there is
an `amount_fiat`; otherwise it may take the amount in another unit. The
invoice says only what it comes to in bitcoin, which is what the payer's
wallet shows and pays.

Gateways may define others, and ignore those they do not know.

For each invoice the gateway picks, among the payee's valid
authorizations allowing the amount and description, the one that runs
longest; asks any server of its group for a hash (5.4.2); and checks each
issuance it gets (3.5). The description is the one the authorization
pins, if it pins one, and the expiry is capped by the authorization's
end.

The gateway could name itself as the payee of what it sends. So:

- a payee's wallet hands out a portal only if its URI has the gateway's
  key as the endpoint and the payee's own as `payee`;
- a payer's wallet that opens a `cop:` URI whose `payee` is a key refuses
  every invoice of that flow that pays another payee.

#### 5.5.5 `GatewayInvoice` — payee only

An online payee's own invoice under a single authorization: the payee
obtained the hash and its issuances itself (5.4.2).

```json
{"GatewayInvoice": {
  "authorization": { ... },
  "preimage_server_addrs": [{"id": "<key>", "relay": null}],
  "issuances": [{ ... }],
  "expires_at": 1765472400,
  "description": "order 42" | null,
  "metadata": "<base64>" | null
}}
```

The gateway checks each issuance on its own (3.5) and answers
`{"GatewayInvoice": {"Ok": { ... }}}`, a gateway invoice it signed, which
the payee signs too before handing it to the payer.

#### 5.5.6 `GatewayRevoke` — payee only

```json
{"GatewayRevoke": {"authorization": "<authorization id>"}}
```

answered `{"GatewayRevoked": {"Ok": null}}`. The gateway makes no more
invoices under it. Wallets also revoke at the preimage servers (5.4.5),
which does not depend on the gateway.

#### 5.5.7 `GatewayHtlcs` — payee only

```json
{"GatewayHtlcs": {"since": 1765468800}}
```

answered with what the gateway funded to the sender as payee since then:

```json
{"GatewayHtlcs": {"Ok": [{
  "payment_hash": "<hex>",
  "network": "cashu::mint.example.com",
  "amount_msat": 21000000,
  "expiry": 1765555200 | null,
  "descriptor": { ... } | null,
  "state": "funded" | "released" | "claimed" | "refunded" | "failed",
  "reason": null,
  "at": 1765468800
}]}}
```

`expiry` and `descriptor` are unknown while the HTLC is being funded.
A convenience: the preimage servers' log (5.4.4) is the record, and the
HTLC on its network the truth.

#### 5.5.8 `GatewayManagement` — payee only

```json
{"GatewayManagement": {"action": "rotate" | "revoke"}}
```

`rotate` makes a new management link, invalidating the previous one, and
answers it; `revoke` invalidates it, none being valid until the next
`rotate` or `GatewayAuthorize`:

```json
{"GatewayManagement": {"Ok": "hyperb://..." | null}}
```

### 5.6 Management links

Gateways differ in what they offer beyond this section: fee plans and
prepaid credit, a public profile and payment pages, custom portals,
notifications, invoice defaults, pausing. None of it is specified here.
Instead the gateway hands the payee a **management link**, a bearer
capability to its own dashboard for the payee's settings. The payee's
wallet opens it, or gives it to someone else (a shop's staff, an
accountant, a developer), who never needs the payee's key.

It is one of:

- an `https:` (or, locally, `http:`) URL carrying its own authorization
  token, which the user opens in a browser;
- a `cop:` URL, a Cassis Order Protocol portal, which the wallet opens;
- a `hyperb:` URL, a hyperb app over iroh such as a pairing link to the
  gateway's dashboard, `hyperb://<endpoint>#pair=<secret>`, as
  `cassis-admin` serves, which the wallet opens.

Wallets refuse other schemes. The secret it carries has at least 128
random bits. At most one link is valid per payee at a time.

Wallets keep the link with the delegation it came with. An app
embedding a wallet may also pick the gateway and the preimage server
group for it, and hand over links of the same kinds to configure them
further, before the authorization is signed: the wallet keeps those with
the delegation too.

Whoever holds it may do anything the gateway offers that neither moves
the payee's money nor speaks for the payee: change what the gateway
displays, set notifications, top up credit, set invoice defaults within
the authorization's bounds, pause and resume invoices, read the history.
They must not be able to register, change or extend authorizations
(destinations, amounts, timeouts, servers: only the payee's key signs
those), revoke at the preimage servers or read their logs, obtain
preimages or the payee's keys, or rotate the link through 5.5.8.

Even a gateway that ignores this cannot redirect a payment (5.1). The
worst a leaked link does is deny service or deface what the gateway
displays.

### 5.7 Flows

**Setting up.** The wallet picks a gateway and a preimage server group;
asks the gateway and a server of the group for `Info`; signs a standing
authorization naming the group's servers and threshold, for destinations
on networks both support; registers it (5.5.2), with a profile if the
user wants one; and keeps the management link and the portal.

**Being paid.** Someone opens the payee's portal for an invoice (5.5.4). The
payer pays it as in section 2. On COMMIT the gateway funds an HTLC to
the payee, asks a server of the group (or several) for the preimage
(5.4.3), claims the payer's HTLC with it and answers the COMMIT.

**Coming back online.** The wallet asks a server of the group for its
log since it last did (5.4.4) and claims each HTLC; and, before the
authorization ends, signs and registers a new one.

**Leaving a gateway.** Revoke at every server of the group (5.4.5) and at
the gateway (5.5.6), revoke the management link (5.5.8), and keep
fetching the log until every HTLC of an invoice made before is claimed or
expired.

### 5.8 Security notes

- **Gateway against payee.** Once it has funded the HTLC to the payee,
  the gateway depends on the group releasing the preimage before its
  incoming HTLC expires; failing that, it relies on learning the preimage
  from the payee's claim. It picks groups it trusts to be available.
- **Group against payee.** Enough dishonest servers, colluding with the
  gateway, can release a preimage with no HTLC to the payee: the gateway
  keeps the payer's money and pays the payee nothing. Each honest server
  verifies the HTLC on its own, so the threshold and the way the group
  holds its preimages decide how many must collude.
- **Availability.** The gateway and payee can reach the group through
  any of its servers, but whether the group still works with some of
  them down depends on how it holds its preimages.
- **Exhaustion.** Where a group makes hashes ahead in a finite stock,
  anyone asking for invoices can use it up: gateways rate-limit 5.5.4.
- **Privacy.** The group learns the payee's key, amounts, metadata hashes
  and destinations, and the metadata itself at release. Payees that mind
  use a key per gateway.

### 5.9 Open questions

- Whether `GatewayHtlcs` answers should be signed, so a payee can prove a
  gateway misbehaved.
- A way to wake the wallet when a payment is released, to claim long
  before `expiry`.
- Whether gateways should obtain hashes ahead, to hide the latency of the
  group attesting them.
