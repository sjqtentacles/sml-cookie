# sml-cookie

[![CI](https://github.com/sjqtentacles/sml-cookie/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-cookie/actions/workflows/ci.yml)

RFC 6265 `Cookie` / `Set-Cookie` parsing and building for Standard ML, plus
HMAC-signed (tamper-evident) cookies. Pure, I/O-free, deterministic, and built
test-first against the RFC 6265 / RFC 7231 examples. Dual-compiler:
**MLton + Poly/ML**.

## Features

- **`Cookie.parseCookie`** — parse a request `Cookie:` header value
  (`"a=1; b=2"`) into `(name, value)` pairs.
- **`Cookie.set_cookie`** — a record with the standard `Set-Cookie` attributes:
  `Path`, `Domain`, `Max-Age`, `Expires`, `Secure`, `HttpOnly`, `SameSite`.
- **`Cookie.build` / `Cookie.parseSetCookie`** — serialize / parse a
  `Set-Cookie` value, round-tripping all attributes. `build` raises
  `Cookie.Invalid` for an empty name, a name with `=`, or any field with `;` or
  a control character, so a value cannot inject attributes or headers. `Max-Age` is bounded to
  the signed 32-bit range, so an oversized value yields `maxAge = NONE`
  identically on MLton and Poly/ML rather than overflowing the default `int`.
- **`Cookie.httpDate`** — format an IMF-fixdate (`"Sun, 06 Nov 1994 08:49:37 GMT"`,
  RFC 7231 §7.1.1.1) for `Expires`, derived from a [sml-datetime](https://github.com/sjqtentacles/sml-datetime)
  `date` plus a time of day.
- **`Cookie.parseSetCookieRfc`** — the same header read the way a user agent
  reads it (RFC 6265 §5.2): only SP and HTAB are trimmed, an out-of-range
  `Max-Age` is clamped to the signed 32-bit range instead of dropped, `Domain`
  loses one leading `.` and is lower-cased (an empty `Domain` is ignored, a
  `Domain` of `.` alone resets it to host-only), a `Path` that does not start
  with `/` falls back to the default path, and an `Expires` that is not a
  cookie date is ignored. `parseSetCookie` keeps all of these as received.
  This follows RFC 6265 as published, not the RFC 6265bis draft that current
  browsers track: nameless cookies are refused, and the draft's size limits
  and its refusal of control characters are not applied.
- **`Cookie.parseSetCookieExt` / `Cookie.buildExt`** — keep the attributes the
  record has no field for (`Partitioned`, `Priority=High`, anything unknown)
  instead of dropping them; `parseSetCookieRfcExt` does so with the §5.2 rules.
  `buildExt` refuses an extra whose name or value starts or ends with a space
  (readers trim it, so `"Secure "` would come back as the `Secure` flag).
  `validateExt` / `buildExtChecked` apply `validate` to the cookie and the
  `extension-av` grammar and the 1024-byte limit to the extras.
- **`Cookie.validate` / `Cookie.buildChecked`** — the strict server grammar of
  RFC 6265 §4.1.1 for the name, value, `Path`, `Domain` and `Expires` (token
  names, cookie-octet values, host-name domains, IMF-fixdate `Expires` from
  the year 1601 on) plus the server-side rules of the RFC 6265bis draft:
  `__Secure-` and `__Host-` name prefixes, `SameSite=None` needing `Secure`,
  and the 4096-byte and 1024-byte limits. `validate` lists every rule broken;
  `buildChecked` is `SOME` only for a cookie that breaks none. `Max-Age` is
  not checked: zero and negative values are how a cookie is deleted, although
  the grammar has no such number.
- **`Cookie.encodeValue` / `Cookie.decodeValue`** — percent-encoding that
  turns any byte string into a legal cookie value and back.
- **`Cookie.parseCookieDate` / `Cookie.expiresAt`** — the cookie-date algorithm
  of RFC 6265 §5.1.1, which reads IMF-fixdate, the RFC 850 form and the
  asctime form (and much looser text) into a `DateTime.datetime`.
- **`Cookie.httpDateOf` / `Cookie.httpDateOfEpoch`** — `httpDate` for a
  `DateTime.datetime` or for seconds since the epoch.
- **Builders** — `withPath`, `withDomain`, `withMaxAge`, `withExpires`,
  `withSecure`, `withHttpOnly`, `withSameSite`, `withValue`; `expire name` for
  a deletion cookie; `sameSiteToString` / `sameSiteFromString`.
- **Request side** — `buildCookieHeader` (the inverse of `parseCookie`),
  `lookup`, `lookupAll` for repeated names, `unquote`.
- **`SignedCookie`** — cookie values signed with HMAC-SHA256 via
  [sml-crypto](https://github.com/sjqtentacles/sml-crypto); reads verify the
  signature in constant time and reject tampered or wrong-key tokens, and
  tokens signed for a cookie of another name. Use a key that signs nothing
  else: a `Token.sign` token over a user-chosen value could otherwise be turned
  into a signed cookie. Versions that did not bind the name signed that way, so
  change the key when upgrading from one (their cookies stop verifying anyway).
- **`SignedCookie.signWithExpiry` / `readFresh` / `readWithExpiry`** — a signed
  value that carries its own expiry time inside the MAC; the current time is an
  argument, nothing reads a clock. **`readAny` / `readFreshAny`** accept a list
  of keys for rotation. These readers try every cookie of the requested name,
  so a planted same-name cookie cannot mask the genuine one (`read` looks at
  the first only).

## API

```sml
datatype same_site = Strict | Lax | None

type set_cookie =
  { name : string, value : string
  , path : string option, domain : string option
  , maxAge : int option, expires : string option
  , secure : bool, httpOnly : bool, sameSite : same_site option }

val Cookie.cookie         : string -> string -> set_cookie
val Cookie.parseCookie    : string -> (string * string) list
val Cookie.build          : set_cookie -> string    (* raises Cookie.Invalid *)
val Cookie.parseSetCookie : string -> set_cookie option
val Cookie.httpDate       : DateTime.date -> int * int * int -> string

(* user-agent parsing, and attributes without a field *)
val Cookie.parseSetCookieRfc    : string -> set_cookie option
val Cookie.parseSetCookieExt    : string -> (set_cookie * (string * string) list) option
val Cookie.parseSetCookieRfcExt : string -> (set_cookie * (string * string) list) option
val Cookie.buildExt             : set_cookie * (string * string) list -> string  (* raises Cookie.Invalid *)
val Cookie.validateExt          : set_cookie * (string * string) list -> error list
val Cookie.buildExtChecked      : set_cookie * (string * string) list -> string option

(* strict validation *)
datatype error = BadName | BadValue | BadPath | BadDomain | BadExpires
               | SecurePrefix | HostPrefix | SameSiteNoneInsecure
               | PairTooLong | AttributeTooLong | BadExtra
val Cookie.validate      : set_cookie -> error list
val Cookie.errorToString : error -> string
val Cookie.buildChecked  : set_cookie -> string option
val Cookie.encodeValue   : string -> string
val Cookie.decodeValue   : string -> string option

(* dates *)
val Cookie.httpDateOf      : DateTime.datetime -> string   (* raises DateTime.Invalid *)
val Cookie.httpDateOfEpoch : LargeInt.int -> string        (* raises DateTime.Invalid *)
val Cookie.parseCookieDate : string -> DateTime.datetime option
val Cookie.expiresAt       : set_cookie -> DateTime.datetime option

(* builders *)
val Cookie.withValue    : string -> set_cookie -> set_cookie
val Cookie.withPath     : string -> set_cookie -> set_cookie
val Cookie.withDomain   : string -> set_cookie -> set_cookie
val Cookie.withMaxAge   : int -> set_cookie -> set_cookie
val Cookie.withExpires  : DateTime.datetime -> set_cookie -> set_cookie
val Cookie.withSecure   : bool -> set_cookie -> set_cookie
val Cookie.withHttpOnly : bool -> set_cookie -> set_cookie
val Cookie.withSameSite : same_site -> set_cookie -> set_cookie
val Cookie.expire       : string -> set_cookie
val Cookie.sameSiteToString   : same_site -> string
val Cookie.sameSiteFromString : string -> same_site option

(* request header *)
val Cookie.buildCookieHeader : (string * string) list -> string   (* raises Cookie.Invalid *)
val Cookie.lookup    : string -> (string * string) list -> string option
val Cookie.lookupAll : string -> (string * string) list -> string list
val Cookie.unquote   : string -> string

val SignedCookie.sign : { key : string, name : string, value : string } -> Cookie.set_cookie
val SignedCookie.read : { key : string, name : string } -> (string * string) list -> string option
val SignedCookie.readAny : { keys : string list, name : string } -> (string * string) list -> string option
val SignedCookie.signWithExpiry : { key : string, name : string, value : string, expiresAt : LargeInt.int }
                                  -> Cookie.set_cookie              (* raises Cookie.Invalid *)
val SignedCookie.readWithExpiry : { key : string, name : string }
                                  -> (string * string) list -> (string * LargeInt.int) option
val SignedCookie.readFresh      : { key : string, name : string, now : LargeInt.int }
                                  -> (string * string) list -> string option
val SignedCookie.readFreshAny   : { keys : string list, name : string, now : LargeInt.int }
                                  -> (string * string) list -> string option
```

### What the parsers and builders do and do not do

- `build` and `parseSetCookie` round-trip a cookie whose fields have no
  leading or trailing whitespace; the parser trims both. `build` escapes
  nothing: it raises on `;` and control characters and writes everything else
  as given, including spaces, commas and non-ASCII bytes, which the grammar
  does not allow in a value. Use `buildChecked`, or `encodeValue` on the value,
  when the text is not yours.
- A cookie that `validate` accepts reads back field for field with
  `parseSetCookie` and `parseSetCookieRfc`, with three exceptions: spaces at
  the end of a `Path` are trimmed by both; `parseSetCookieRfc` lower-cases
  the `Domain`; and where `int` is wider than 32 bits a `Max-Age` outside the
  signed 32-bit range is dropped by `parseSetCookie` and clamped by
  `parseSetCookieRfc`.
- `validate` reports `BadExpires` for a date `httpDate` wrote with a year
  below 1601: user agents refuse such a year, and read `0000`-`0099` as
  2000-2069 and 1970-1999.
- `Expires` is a string in the record. `build` writes it as given;
  `parseSetCookie` keeps whatever was received. `expiresAt` interprets it.
- `parseCookie` trims each name and value, drops empty segments, keeps
  repeated names in order, and reads a segment without `=` as a name with an
  empty value.
- `parseSetCookieExt` cannot tell `Partitioned` from `Partitioned=`; both come
  back with the value `""` and `buildExt` writes the bare name.
- A `Max-Age` with a very long digit string makes `parseSetCookie` slow under
  Poly/ML 5.9.2 (about 7 s for 100,000 digits and about 25 s for 200,000 on
  the machine this was measured on; MLton took 14 ms and 52 ms);
  `parseSetCookieRfc` and `parseSetCookieExt` settle such a value by its
  length and took a few milliseconds on the same input.

### Security notes

- **Writing cookies.** `build` stops a field from breaking out into another
  attribute or header line, and nothing more. `buildChecked` also refuses
  anything a strict parser could read differently, and the prefix and
  `SameSite=None` mistakes browsers reject silently.
- **Signed cookies are not secret.** The value is Base64, readable by the
  client; the MAC only shows that the server issued it for that cookie name.
- **Signed cookies do not expire by themselves.** A token from `sign` verifies
  for as long as the key is in use, whatever `Max-Age` the cookie had, since
  the client controls the cookie's lifetime. `signWithExpiry` puts the expiry
  under the MAC; `readFresh` enforces it against the time you pass.
- **Replay.** A valid token can be sent again until it expires or the key
  changes. Revocation needs server-side state, which this library does not
  keep.
- **Several cookies of one name.** Another site under the same registrable
  domain, or another path, can set a cookie with your cookie's name, and it may
  come first in the header. `readAny`, `readFresh`, `readFreshAny` and
  `readWithExpiry` skip candidates that do not verify; `read` does not. Each
  candidate costs one HMAC per key.

## Example

```sml
(* Build a hardened session cookie *)
val sc = { name = "SID", value = "31d4d96e407aad42"
         , path = SOME "/", domain = SOME "example.com"
         , maxAge = SOME 3600, expires = NONE
         , secure = true, httpOnly = true, sameSite = SOME Cookie.Lax }
val header = Cookie.build sc
(* "SID=31d4d96e407aad42; Path=/; Domain=example.com; Max-Age=3600; Secure; HttpOnly; SameSite=Lax" *)

(* Signed cookie round-trip *)
val out   = Cookie.build (SignedCookie.sign { key = "secret", name = "auth", value = "user-42" })
val pairs = Cookie.parseCookie out
val SOME "user-42" = SignedCookie.read { key = "secret", name = "auth" } pairs

(* The same cookie with builders, refused unless it is strictly well formed *)
val checked =
  Cookie.buildChecked
    (Cookie.withSameSite Cookie.Lax (Cookie.withHttpOnly true (Cookie.withSecure true
      (Cookie.withMaxAge 1800 (Cookie.withPath "/" (Cookie.cookie "__Host-sid" "8f2c41d0"))))))
(* SOME "__Host-sid=8f2c41d0; Path=/; Max-Age=1800; Secure; HttpOnly; SameSite=Lax" *)

(* A login that expires at a time the server chose; `now` comes from the caller *)
val login = SignedCookie.signWithExpiry
              { key = "key-2", name = "login", value = "user-42", expiresAt = 2000000000 }
val who   = SignedCookie.readFresh { key = "key-2", name = "login", now = 1999999999 }
              [("login", #value login)]
(* SOME "user-42"; NONE from now = 2000000000 on *)

(* Key rotation: sign with the newest key, accept the retired ones for a while *)
val user  = SignedCookie.readAny { keys = ["key-2", "key-1"], name = "auth" } pairs

(* Reading a received Expires *)
val when  = Cookie.parseCookieDate "Wednesday, 09-Jun-32 10:18:14 GMT"
(* SOME { date = {year = 2032, month = 6, day = 9}, time = {hour = 10, minute = 18, second = 14, nano = 0} } *)
```

Running [`examples/demo.sml`](examples/demo.sml) with `make example` builds a
bare and a fully-attributed `Set-Cookie`, round-trips one through
`parseSetCookie`, formats an `Expires` IMF-fixdate, signs/verifies a
cookie including a tamper-detection check, and then walks through the
builders, `validate`, value encoding, cookie dates, the three parsers, the
request-header helpers, expiring signed cookies and key rotation (output is
byte-identical under MLton and Poly/ML):

```
sml-cookie demo

Bare cookie:
  SID=31d4d96e407aad42

Fully-attributed cookie:
  SID=31d4d96e407aad42; Path=/; Domain=example.com; Max-Age=3600; Secure; HttpOnly; SameSite=Lax

Round-trip via parseSetCookie:
  name=SID value=31d4d96e407aad42 path=/ domain=example.com maxAge=3600 secure=true httpOnly=true sameSite=Lax

Expires formatted as an IMF-fixdate:
  Sun, 06 Nov 1994 08:49:37 GMT

Signed cookie round-trip:
  Set-Cookie: auth=dXNlci00Mg.FM92oUktEY5joLc0BXH-SHfQ9m2yTlkhbQ7LjfkMTYM
  verified value = user-42

Tamper detection:
  tampered cookie rejected (NONE)

Built with updaters and checked:
  __Host-sid=8f2c41d0; Path=/; Max-Age=1800; Secure; HttpOnly; SameSite=Lax

What validate reports for a careless cookie:
  - value holds a character outside cookie-octet
  - Domain is not a host name
  - __Host- name without Secure, with a Domain, or with a Path other than '/'
  - SameSite=None without Secure
  buildChecked: NONE

Arbitrary text as a cookie value:
  encoded: caf%C3%A9%3B%2050%25%20off%2C%20%22today%22
  decodes back: true

Deleting a cookie:
  __Host-sid=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT

Cookie dates (RFC 6265 5.1.1), three spellings of one instant:
  Wed, 09 Jun 2032 10:18:14 GMT     -> Wed, 09 Jun 2032 10:18:14 GMT
  Wednesday, 09-Jun-32 10:18:14 GMT -> Wed, 09 Jun 2032 10:18:14 GMT
  Wed Jun  9 10:18:14 2032          -> Wed, 09 Jun 2032 10:18:14 GMT
  2032-06-09T10:18:14Z              -> not a cookie date
  one hour after the epoch: Thu, 01 Jan 1970 01:00:00 GMT

One header, read three ways:
  pref=dark; Domain=.Shop.Example; Path=settings; Max-Age=99999999999; Partitioned; Priority=High
  parseSetCookie:    domain=.Shop.Example path=settings maxAge=-
  parseSetCookieRfc: domain=shop.example path=- maxAge=2147483647
  parseSetCookieExt: extras = Partitioned, Priority=High
  buildExt: pref=dark; Secure; Partitioned
  buildExt with an extra named "Secure ": refused (extra attribute name has a leading or trailing space)
  validateExt of the same: an extra attribute is malformed or would not read back as written

Request header:
  Cookie: lang=en; tab=1; tab=2
  lookup lang    = en
  lookupAll tab  = 1,2

Signed cookie with an expiry time (epoch seconds are an argument):
  Set-Cookie: login=dXNlci00Mg.2000000000.EJ-VwgbeGbgNYx1BjVw6xAgkac1fvHUxc7eokZYF-qw
  read at 1999999999: user-42
  read at 2000000000: NONE (expired or invalid)

Key rotation:
  new key only:        NONE
  new key, then old:   user-7
```

## Build & test

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
```

**475 deterministic checks**, identical under MLton and Poly/ML.

## Installation

```
package github.com/sjqtentacles/sml-cookie
require {
  github.com/sjqtentacles/sml-http
  github.com/sjqtentacles/sml-crypto
  github.com/sjqtentacles/sml-datetime
}
```

Dependencies are also vendored under `lib/github.com/sjqtentacles/` and
committed, so `make` needs no network. sml-http is listed there, but no
source file of this library loads it.

## Layout

```
lib/github.com/sjqtentacles/sml-cookie/
  cookie.sig  cookie.sml     RFC 6265 parse/build + IMF-fixdate
  signed.sig  signed.sml     HMAC-signed cookies (via sml-crypto)
  sources.mlb sml-cookie.mlb
test/                        Harness suite (475 checks)
  test.sml                   the original surface
  test-features.sml          the additions, generated-input and large-input checks
```

## License

MIT
