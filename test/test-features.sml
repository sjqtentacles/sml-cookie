(* test-features.sml -- tests for the additions to Cookie and SignedCookie,
   and for paths of the older surface that test.sml does not reach.

   All input here was written for this file. The three date spellings in
   the "parseCookieDate" section are the example instant of RFC 7231
   section 7.1.1.1; expected MACs were computed independently (Python's hmac
   and base64 modules) from the token layout documented in signed.sig. *)

structure CookieFeatureTests =
struct
  open Harness
  structure C = Cookie
  structure S = SignedCookie

  type sc = C.set_cookie

  fun mk (n, v, p, d, a, e, s, h, ss) : sc =
    { name = n, value = v, path = p, domain = d, maxAge = a, expires = e
    , secure = s, httpOnly = h, sameSite = ss }

  fun optStr NONE = "NONE"
    | optStr (SOME s) = "SOME(" ^ s ^ ")"
  (* no negation, so that the smallest int does not overflow *)
  fun intStr n =
    if n < 0 then "-" ^ String.extract (Int.toString n, 1, NONE) else Int.toString n
  fun optInt NONE = "NONE"
    | optInt (SOME n) =
        (* ~2^31 has no positive counterpart in a 32-bit int *)
        if n = ~2147483647 - 1 then "SOME(-2147483648)"
        else "SOME(" ^ intStr n ^ ")"
  fun ssStr NONE = "NONE"
    | ssStr (SOME ss) = "SOME(" ^ C.sameSiteToString ss ^ ")"

  fun show (c : sc) =
    String.concatWith " | "
      [ "name=" ^ #name c, "value=" ^ #value c, "path=" ^ optStr (#path c)
      , "domain=" ^ optStr (#domain c), "maxAge=" ^ optInt (#maxAge c)
      , "expires=" ^ optStr (#expires c), "secure=" ^ Bool.toString (#secure c)
      , "httpOnly=" ^ Bool.toString (#httpOnly c)
      , "sameSite=" ^ ssStr (#sameSite c) ]

  fun showOpt NONE = "NONE"
    | showOpt (SOME c) = show c

  fun showExtras ex =
    "[" ^ String.concatWith ", " (List.map (fn (k, v) => k ^ "=" ^ v) ex) ^ "]"

  fun showExt NONE = "NONE"
    | showExt (SOME (c, ex)) = show c ^ " + " ^ showExtras ex

  fun showPairs ps =
    "[" ^ String.concatWith ", " (List.map (fn (k, v) => k ^ "=" ^ v) ps) ^ "]"

  (* yyyy-mm-ddThh:mm:ss, written here so that the expected strings do not
     depend on another formatter *)
  fun showDt NONE = "NONE"
    | showDt (SOME ({ date, time } : DateTime.datetime)) =
        let fun pad w n = StringCvt.padLeft #"0" w (Int.toString n)
        in
          pad 4 (#year date) ^ "-" ^ pad 2 (#month date) ^ "-" ^ pad 2 (#day date)
          ^ "T" ^ pad 2 (#hour time) ^ ":" ^ pad 2 (#minute time) ^ ":"
          ^ pad 2 (#second time)
          ^ (if #nano time = 0 then "" else "+nano")
        end

  (* True when `f ()` raises Cookie.Invalid and nothing else. *)
  fun invalid f = (ignore (f ()); false) handle C.Invalid _ => true | _ => false
  fun dtInvalid f =
    (ignore (f ()); false) handle DateTime.Invalid _ => true | _ => false
  (* True when `f ()` returns without raising. *)
  fun total f = (ignore (f ()); true) handle _ => false

  (* A small deterministic generator (the linear congruential constants of
     Numerical Recipes), identical on both compilers because Word32
     arithmetic wraps. *)
  val seed = ref (0wx2545F491 : Word32.word)
  fun next () =
    ( seed := !seed * 0w1664525 + 0w1013904223
    ; Word32.toInt (Word32.>> (!seed, 0w8)) )
  fun pick v = Vector.sub (v, next () mod Vector.length v)

  val errNames =
    fn C.BadName => "BadName" | C.BadValue => "BadValue"
     | C.BadPath => "BadPath" | C.BadDomain => "BadDomain"
     | C.BadExpires => "BadExpires" | C.SecurePrefix => "SecurePrefix"
     | C.HostPrefix => "HostPrefix"
     | C.SameSiteNoneInsecure => "SameSiteNoneInsecure"
     | C.PairTooLong => "PairTooLong"
     | C.AttributeTooLong => "AttributeTooLong"
     | C.BadExtra => "BadExtra"
  fun errs c = String.concatWith "," (List.map errNames (C.validate c))
  fun errsExt (c, ex) = String.concatWith "," (List.map errNames (C.validateExt (c, ex)))

  fun rep n s = String.concat (List.tabulate (n, fn _ => s))
  fun checkBoolList name (expected, actual) =
    checkStringList name (List.map Bool.toString expected, List.map Bool.toString actual)

  (* ------------------------------------------------------------------ *)
  fun existingSurface () =
    let
      val () = section "parseCookie: further cases"
      val () = checkString "duplicate names are all kept, in order"
        ("[a=1, b=x, a=2]", showPairs (C.parseCookie "a=1; b=x; a=2"))
      val () = checkString "whitespace around '=' and ';' is trimmed"
        ("[a=1, b=2]", showPairs (C.parseCookie " a = 1 ;\tb= 2 "))
      val () = checkString "value keeps everything after the first '='"
        ("[k=a=b=c]", showPairs (C.parseCookie "k=a=b=c"))
      val () = checkString "empty segments are dropped"
        ("[a=1, b=2]", showPairs (C.parseCookie ";; a=1;  ;b=2;"))
      val () = checkString "empty name with a value is kept as it is"
        ("[=v]", showPairs (C.parseCookie "=v"))
      val () = checkString "quotes are part of the value"
        ("[q=\"x y\"]", showPairs (C.parseCookie "q=\"x y\""))

      val () = section "parseSetCookie: further cases"
      fun p s = showOpt (C.parseSetCookie s)
      val () = checkString "Expires is kept as text"
        (show (mk ("s", "1", NONE, NONE, NONE,
                   SOME "Wed, 09 Jun 2021 10:18:14 GMT", false, false, NONE)),
         p "s=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT")
      val () = checkString "Expires is not checked"
        (show (mk ("s", "1", NONE, NONE, NONE, SOME "whenever", false, false, NONE)),
         p "s=1; Expires=whenever")
      val () = checkString "SameSite=Lax"
        (show (mk ("a", "b", NONE, NONE, NONE, NONE, false, false, SOME C.Lax)),
         p "a=b; SameSite=Lax")
      val () = checkString "SameSite=None"
        (show (mk ("a", "b", NONE, NONE, NONE, NONE, false, false, SOME C.None)),
         p "a=b; SameSite=None")
      val () = checkString "unknown SameSite value gives NONE"
        (show (mk ("a", "b", NONE, NONE, NONE, NONE, false, false, NONE)),
         p "a=b; SameSite=Sometimes")
      val () = checkString "a later unknown SameSite clears an earlier one"
        (show (mk ("a", "b", NONE, NONE, NONE, NONE, false, false, NONE)),
         p "a=b; SameSite=Lax; SameSite=Sometimes")
      val () = checkString "unknown attributes are ignored"
        (show (mk ("a", "b", SOME "/", NONE, NONE, NONE, false, false, NONE)),
         p "a=b; Partitioned; Priority=High; Path=/; Version=1")
      val () = checkString "attribute names in any case"
        (show (mk ("a", "b", SOME "/x", SOME "h.example", SOME 9, NONE, true, true,
                   SOME C.Strict)),
         p "a=b; pAtH=/x; DOMAIN=h.example; MAX-AGE=9; SECURE; httponly; SAMESITE=sTrIcT")
      val () = checkString "whitespace around '=' and ';'"
        (show (mk ("a", "b", SOME "/p", NONE, SOME 7, NONE, false, false, NONE)),
         p " a = b ; Path = /p ;\tMax-Age = 7 ")
      val () = checkString "value containing '='"
        (show (mk ("a", "b=c==", NONE, NONE, NONE, NONE, false, false, NONE)),
         p "a=b=c==")
      val () = checkString "duplicate attributes: the last wins"
        (show (mk ("a", "b", SOME "/2", SOME "two.example", NONE, NONE, false, false,
                   SOME C.Lax)),
         p "a=b; Path=/1; Domain=one.example; SameSite=Strict; Path=/2; Domain=two.example; SameSite=Lax")
      val () = checkString "Path and Domain are kept as received"
        (show (mk ("a", "b", SOME "", SOME ".Example.COM", NONE, NONE, false, false, NONE)),
         p "a=b; Path; Domain=.Example.COM")
      val () = checkString "Secure with a value still sets the flag"
        (show (mk ("a", "b", NONE, NONE, NONE, NONE, true, true, NONE)),
         p "a=b; Secure=no; HttpOnly=0")
      val () = checkString "empty value"
        (show (mk ("a", "", NONE, NONE, NONE, NONE, false, false, NONE)), p "a=")

      (* Field-wise round trip over a table of cookies. *)
      val table : sc list =
        [ mk ("a", "b", NONE, NONE, NONE, NONE, false, false, NONE)
        , mk ("sid", "0123456789abcdef", SOME "/", SOME "shop.example", SOME 3600,
              NONE, true, true, SOME C.Lax)
        , mk ("t", "", SOME "/a/b", NONE, SOME 0, SOME "Thu, 01 Jan 1970 00:00:00 GMT",
              false, true, SOME C.Strict)
        , mk ("neg", "x=y", NONE, SOME "a.b.example", SOME ~86400, NONE, true, false,
              SOME C.None)
        , mk ("big", "v", NONE, NONE, SOME 2147483647, NONE, false, false, NONE)
        , mk ("small", "v", NONE, NONE, SOME (~2147483647 - 1), NONE, false, false, NONE)
        , mk ("d", "two words", SOME "/p q", NONE, NONE,
              SOME "Tue, 29 Feb 2000 23:59:59 GMT", false, false, NONE) ]
      val () = List.app
        (fn c => checkString ("round trip: " ^ #name c)
                   (show c, showOpt (C.parseSetCookie (C.build c))))
        table

      val () = section "httpDate: weekdays and months"
      val () = checkStringList "seven consecutive days"
        ([ "Sun, 01 Jan 2023 00:00:00 GMT", "Mon, 02 Jan 2023 00:00:00 GMT"
         , "Tue, 03 Jan 2023 00:00:00 GMT", "Wed, 04 Jan 2023 00:00:00 GMT"
         , "Thu, 05 Jan 2023 00:00:00 GMT", "Fri, 06 Jan 2023 00:00:00 GMT"
         , "Sat, 07 Jan 2023 00:00:00 GMT" ],
         List.tabulate (7, fn i =>
           C.httpDate { year = 2023, month = 1, day = i + 1 } (0, 0, 0)))
      val () = checkStringList "twelve months"
        ([ "Fri, 15 Jan 2021 12:00:00 GMT", "Mon, 15 Feb 2021 12:00:00 GMT"
         , "Mon, 15 Mar 2021 12:00:00 GMT", "Thu, 15 Apr 2021 12:00:00 GMT"
         , "Sat, 15 May 2021 12:00:00 GMT", "Tue, 15 Jun 2021 12:00:00 GMT"
         , "Thu, 15 Jul 2021 12:00:00 GMT", "Sun, 15 Aug 2021 12:00:00 GMT"
         , "Wed, 15 Sep 2021 12:00:00 GMT", "Fri, 15 Oct 2021 12:00:00 GMT"
         , "Mon, 15 Nov 2021 12:00:00 GMT", "Wed, 15 Dec 2021 12:00:00 GMT" ],
         List.tabulate (12, fn i =>
           C.httpDate { year = 2021, month = i + 1, day = 15 } (12, 0, 0)))
      val () = checkString "single-digit day and fields are padded"
        ("Sat, 01 Jan 2000 01:02:03 GMT",
         C.httpDate { year = 2000, month = 1, day = 1 } (1, 2, 3))
      val () = checkString "29 Feb of a leap year"
        ("Thu, 29 Feb 2024 00:00:00 GMT",
         C.httpDate { year = 2024, month = 2, day = 29 } (0, 0, 0))
      val () = checkBool "29 Feb of a common year raises DateTime.Invalid"
        (true, dtInvalid (fn () => C.httpDate { year = 2023, month = 2, day = 29 } (0, 0, 0)))
      val () = checkBool "day 0 raises DateTime.Invalid"
        (true, dtInvalid (fn () => C.httpDate { year = 2023, month = 5, day = 0 } (0, 0, 0)))

      val () = section "SignedCookie.read: malformed tokens"
      val key = "k1"
      val tok = #value (S.sign { key = key, name = "auth", value = "user-42" })
      fun rd v = S.read { key = key, name = "auth" } [("auth", v)]
      val dot = valOf (CharVector.findi (fn (_, c) => c = #".") tok)
      val payload = String.substring (tok, 0, #1 dot)
      val mac = String.extract (tok, #1 dot + 1, NONE)
      val () = checkBool "issued token reads" (true, rd tok = SOME "user-42")
      val () = checkBool "no '.' at all" (true, rd (payload ^ mac) = NONE)
      val () = checkBool "payload only" (true, rd payload = NONE)
      val () = checkBool "empty MAC" (true, rd (payload ^ ".") = NONE)
      val () = checkBool "truncated MAC"
        (true, rd (payload ^ "." ^ String.substring (mac, 0, size mac - 1)) = NONE)
      val flipped =
        (if String.sub (mac, 0) = #"A" then "B" else "A") ^ String.extract (mac, 1, NONE)
      val () = checkBool "altered MAC" (true, rd (payload ^ "." ^ flipped) = NONE)
      val () = checkBool "a second '.'" (true, rd (tok ^ ".x") = NONE)
      val () = checkBool "empty token" (true, rd "" = NONE)
      val () = checkBool "payload that is not Base64" (true, rd ("!!!." ^ mac) = NONE)
      val () = checkBool "read looks at the first pair of that name only"
        (true, S.read { key = key, name = "auth" } [("auth", "junk"), ("auth", tok)] = NONE)
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun helpers () =
    let
      val () = section "sameSite names"
      val () = checkStringList "toString"
        (["Strict", "Lax", "None"],
         List.map C.sameSiteToString [C.Strict, C.Lax, C.None])
      val () = checkStringList "fromString, any case"
        (["SOME(Strict)", "SOME(Lax)", "SOME(None)", "SOME(Strict)", "NONE", "NONE", "NONE"],
         List.map (ssStr o C.sameSiteFromString)
           ["Strict", "lax", "NONE", "sTRICT", "", " Lax", "Laxx"])

      val () = section "updaters"
      val base = C.cookie "n" "v"
      val () = checkString "withValue"
        (show (mk ("n", "w", NONE, NONE, NONE, NONE, false, false, NONE)),
         show (C.withValue "w" base))
      val () = checkString "withPath"
        (show (mk ("n", "v", SOME "/p", NONE, NONE, NONE, false, false, NONE)),
         show (C.withPath "/p" base))
      val () = checkString "withDomain"
        (show (mk ("n", "v", NONE, SOME "d.example", NONE, NONE, false, false, NONE)),
         show (C.withDomain "d.example" base))
      val () = checkString "withMaxAge"
        (show (mk ("n", "v", NONE, NONE, SOME ~3, NONE, false, false, NONE)),
         show (C.withMaxAge ~3 base))
      val () = checkString "withSecure"
        (show (mk ("n", "v", NONE, NONE, NONE, NONE, true, false, NONE)),
         show (C.withSecure true base))
      val () = checkString "withHttpOnly"
        (show (mk ("n", "v", NONE, NONE, NONE, NONE, false, true, NONE)),
         show (C.withHttpOnly true base))
      val () = checkString "withSameSite"
        (show (mk ("n", "v", NONE, NONE, NONE, NONE, false, false, SOME C.None)),
         show (C.withSameSite C.None base))
      val dt : DateTime.datetime =
        { date = { year = 2031, month = 7, day = 4 }
        , time = { hour = 5, minute = 6, second = 7, nano = 999999999 } }
      val () = checkString "withExpires"
        (show (mk ("n", "v", NONE, NONE, NONE, SOME "Fri, 04 Jul 2031 05:06:07 GMT",
                   false, false, NONE)),
         show (C.withExpires dt base))
      val every =
        C.withSameSite C.Strict (C.withHttpOnly true (C.withSecure true
          (C.withExpires dt (C.withMaxAge 60 (C.withDomain "d.example"
            (C.withPath "/" (C.withValue "w" base)))))))
      val () = checkString "each updater leaves the other fields alone"
        (show (mk ("n", "w", SOME "/", SOME "d.example", SOME 60,
                   SOME "Fri, 04 Jul 2031 05:06:07 GMT", true, true, SOME C.Strict)),
         show every)
      val () = checkString "withValue on a cookie with every attribute"
        (show (mk ("n", "z", SOME "/", SOME "d.example", SOME 60,
                   SOME "Fri, 04 Jul 2031 05:06:07 GMT", true, true, SOME C.Strict)),
         show (C.withValue "z" every))
      val () = checkString "flags can be cleared again"
        (show (C.withSameSite C.Strict (C.withExpires dt (C.withMaxAge 60
                 (C.withDomain "d.example" (C.withPath "/" (C.withValue "w" base)))))),
         show (C.withSecure false (C.withHttpOnly false every)))
      val () = checkString "built"
        ("n=w; Path=/; Domain=d.example; Max-Age=60; Expires=Fri, 04 Jul 2031 05:06:07 GMT; Secure; HttpOnly; SameSite=Strict",
         C.build every)

      val () = section "expire"
      val () = checkString "record"
        (show (mk ("sid", "", NONE, NONE, SOME 0, SOME "Thu, 01 Jan 1970 00:00:00 GMT",
                   false, false, NONE)),
         show (C.expire "sid"))
      val () = checkString "built with a path"
        ("sid=; Path=/app; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
         C.build (C.withPath "/app" (C.expire "sid")))
      val () = checkString "its Expires is the epoch"
        ("1970-01-01T00:00:00", showDt (C.expiresAt (C.expire "sid")))
      val () = checkString "its Expires is what httpDateOfEpoch 0 writes"
        (C.httpDateOfEpoch 0, valOf (#expires (C.expire "sid")))
      val () = checkString "it passes validate" ("", errs (C.expire "sid"))

      val () = section "httpDateOf / httpDateOfEpoch"
      val () = checkString "httpDateOf drops the nanoseconds"
        ("Fri, 04 Jul 2031 05:06:07 GMT", C.httpDateOf dt)
      val () = checkBool "httpDateOf: invalid time"
        (true, dtInvalid (fn () => C.httpDateOf
           { date = #date dt, time = { hour = 24, minute = 0, second = 0, nano = 0 } }))
      val () = checkBool "httpDateOf: invalid nanoseconds"
        (true, dtInvalid (fn () => C.httpDateOf
           { date = #date dt, time = { hour = 1, minute = 0, second = 0, nano = ~1 } }))
      val () = checkBool "httpDateOf: invalid date"
        (true, dtInvalid (fn () => C.httpDateOf
           { date = { year = 2031, month = 2, day = 30 }, time = DateTime.midnight }))
      val () = checkBool "httpDateOf: year 10000"
        (true, dtInvalid (fn () => C.httpDateOf
           { date = { year = 10000, month = 1, day = 1 }, time = DateTime.midnight }))
      val () = checkStringList "httpDateOfEpoch"
        ([ "Thu, 01 Jan 1970 00:00:00 GMT", "Wed, 31 Dec 1969 23:59:59 GMT"
         , "Sun, 09 Sep 2001 01:46:40 GMT", "Fri, 13 Feb 2009 23:31:30 GMT"
         , "Tue, 19 Jan 2038 03:14:07 GMT", "Tue, 29 Feb 2000 00:00:00 GMT"
         , "Fri, 31 Dec 9999 23:59:59 GMT", "Sat, 01 Jan 0000 00:00:00 GMT" ],
         List.map C.httpDateOfEpoch
           [0, ~1, 1000000000, 1234567890, 2147483647, 951782400,
            253402300799, ~62167219200])
      val () = checkBool "one second past year 9999"
        (true, dtInvalid (fn () => C.httpDateOfEpoch 253402300800))
      val () = checkBool "one second before year 0"
        (true, dtInvalid (fn () => C.httpDateOfEpoch ~62167219201))
      val huge : LargeInt.int = 1000000000000 * 1000000000000 * 1000000000000
      val () = checkBool "10^36" (true, dtInvalid (fn () => C.httpDateOfEpoch huge))
      val () = checkBool "-10^36" (true, dtInvalid (fn () => C.httpDateOfEpoch (~huge)))

      val () = section "buildCookieHeader / lookup / unquote"
      val () = checkString "two pairs"
        ("a=1; b=2", C.buildCookieHeader [("a", "1"), ("b", "2")])
      val () = checkString "no pairs" ("", C.buildCookieHeader [])
      val () = checkString "empty value" ("flag=", C.buildCookieHeader [("flag", "")])
      val () = checkString "inverse of parseCookie"
        ("[a=1, b=x=y, a=2]",
         showPairs (C.parseCookie
           (C.buildCookieHeader [("a", "1"), ("b", "x=y"), ("a", "2")])))
      val () = checkBool "';' in a value raises Invalid"
        (true, invalid (fn () => C.buildCookieHeader [("a", "1"), ("b", "2; c=3")]))
      val () = checkBool "CR LF in a value raises Invalid"
        (true, invalid (fn () => C.buildCookieHeader [("a", "1\r\nX: y")]))
      val () = checkBool "empty name raises Invalid"
        (true, invalid (fn () => C.buildCookieHeader [("", "1")]))
      val () = checkBool "'=' in a name raises Invalid"
        (true, invalid (fn () => C.buildCookieHeader [("a=b", "1")]))
      val pairs = [("a", "1"), ("b", "x"), ("a", "2"), ("A", "3")]
      val () = checkString "lookup: first of that name" ("SOME(1)", optStr (C.lookup "a" pairs))
      val () = checkString "lookup: names are case-sensitive"
        ("SOME(3)", optStr (C.lookup "A" pairs))
      val () = checkString "lookup: absent" ("NONE", optStr (C.lookup "c" pairs))
      val () = checkString "lookup: empty list" ("NONE", optStr (C.lookup "a" []))
      val () = checkStringList "lookupAll: in order" (["1", "2"], C.lookupAll "a" pairs)
      val () = checkStringList "lookupAll: absent" ([], C.lookupAll "zz" pairs)
      val () = checkStringList "unquote"
        (["abc", "", "a\"b", "\"", "\"abc", "abc\"", "abc", "", "\"x\""],
         List.map C.unquote
           ["\"abc\"", "\"\"", "\"a\"b\"", "\"", "\"abc", "abc\"", "abc", "", "\"\"x\"\""])

      val () = section "encodeValue / decodeValue"
      val () = checkString "cookie-octets pass through"
        ("abcXYZ019!#$&'()*+-./:<=>?@[]^_`{|}~",
         C.encodeValue "abcXYZ019!#$&'()*+-./:<=>?@[]^_`{|}~")
      val () = checkString "space, quote, comma, semicolon, backslash, percent"
        ("%20%22%2C%3B%5C%25", C.encodeValue " \",;\\%")
      val () = checkString "control and non-ASCII bytes"
        ("%00%0D%0A%7F%80%C3%A9%FF", C.encodeValue "\000\r\n\127\128\195\169\255")
      val () = checkString "mixed" ("a%20b%3B%20Path=/", C.encodeValue "a b; Path=/")
      val () = checkString "empty" ("", C.encodeValue "")
      val () = checkString "decode" ("SOME(a b; Path=/)", optStr (C.decodeValue "a%20b%3B%20Path=/"))
      val () = checkString "decode: lower-case hex"
        ("SOME(\195\169)", optStr (C.decodeValue "%c3%a9"))
      val () = checkString "decode: '+' is not a space" ("SOME(a+b)", optStr (C.decodeValue "a+b"))
      val () = checkString "decode: no escapes" ("SOME(plain)", optStr (C.decodeValue "plain"))
      val () = checkStringList "decode: malformed escapes"
        (["NONE", "NONE", "NONE", "NONE", "NONE", "NONE"],
         List.map (optStr o C.decodeValue) ["%", "%4", "a%", "%G0", "%0G", "ab%2"])
      val () = checkString "decode: '%' then an escape" ("NONE", optStr (C.decodeValue "%%41"))
      val allBytes = CharVector.tabulate (256, Char.chr)
      val enc = C.encodeValue allBytes
      val () = checkBool "every byte round-trips"
        (true, C.decodeValue enc = SOME allBytes)
      val () = checkInt "89 of the 256 bytes need no escape"
        (89 + 167 * 3, size enc)
      val () = checkString "an encoded value passes validate"
        ("", errs (C.cookie "n" enc))
      val () = checkBool "and builds"
        (true, total (fn () => C.build (C.cookie "n" enc)))
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun dates () =
    let
      val () = section "parseCookieDate"
      fun d s = showDt (C.parseCookieDate s)
      (* The three spellings of one instant given in RFC 7231 7.1.1.1. *)
      val () = checkString "IMF-fixdate"
        ("1994-11-06T08:49:37", d "Sun, 06 Nov 1994 08:49:37 GMT")
      val () = checkString "RFC 850 form"
        ("1994-11-06T08:49:37", d "Sunday, 06-Nov-94 08:49:37 GMT")
      val () = checkString "asctime form"
        ("1994-11-06T08:49:37", d "Sun Nov  6 08:49:37 1994")
      val () = checkString "parts in another order"
        ("2031-07-04T05:06:07", d "05:06:07 2031 jul 4")
      val () = checkString "month name in any case, with trailing letters"
        ("2031-07-04T05:06:07", d "4 JULY 2031 05:06:07")
      val () = checkString "single-digit time fields"
        ("2031-07-04T05:06:07", d "4 Jul 2031 5:6:7")
      val () = checkString "trailing text after day and year"
        ("2031-07-04T05:06:07", d "4th Jul 2031AD 05:06:07")
      val () = checkString "trailing text after the time"
        ("2031-07-04T05:06:07", d "4 Jul 2031 05:06:07pm")
      val () = checkString "the weekday is not checked"
        ("2031-07-04T05:06:07", d "Mon, 04 Jul 2031 05:06:07 GMT")
      val () = checkString "the zone is not applied"
        ("2031-07-04T05:06:07", d "Fri, 04 Jul 2031 05:06:07 +0200")
      val () = checkString "many kinds of delimiter"
        ("2031-07-04T05:06:07", d "\t(4)/[Jul]{2031}<05:06:07>;")
      val () = checkString "first match of each kind wins"
        ("2031-07-04T05:06:07", d "4 Jul 2031 05:06:07 9 Aug 2040 01:02:03")
      val () = checkString "a second time-like token is tried as a day"
        ("2031-07-01T05:06:07", d "05:06:07 01:02:03 4 Jul 2031")
      (* The delimiter set of section 5.1.1, byte by byte: a date whose
         parts are separated by the byte parses exactly when the byte is a
         delimiter. *)
      fun isDelimiter n =
        n = 9 orelse (n >= 32 andalso n <= 47) orelse (n >= 59 andalso n <= 64)
        orelse (n >= 91 andalso n <= 96) orelse (n >= 123 andalso n <= 126)
      fun separates n =
        let val c = String.str (Char.chr n)
        in isSome (C.parseCookieDate ("4" ^ c ^ "Jul" ^ c ^ "2031" ^ c ^ "05:06:07")) end
      val wrong = List.filter (fn n => separates n <> isDelimiter n) (List.tabulate (256, fn n => n))
      val () = checkIntList "each of the 256 bytes is a delimiter or not, as specified" ([], wrong)
      val () = checkIntList "spot checks of that table"
        ([1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0],
         List.map (fn c => if separates (Char.ord c) then 1 else 0)
           [#"\t", #" ", #";", #"@", #"~", #"\n", #":", #"0", #"A", #"z", #"\127"])
      val () = checkString "two-digit year 70 is 1970" ("1970-01-01T00:00:00", d "1 Jan 70 0:0:0")
      val () = checkString "two-digit year 99 is 1999" ("1999-12-31T23:59:59", d "31 Dec 99 23:59:59")
      val () = checkString "two-digit year 69 is 2069" ("2069-01-01T00:00:00", d "1 Jan 69 0:0:0")
      val () = checkString "two-digit year 00 is 2000"
        ("2000-02-29T00:00:00", d "29 Feb 00 00:00:00")
      val () = checkString "a second day-like token is the year"
        ("2021-03-04T00:00:00", d "04 Mar 21 00:00:00")
      val () = checkString "three-digit year below 1601 is rejected" ("NONE", d "1 Jan 999 0:0:0")
      val () = checkString "year 1600 is rejected" ("NONE", d "1 Jan 1600 0:0:0")
      val () = checkString "year 1601 is accepted" ("1601-01-01T00:00:00", d "1 Jan 1601 0:0:0")
      val () = checkString "year 9999" ("9999-12-31T23:59:59", d "31 Dec 9999 23:59:59")
      val () = checkString "five-digit year is not a year" ("NONE", d "1 Jan 10000 0:0:0")
      val () = checkString "hour 24" ("NONE", d "1 Jan 2031 24:00:00")
      val () = checkString "minute 60" ("NONE", d "1 Jan 2031 00:60:00")
      val () = checkString "second 60" ("NONE", d "1 Jan 2031 00:00:60")
      val () = checkString "last second of a day" ("2031-01-01T23:59:59", d "1 Jan 2031 23:59:59")
      val () = checkString "day 0" ("NONE", d "0 Jan 2031 00:00:00")
      val () = checkString "day 32" ("NONE", d "32 Jan 2031 00:00:00")
      val () = checkString "30 Feb does not exist" ("NONE", d "30 Feb 2032 00:00:00")
      val () = checkString "29 Feb of a common year" ("NONE", d "29 Feb 2031 00:00:00")
      val () = checkString "29 Feb of a leap year" ("2032-02-29T00:00:00", d "29 Feb 2032 00:00:00")
      val () = checkString "31 Apr does not exist" ("NONE", d "31 Apr 2031 00:00:00")
      val () = checkString "no time" ("NONE", d "4 Jul 2031")
      val () = checkString "no day" ("NONE", d "Jul 2031 05:06:07")
      val () = checkString "no month" ("NONE", d "4 2031 05:06:07")
      val () = checkString "no year" ("NONE", d "4 Jul 05:06:07")
      val () = checkString "empty" ("NONE", d "")
      val () = checkString "only delimiters" ("NONE", d " ,;-/ ")
      val () = checkString "time with two fields is not a time" ("NONE", d "4 Jul 2031 05:06")
      val () = checkString "three-digit time field is not a time" ("NONE", d "4 Jul 2031 005:06:07")
      val () = checkString "three-digit seconds is not a time" ("NONE", d "4 Jul 2031 05:06:007")
      val () = checkString "unknown month" ("NONE", d "4 Jly 2031 05:06:07")
      val () = checkString "ISO 8601 is not a cookie date" ("NONE", d "2031-07-04T05:06:07Z")
      val () = checkString "bytes above 127 are token characters"
        ("2031-07-04T05:06:07", d "\255\254 4 Jul 2031 05:06:07 \128")

      (* Every date httpDateOfEpoch writes must read back as the same
         instant. *)
      val step : LargeInt.int = 86400 * 37 + 3600 * 5 + 60 * 7 + 11
      val first : LargeInt.int = ~11644473600   (* 1601-01-01T00:00:00Z *)
      fun roundTrips (i, n : LargeInt.int, ok) =
        if i = 0 then ok
        else
          let
            val back =
              case C.parseCookieDate (C.httpDateOfEpoch n) of
                  SOME dt => DateTime.toEpochSecond dt = n
                | NONE => false
          in
            roundTrips (i - 1, n + step * LargeInt.fromInt (1 + next () mod 50), ok andalso back)
          end
      val () = checkBool "3000 instants from 1601 on read back"
        (true, roundTrips (3000, first, true))
      val () = checkString "the first instant is 1601-01-01"
        ("Mon, 01 Jan 1601 00:00:00 GMT", C.httpDateOfEpoch first)

      val () = section "expiresAt"
      val () = checkString "absent" ("NONE", showDt (C.expiresAt (C.cookie "a" "b")))
      val () = checkString "a cookie date"
        ("2031-07-04T05:06:07",
         showDt (C.expiresAt (valOf (C.parseSetCookie
           "a=b; Expires=Fri, 04-Jul-31 05:06:07 GMT"))))
      val () = checkString "not a cookie date"
        ("NONE", showDt (C.expiresAt (valOf (C.parseSetCookie "a=b; Expires=soon"))))
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun validation () =
    let
      val () = section "validate"
      val good = mk ("sid", "abc123", SOME "/", SOME "shop.example", SOME 60,
                     SOME "Fri, 04 Jul 2031 05:06:07 GMT", true, true, SOME C.Lax)
      val () = checkString "a well-formed cookie" ("", errs good)
      val () = checkString "a bare cookie" ("", errs (C.cookie "a" "b"))
      val () = checkString "empty value is legal" ("", errs (C.cookie "a" ""))
      fun nameErr n = errs (C.cookie n "v")
      val () = checkStringList "bad names"
        (List.tabulate (9, fn _ => "BadName"),
         List.map nameErr ["", "a b", "a=b", "a;b", "a,b", "a\"b", "a(b)", "a\tb", "caf\195\169"])
      val () = checkStringList "good names"
        (["", "", ""], List.map nameErr ["a", "A-b_c.d~e", "!#$%&'*+^`|"])
      fun valueErr v = errs (C.cookie "n" v)
      val () = checkStringList "bad values"
        (List.tabulate (10, fn _ => "BadValue"),
         List.map valueErr ["a b", "a,b", "a;b", "a\\b", "a\"b", "\"a", "a\"", "\"", "a\nb",
                            "\195\169"])
      val () = checkStringList "good values"
        (["", "", "", ""], List.map valueErr ["a=b", "\"quoted\"", "\"\"", "a/b:c?d"])
      fun pathErr p = errs (C.withPath p (C.cookie "n" "v"))
      val () = checkStringList "paths"
        (["", "", "BadPath", "BadPath", "BadPath", "BadPath", "BadPath"],
         List.map pathErr ["/", "/a b/c,d", "", "relative", "/a;b", "/a\127", "/\195\169"])
      fun domErr d = errs (C.withDomain d (C.cookie "n" "v"))
      val () = checkStringList "good domains"
        (["", "", "", "", ""],
         List.map domErr ["example.com", "localhost", "a-b.c-d.example", "127.0.0.1",
                          rep 63 "a" ^ ".example"])
      val () = checkStringList "bad domains"
        (List.tabulate (11, fn _ => "BadDomain"),
         List.map domErr ["", ".example.com", "example.com.", "a..b", "-a.example",
                          "a-.example", "a_b.example", "a b.example", "a.example/",
                          rep 64 "a" ^ ".example", "ex\195\164mple.com"])
      val () = checkString "a domain of 253 bytes"
        ("", domErr (rep 63 (rep 3 "a" ^ ".") ^ "b"))
      val () = checkString "a domain of 254 bytes"
        ("BadDomain", domErr (rep 63 (rep 3 "a" ^ ".") ^ "bb"))
      fun expErr e = errs (mk ("n", "v", NONE, NONE, NONE, SOME e, false, false, NONE))
      val () = checkStringList "Expires"
        (["", "BadExpires", "BadExpires", "BadExpires", "BadExpires", "BadExpires", "BadExpires"],
         List.map expErr
           [ "Fri, 04 Jul 2031 05:06:07 GMT"
           , "Thu, 04 Jul 2031 05:06:07 GMT"       (* wrong weekday *)
           , "Friday, 04-Jul-31 05:06:07 GMT"      (* a cookie date, not IMF *)
           , "Fri, 4 Jul 2031 05:06:07 GMT"        (* day not padded *)
           , "Fri, 04 Jul 2031 05:06:07 UTC"
           , "Fri, 04 Jul 2031 05:06:07 GMT "
           , "" ])
      val () = checkString "__Secure- without Secure"
        ("SecurePrefix", errs (C.cookie "__Secure-id" "v"))
      val () = checkString "__Secure- with Secure"
        ("", errs (C.withSecure true (C.cookie "__Secure-id" "v")))
      val () = checkString "the prefix is matched in any case"
        ("SecurePrefix", errs (C.cookie "__SECURE-id" "v"))
      val () = checkString "a name that merely contains the prefix"
        ("", errs (C.cookie "x__Secure-id" "v"))
      val host = C.withPath "/" (C.withSecure true (C.cookie "__Host-id" "v"))
      val () = checkString "__Host- done right" ("", errs host)
      val () = checkString "__Host- without Secure"
        ("HostPrefix", errs (C.withSecure false host))
      val () = checkString "__Host- with a Domain"
        ("HostPrefix", errs (C.withDomain "a.example" host))
      val () = checkString "__Host- with another Path"
        ("HostPrefix", errs (C.withPath "/app" host))
      val () = checkString "__Host- without a Path"
        ("HostPrefix", errs (C.withSecure true (C.cookie "__host-id" "v")))
      val () = checkString "SameSite=None without Secure"
        ("SameSiteNoneInsecure", errs (C.withSameSite C.None (C.cookie "a" "b")))
      val () = checkString "SameSite=None with Secure"
        ("", errs (C.withSecure true (C.withSameSite C.None (C.cookie "a" "b"))))
      val () = checkString "SameSite=Lax without Secure"
        ("", errs (C.withSameSite C.Lax (C.cookie "a" "b")))
      val () = checkString "name and value of 4096 bytes"
        ("", errs (C.cookie "abcd" (rep 4092 "x")))
      val () = checkString "name and value of 4097 bytes"
        ("PairTooLong", errs (C.cookie "abcd" (rep 4093 "x")))
      val () = checkString "a Path of 1024 bytes"
        ("", errs (C.withPath ("/" ^ rep 1023 "p") (C.cookie "a" "b")))
      val () = checkString "a Path of 1025 bytes"
        ("AttributeTooLong", errs (C.withPath ("/" ^ rep 1024 "p") (C.cookie "a" "b")))
      (* Max-Age is outside validate: zero and negative values delete a
         cookie, although the grammar of 4.1.1 has no such number. *)
      val () = checkStringList "Max-Age is not checked"
        (["", "", "", ""],
         List.map (fn a => errs (C.withMaxAge a (C.cookie "n" "v")))
           [0, ~5, 1, ~2147483647 - 1])
      val () = checkString "so a deletion cookie passes buildChecked"
        ("SOME(sid=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT)",
         optStr (C.buildChecked (C.expire "sid")))
      val () = checkString "an Expires of 1024 bytes"
        ("BadExpires", expErr (rep 1024 "x"))
      val () = checkString "an Expires of 1025 bytes"
        ("BadExpires,AttributeTooLong", expErr (rep 1025 "x"))
      val () = checkString "a Domain of 1025 bytes"
        ("BadDomain,AttributeTooLong", domErr (rep 1025 "d"))
      (* httpDate writes years a user agent refuses (below 1601) or reads
         as another year (0000-0099); validate reports them. *)
      fun yearErr y =
        expErr (C.httpDate { year = y, month = 3, day = 1 } (0, 0, 0))
      val () = checkStringList "Expires written by httpDate, by year"
        (["BadExpires", "BadExpires", "BadExpires", "BadExpires", "BadExpires", "", "", ""],
         List.map yearErr [0, 50, 99, 1500, 1600, 1601, 1970, 9999])
      val () = checkString "a year of 0050 would be read as 2050"
        ("2050-03-01T00:00:00",
         showDt (C.parseCookieDate (C.httpDate { year = 50, month = 3, day = 1 } (0, 0, 0))))
      (* The documented limits of reading back a cookie validate accepts. *)
      val spaced = C.withPath "/a " (C.cookie "n" "v")
      val () = checkString "a Path ending in a space is accepted" ("", errs spaced)
      val () = checkStringList "but is read back without the space"
        (["SOME(/a)", "SOME(/a)"],
         [ optStr (Option.mapPartial #path (C.parseSetCookie (C.build spaced)))
         , optStr (Option.mapPartial #path (C.parseSetCookieRfc (C.build spaced))) ])
      val upper = C.withDomain "EXAMPLE.COM" (C.cookie "n" "v")
      val () = checkString "an upper-case Domain is accepted" ("", errs upper)
      val () = checkStringList "and is lower-cased by parseSetCookieRfc only"
        (["SOME(EXAMPLE.COM)", "SOME(example.com)"],
         [ optStr (Option.mapPartial #domain (C.parseSetCookie (C.build upper)))
         , optStr (Option.mapPartial #domain (C.parseSetCookieRfc (C.build upper))) ])
      (* Where int is wider than 32 bits, a Max-Age beyond that range is
         accepted, dropped by one parser and clamped by the other. With a
         32-bit int there is no such value and the check holds trivially. *)
      fun beyond () =
        let
          val big = C.withMaxAge (Int.fromLarge (IntInf.pow (2, 32))) (C.cookie "n" "v")
        in
          List.null (C.validate big)
          andalso Option.map #maxAge (C.parseSetCookie (C.build big)) = SOME NONE
          andalso Option.map #maxAge (C.parseSetCookieRfc (C.build big))
                  = SOME (SOME 2147483647)
        end
      val () = checkBool "a Max-Age beyond 32 bits does not read back"
        (true,
         case Int.precision of
             SOME p => p <= 32 orelse beyond ()
           | NONE => beyond ())
      val () = checkString "every error at once, in constructor order"
        ("BadName,BadValue,BadPath,BadDomain,BadExpires,SecurePrefix,SameSiteNoneInsecure,PairTooLong,AttributeTooLong",
         errs (mk ("__Secure-a b", rep 4097 " ", SOME (rep 1025 "p"), SOME "-", NONE,
                   SOME "x", false, false, SOME C.None)))
      val () = checkBool "errorToString gives eleven different texts"
        (true,
         let
           val all = List.map C.errorToString
             [ C.BadName, C.BadValue, C.BadPath, C.BadDomain, C.BadExpires
             , C.SecurePrefix, C.HostPrefix, C.SameSiteNoneInsecure
             , C.PairTooLong, C.AttributeTooLong, C.BadExtra ]
           fun distinct [] = true
             | distinct (x :: xs) = not (List.exists (fn y => y = x) xs) andalso distinct xs
         in
           distinct all andalso List.all (fn s => s <> "") all
         end)

      val () = section "buildChecked"
      val () = checkString "a well-formed cookie is built"
        ("SOME(" ^ C.build good ^ ")", optStr (C.buildChecked good))
      val () = checkString "a space in the value"
        ("NONE", optStr (C.buildChecked (C.cookie "a" "two words")))
      val () = checkString "which build alone lets through"
        ("a=two words", C.build (C.cookie "a" "two words"))
      val () = checkString "an injection attempt"
        ("NONE", optStr (C.buildChecked (C.cookie "a" "v; Domain=other.example")))
      val () = checkString "an encoded value is accepted"
        ("SOME(a=two%20words%3B)",
         optStr (C.buildChecked (C.cookie "a" (C.encodeValue "two words;"))))
      val () = checkString "a prefix rule"
        ("NONE", optStr (C.buildChecked (C.cookie "__Host-a" "b")))
      (* buildChecked promises an option: nothing may escape. *)
      val hostile =
        [ C.cookie "" "", C.cookie "a\000" "\r\n", C.cookie (rep 5000 "=") (rep 5000 ";")
        , mk ("a", "b", SOME "\n", SOME "\n", SOME (~2147483647 - 1), SOME "\n", true, true,
              SOME C.None)
        , mk ("a", "b", NONE, NONE, NONE, SOME "99 Jan 9999 99:99:99", false, false, NONE)
        , mk ("a", "b", NONE, NONE, NONE, SOME "31 Dec 9999 23:59:59", false, false, NONE) ]
      val () = checkBool "hostile records give NONE without raising"
        (true, List.all (fn c => (C.buildChecked c = NONE) handle _ => false) hostile)
      val () = checkBool "validate does not raise on them"
        (true, List.all (fn c => total (fn () => C.validate c)) hostile)
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun extended () =
    let
      val () = section "parseSetCookieExt / buildExt"
      fun px s = showExt (C.parseSetCookieExt s)
      val () = checkString "unknown attributes are returned in order"
        (show (mk ("a", "b", SOME "/", NONE, NONE, NONE, true, false, NONE))
         ^ " + [Partitioned=, Priority=High, Version=1]",
         px "a=b; Partitioned; Path=/; Priority=High; Secure; Version=1")
      val () = checkString "names keep their case and are trimmed"
        (show (C.cookie "a" "b") ^ " + [pRiOrItY=low, X=y z]",
         px "a=b;  pRiOrItY = low ;X= y z ")
      val () = checkString "a repeated unknown attribute is kept twice"
        (show (C.cookie "a" "b") ^ " + [P=1, P=2]", px "a=b; P=1; P=2")
      val () = checkString "invalid known attributes are not extras"
        (show (C.cookie "a" "b") ^ " + []", px "a=b; Max-Age=soon; SameSite=Sometimes")
      val () = checkString "segments with an empty name are skipped"
        (show (C.cookie "a" "b") ^ " + [k=v]", px "a=b;; =x; ;k=v;")
      val () = checkString "no pair" ("NONE", px "Partitioned; Secure")
      val () = checkString "empty name" ("NONE", px "=b; Partitioned")
      val () = checkString "the record is the lenient one"
        (show (mk ("a", "b", SOME "", SOME ".Example.COM", NONE, NONE, false, false, NONE))
         ^ " + []",
         px "a=b; Path; Domain=.Example.COM; Max-Age=99999999999")

      val c = C.withSecure true (C.withPath "/" (C.cookie "a" "b"))
      val () = checkString "buildExt"
        ("a=b; Path=/; Secure; Partitioned; Priority=High",
         C.buildExt (c, [("Partitioned", ""), ("Priority", "High")]))
      val () = checkString "buildExt with no extras is build"
        (C.build c, C.buildExt (c, []))
      val () = checkString "round trip"
        (show c ^ " + [Partitioned=, Priority=High]",
         px (C.buildExt (c, [("Partitioned", ""), ("Priority", "High")])))
      fun bad ex = invalid (fn () => C.buildExt (c, ex))
      val () = checkBool "empty extra name" (true, bad [("", "v")])
      val () = checkBool "'=' in an extra name" (true, bad [("a=b", "v")])
      val () = checkBool "';' in an extra name" (true, bad [("a;b", "")])
      val () = checkBool "';' in an extra value" (true, bad [("P", "1; Domain=x.example")])
      val () = checkBool "CR LF in an extra value" (true, bad [("P", "1\r\nSet-Cookie: z=1")])
      val () = checkBool "an extra named like a field" (true, bad [("domain", "x.example")])
      val () = checkBool "in any case" (true, bad [("HttpOnly", "")])
      val () = checkBool "Max-Age as an extra" (true, bad [("MAX-AGE", "1")])
      val () = checkBool "the cookie itself is still checked"
        (true, invalid (fn () => C.buildExt (C.cookie "a" "b;c", [])))
      val () = checkBool "a later bad extra is found"
        (true, bad [("Partitioned", ""), ("ok", "1"), ("bad", "\n")])
      (* Readers trim SP and HTAB around an attribute name, so a padded
         extra would come back as an attribute of the record. *)
      val plainC = C.cookie "n" "v"
      val () = checkBool "a padded extra name cannot become Secure or Domain"
        (true,
         invalid (fn () =>
           C.buildExt (plainC, [("Secure ", ""), (" Domain", "evil.example")])))
      val () = checkBoolList "padded extra names are refused"
        (List.tabulate (9, fn _ => true),
         List.map (fn k => invalid (fn () => C.buildExt (plainC, [(k, "")])))
           ["Secure ", " Secure", " Domain", "HttpOnly  ", " max-age ", "X ", " X", " ",
            "\tPath"])
      val () = checkBoolList "padded extra values are refused"
        ([true, true, true, true],
         List.map (fn v => invalid (fn () => C.buildExt (plainC, [("X", v)])))
           [" v", "v ", " ", "v\t"])
      val () = checkString "a space inside an extra is kept"
        (show plainC ^ " + [Two Words=a b, Secure d=]",
         px (C.buildExt (plainC, [("Two Words", "a b"), ("Secure d", "")])))
      val () = checkString "and read the same by parseSetCookieRfcExt"
        (show plainC ^ " + [Two Words=a b, Secure d=]",
         showExt (C.parseSetCookieRfcExt
           (C.buildExt (plainC, [("Two Words", "a b"), ("Secure d", "")]))))

      val () = section "validateExt / buildExtChecked"
      fun ve ex = errsExt (c, ex)
      val () = checkString "no extras: the errors of validate"
        (errs c, ve [])
      val () = checkString "well-formed extras"
        ("", ve [("Partitioned", ""), ("Priority", "High"), ("X", "a=b c")])
      val () = checkStringList "bad extras"
        (List.tabulate (14, fn _ => "BadExtra"),
         List.map (fn e => ve [e])
           [ ("", "v"), ("a=b", ""), ("a;b", ""), ("P", "1;2"), ("P", "1\r\n")
           , ("Secure ", ""), (" Domain", "evil.example"), ("X", " v"), ("X", "v ")
           , ("domain", "x.example"), ("MAX-AGE", "1"), ("caf\195\169", "")
           , ("P", "\127"), ("P\000", "") ])
      val () = checkString "a bad extra after good ones"
        ("BadExtra", ve [("Partitioned", ""), ("P", "1"), ("bad", "\n")])
      val () = checkString "an extra value of 1024 bytes" ("", ve [("P", rep 1024 "x")])
      val () = checkString "an extra value of 1025 bytes"
        ("AttributeTooLong", ve [("P", rep 1025 "x")])
      val () = checkString "a long name does not count" ("", ve [(rep 1025 "x", "")])
      val () = checkString "the errors of the cookie come first, each once"
        ("BadName,BadPath,AttributeTooLong,BadExtra",
         errsExt (C.withPath (rep 1025 "p") (C.cookie "" "v"),
                  [("P", rep 1025 "x"), ("", ""), (";", "")]))
      val () = checkString "BadExtra is last"
        ("BadValue,SameSiteNoneInsecure,AttributeTooLong,BadExtra",
         errsExt (C.withSameSite C.None (C.cookie "a" "b c"),
                  [("P", rep 2000 " ")]))
      fun bx (k, ex) = optStr (C.buildExtChecked (k, ex))
      val () = checkString "buildExtChecked"
        ("SOME(a=b; Path=/; Secure; Partitioned; Priority=High)",
         bx (c, [("Partitioned", ""), ("Priority", "High")]))
      val () = checkString "buildExtChecked with no extras is buildChecked"
        (optStr (C.buildChecked c), bx (c, []))
      val () = checkStringList "buildExtChecked refuses what validateExt reports"
        (["NONE", "NONE", "NONE", "NONE"],
         [ bx (c, [("Secure ", "")]), bx (c, [("P", rep 1025 "x")])
         , bx (C.cookie "a" "b c", [("P", "1")]), bx (c, [("P", "caf\195\169")]) ])
      val () = checkString "where buildExt alone lets non-ASCII through"
        ("a=b; Path=/; Secure; P=caf\195\169", C.buildExt (c, [("P", "caf\195\169")]))
      val hostileEx =
        [ [("", "")], [("\000", "\r\n")], [(rep 5000 "=", rep 5000 ";")]
        , List.tabulate (1000, fn _ => (" ", " ")), [("\255", "\255")] ]
      val () = checkBool "hostile extras give NONE without raising"
        (true,
         List.all (fn ex => (C.buildExtChecked (c, ex) = NONE) handle _ => false) hostileEx
         andalso List.all (fn ex => total (fn () => C.validateExt (c, ex))) hostileEx)

      val () = section "parseSetCookieRfc"
      fun pr s = showOpt (C.parseSetCookieRfc s)
      fun plain (n, v) = show (C.cookie n v)
      (* (description, header, expected) *)
      val cases =
        [ ("plain pair", "a=b", plain ("a", "b"))
        , ("no '='", "ab", "NONE")
        , ("no '=' before the first ';'", "ab; c=d", "NONE")
        , ("empty name", "=b", "NONE")
        , ("name of spaces and tabs", " \t =b", "NONE")
        , ("empty header", "", "NONE")
        , ("leading ';'", ";a=b", "NONE")
        , ("empty value", "a=", plain ("a", ""))
        , ("value with '='", "a=b=c", plain ("a", "b=c"))
        , ("SP and HTAB are trimmed", " \ta \t= \tb\t ", plain ("a", "b"))
        , ("other whitespace is not trimmed", "a=b\r", plain ("a", "b\r"))
        , ("a form feed stays in the name", "\012a=b", plain ("\012a", "b"))
        , ("quotes stay in the value", "a=\"b c\"", plain ("a", "\"b c\""))
        , ("inner spaces stay", "a b=c d", plain ("a b", "c d"))

        , ("Path", "a=b; Path=/x/y",
           show (C.withPath "/x/y" (C.cookie "a" "b")))
        , ("Path without a leading '/' is the default path", "a=b; Path=x/y", plain ("a", "b"))
        , ("empty Path is the default path", "a=b; Path=", plain ("a", "b"))
        , ("Path without '='", "a=b; Path", plain ("a", "b"))
        , ("a bad Path resets an earlier one", "a=b; Path=/x; Path=y", plain ("a", "b"))
        , ("a good Path replaces an earlier one", "a=b; Path=/x; Path=/y",
           show (C.withPath "/y" (C.cookie "a" "b")))

        , ("Domain", "a=b; Domain=example.com",
           show (C.withDomain "example.com" (C.cookie "a" "b")))
        , ("Domain loses one leading dot", "a=b; Domain=.example.com",
           show (C.withDomain "example.com" (C.cookie "a" "b")))
        , ("only one dot is removed", "a=b; Domain=..example.com",
           show (C.withDomain ".example.com" (C.cookie "a" "b")))
        , ("Domain is lower-cased", "a=b; Domain=.Shop.EXAMPLE.Com",
           show (C.withDomain "shop.example.com" (C.cookie "a" "b")))
        , ("empty Domain is ignored", "a=b; Domain=", plain ("a", "b"))
        , ("Domain of one dot alone leaves no domain", "a=b; Domain=.", plain ("a", "b"))
        , ("Domain of one dot resets an earlier one (5.2.3, 5.3 step 4)",
           "a=b; Domain=example.com; Domain=.", plain ("a", "b"))
        , ("in any spelling of the name", "a=b; Domain=one.example; DOMAIN = . ",
           plain ("a", "b"))
        , ("a Domain after the reset counts again",
           "a=b; Domain=one.example; Domain=.; Domain=.Two.example",
           show (C.withDomain "two.example" (C.cookie "a" "b")))
        , ("two dots are a Domain of one dot", "a=b; Domain=one.example; Domain=..",
           show (C.withDomain "." (C.cookie "a" "b")))
        , ("an ignored Domain keeps the earlier one", "a=b; Domain=one.example; Domain=",
           show (C.withDomain "one.example" (C.cookie "a" "b")))
        , ("the last Domain wins", "a=b; Domain=one.example; Domain=TWO.example",
           show (C.withDomain "two.example" (C.cookie "a" "b")))

        , ("Max-Age", "a=b; Max-Age=120", show (C.withMaxAge 120 (C.cookie "a" "b")))
        , ("Max-Age zero", "a=b; Max-Age=0", show (C.withMaxAge 0 (C.cookie "a" "b")))
        , ("negative Max-Age", "a=b; Max-Age=-120", show (C.withMaxAge ~120 (C.cookie "a" "b")))
        , ("leading zeros", "a=b; Max-Age=000000000000000000012",
           show (C.withMaxAge 12 (C.cookie "a" "b")))
        , ("Max-Age 2^31 - 1", "a=b; Max-Age=2147483647",
           show (C.withMaxAge 2147483647 (C.cookie "a" "b")))
        , ("Max-Age 2^31 is clamped", "a=b; Max-Age=2147483648",
           show (C.withMaxAge 2147483647 (C.cookie "a" "b")))
        , ("huge Max-Age is clamped", "a=b; Max-Age=99999999999999999999999999",
           show (C.withMaxAge 2147483647 (C.cookie "a" "b")))
        , ("Max-Age -2^31", "a=b; Max-Age=-2147483648",
           show (C.withMaxAge (~2147483647 - 1) (C.cookie "a" "b")))
        , ("Max-Age -2^31 - 1 is clamped", "a=b; Max-Age=-2147483649",
           show (C.withMaxAge (~2147483647 - 1) (C.cookie "a" "b")))
        , ("huge negative Max-Age is clamped", "a=b; Max-Age=-99999999999999999999999999",
           show (C.withMaxAge (~2147483647 - 1) (C.cookie "a" "b")))
        , ("Max-Age with '+'", "a=b; Max-Age=+5", plain ("a", "b"))
        , ("Max-Age with trailing text", "a=b; Max-Age=5s", plain ("a", "b"))
        , ("Max-Age with a fraction", "a=b; Max-Age=5.0", plain ("a", "b"))
        , ("Max-Age '-' alone", "a=b; Max-Age=-", plain ("a", "b"))
        , ("Max-Age with two signs", "a=b; Max-Age=--5", plain ("a", "b"))
        , ("empty Max-Age", "a=b; Max-Age=", plain ("a", "b"))
        , ("an invalid Max-Age keeps the earlier one", "a=b; Max-Age=7; Max-Age=x",
           show (C.withMaxAge 7 (C.cookie "a" "b")))

        , ("Expires in IMF form", "a=b; Expires=Fri, 04 Jul 2031 05:06:07 GMT",
           show (mk ("a", "b", NONE, NONE, NONE, SOME "Fri, 04 Jul 2031 05:06:07 GMT",
                     false, false, NONE)))
        , ("Expires in another accepted form is kept as received",
           "a=b; Expires=Friday, 04-Jul-31 05:06:07 GMT",
           show (mk ("a", "b", NONE, NONE, NONE, SOME "Friday, 04-Jul-31 05:06:07 GMT",
                     false, false, NONE)))
        , ("unparseable Expires is ignored", "a=b; Expires=tomorrow", plain ("a", "b"))
        , ("impossible Expires is ignored", "a=b; Expires=Sat, 30 Feb 2031 05:06:07 GMT",
           plain ("a", "b"))
        , ("an ignored Expires keeps the earlier one",
           "a=b; Expires=Fri, 04 Jul 2031 05:06:07 GMT; Expires=never",
           show (mk ("a", "b", NONE, NONE, NONE, SOME "Fri, 04 Jul 2031 05:06:07 GMT",
                     false, false, NONE)))

        , ("Secure and HttpOnly", "a=b; Secure; HttpOnly",
           show (C.withHttpOnly true (C.withSecure true (C.cookie "a" "b"))))
        , ("flags in any case, with values", "a=b; sEcUrE=0; HTTPONLY=false",
           show (C.withHttpOnly true (C.withSecure true (C.cookie "a" "b"))))
        , ("a flag name with extra text is unknown", "a=b; Secured; HttpOnlyx", plain ("a", "b"))
        , ("SameSite", "a=b; SameSite=none",
           show (C.withSameSite C.None (C.cookie "a" "b")))
        , ("unknown SameSite", "a=b; SameSite=Relaxed", plain ("a", "b"))
        , ("attribute order does not matter",
           "a=b; SameSite=Lax; HttpOnly; Max-Age=1; Domain=.X.example; Path=/p; Secure",
           show (mk ("a", "b", SOME "/p", SOME "x.example", SOME 1, NONE, true, true,
                     SOME C.Lax)))
        , ("empty attribute segments", "a=b;;; ;Path=/;", show (C.withPath "/" (C.cookie "a" "b")))
        , ("unknown attributes", "a=b; Partitioned; Priority=High", plain ("a", "b"))
        , ("an attribute name is not trimmed of a newline", "a=b;\nSecure", plain ("a", "b")) ]
      val () = List.app
        (fn (what, header, expected) => checkString what (expected, pr header))
        cases

      val () = checkString "parseSetCookieRfcExt keeps unknown attributes"
        (show (mk ("a", "b", NONE, SOME "x.example", SOME 2147483647, NONE, false, false, NONE))
         ^ " + [Partitioned=, Priority=High]",
         showExt (C.parseSetCookieRfcExt
           "a=b; Partitioned; Domain=.X.example; Priority=High; Max-Age=4000000000"))
      val () = checkString "parseSetCookieRfcExt: no pair"
        ("NONE", showExt (C.parseSetCookieRfcExt "; a=b"))
      val () = checkString "the same header read the old way"
        (show (mk ("a", "b", NONE, SOME ".X.example", NONE, NONE, false, false, NONE)),
         showOpt (C.parseSetCookie
           "a=b; Partitioned; Domain=.X.example; Priority=High; Max-Age=4000000000"))
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  (* Generated input: the extended parser against the original one, and
     invariants of the RFC parser. *)
  val fragments = Vector.fromList
    [ "a", "b", "=", "=", ";", ";", ";", " ", "\t", "\n", "Path", "path", "/", "/x"
    , "Domain", "DOMAIN", ".", "Example.COM", "Max-Age", "max-age", "-", "0", "1"
    , "7", "99999999999", "2147483647", "2147483648", "Expires"
    , "Sun, 06 Nov 1994 08:49:37 GMT", "06 Nov 94 8:49:37", "Secure", "secure"
    , "HttpOnly", "SameSite", "Strict", "lax", "None", "x", "Partitioned"
    , "Priority", "High", "+", "~", "\"", "\r", "\000", "\200" ]

  val starts = Vector.fromList
    [ "a=b", "a=b", "sid=0123", "x = y", " n=v ", "a=b=c", "a=", "\tq=\"r\"" ]

  (* Mostly a pair followed by attribute segments; one header in eight is
     fragments only, so headers without a pair are covered too. *)
  fun genHeader () =
    let
      fun pieces () = String.concat (List.tabulate (1 + next () mod 4, fn _ => pick fragments))
      fun attrs () = String.concat (List.tabulate (next () mod 7, fn _ => ";" ^ pieces ()))
    in
      if next () mod 8 = 0 then pieces () ^ pieces () ^ attrs ()
      else pick starts ^ attrs ()
    end

  fun generated () =
    let
      val () = section "generated headers"
      val n = 20000
      val agree = ref 0 and some = ref 0
      val rfcTotal = ref 0 and rfcInv = ref 0 and rfcSome = ref 0
      val tripped = ref 0 and tripOk = ref 0 and lost = ref 0
      fun lowerOk s = String.map Char.toLower s = s
      fun one () =
        let
          val h = genHeader ()
          val old = C.parseSetCookie h
          val ext = C.parseSetCookieExt h
          val () = if Option.map #1 ext = old then agree := !agree + 1 else ()
          val () = if isSome old then some := !some + 1 else ()
          val rfc = (SOME (C.parseSetCookieRfcExt h)) handle _ => NONE
          val () = if isSome rfc then rfcTotal := !rfcTotal + 1 else ()
          val () = case (old, rfc) of
                       (SOME _, SOME NONE) => lost := !lost + 1
                     | _ => ()
        in
          case rfc of
              SOME (SOME (c, ex)) =>
                let
                  val () = rfcSome := !rfcSome + 1
                  val inv =
                    #name c <> ""
                    andalso (case #path c of NONE => true
                                           | SOME p => String.isPrefix "/" p)
                    andalso (case #domain c of NONE => true
                                             | SOME d => d <> "" andalso lowerOk d)
                    andalso (case #expires c of
                                 NONE => true
                               | SOME e => isSome (C.parseCookieDate e))
                    andalso C.parseSetCookieRfc h = SOME c
                  val () = if inv then rfcInv := !rfcInv + 1 else ()
                  (* What buildExt accepts must read back unchanged, unless
                     the Domain still starts with a dot (one more would be
                     stripped). *)
                  val dotted = case #domain c of SOME d => String.isPrefix "." d
                                               | NONE => false
                in
                  if dotted then ()
                  else
                    case (SOME (C.buildExt (c, ex)) handle C.Invalid _ => NONE) of
                        NONE => ()
                      | SOME text =>
                          ( tripped := !tripped + 1
                          ; if C.parseSetCookieRfcExt text = SOME (c, ex)
                            then tripOk := !tripOk + 1 else () )
                end
            | _ => ()
        end
      fun loop 0 = ()
        | loop i = (one (); loop (i - 1))
      val () = loop n
      val () = checkInt "parseSetCookieExt agrees with parseSetCookie on every header"
        (n, !agree)
      val () = checkBool "and at least three quarters of them are cookies"
        (true, !some * 4 >= n * 3)
      val () = checkInt "parseSetCookieRfcExt never raises" (n, !rfcTotal)
      val () = checkInt "its results satisfy the section 5.2 invariants"
        (!rfcSome, !rfcInv)
      val () = checkBool "it accepts every header parseSetCookie accepts"
        (true, !rfcSome >= !some andalso !lost = 0)
      val () = checkInt "buildExt output reads back unchanged" (!tripped, !tripOk)
      val () = checkBool "for more than 2000 headers" (true, !tripped > 2000)

      (* Extras made of raw fragments, padded ones included: whatever
         buildExt accepts must read back as the same extras with both
         extended parsers, and buildExtChecked must agree with
         validateExt. *)
      val exFrags = Vector.fromList
        [ "a", "b", "X", " ", " ", "Secure", "Domain", "path", "=", "-", "9", "\t"
        , "evil.example", "\"", ",", "\200" ]
      fun genPiece () = String.concat (List.tabulate (next () mod 4, fn _ => pick exFrags))
      fun genExtras () = List.tabulate (1 + next () mod 3, fn _ => (genPiece (), genPiece ()))
      val base = C.cookie "n" "v"
      val exBuilt = ref 0 and exBack = ref 0 and exAgree = ref 0 and exChecked = ref 0
      fun three () =
        let
          val ex = genExtras ()
          val built = (SOME (C.buildExt (base, ex))) handle C.Invalid _ => NONE
          val checked = C.buildExtChecked (base, ex)
          val clean = List.null (C.validateExt (base, ex))
          val () =
            if (case checked of
                    SOME text => clean andalso built = SOME text
                  | NONE => not clean)
            then exAgree := !exAgree + 1 else ()
          val () = if isSome checked then exChecked := !exChecked + 1 else ()
        in
          case built of
              NONE => ()
            | SOME text =>
                ( exBuilt := !exBuilt + 1
                ; if C.parseSetCookieExt text = SOME (base, ex)
                     andalso C.parseSetCookieRfcExt text = SOME (base, ex)
                  then exBack := !exBack + 1 else () )
        end
      fun loop3 0 = ()
        | loop3 i = (three (); loop3 (i - 1))
      val () = loop3 n
      val () = checkInt "generated extras that buildExt accepts read back unchanged"
        (!exBuilt, !exBack)
      val () = checkBool "some are accepted and some refused"
        (true, !exBuilt > 500 andalso !exBuilt < n - 500)
      val () = checkInt "buildExtChecked is SOME (buildExt ..) exactly when validateExt is empty"
        (n, !exAgree)
      val () = checkBool "and it accepts some, but fewer than buildExt"
        (true, !exChecked > 300 andalso !exChecked < !exBuilt)

      (* validate / buildChecked against build on generated records. *)
      val texts = Vector.fromList
        [ "", "a", "sid", "__Host-a", "__Secure-a", "a b", "a;b", "a=b", "/", "/p"
        , "example.com", ".example.com", "x\ny", "Fri, 04 Jul 2031 05:06:07 GMT"
        , "\"q\"", "caf\195\169", "a,b", "/p q ", "Shop.EXAMPLE" ]
      fun genOpt () = if next () mod 3 = 0 then NONE else SOME (pick texts)
      fun genRec () =
        mk ( pick texts, pick texts, genOpt (), genOpt ()
           , if next () mod 2 = 0 then NONE else SOME (next () mod 2001 - 1000)
           , genOpt (), next () mod 2 = 0, next () mod 2 = 0
           , case next () mod 4 of 0 => NONE | 1 => SOME C.Strict
                                 | 2 => SOME C.Lax | _ => SOME C.None )
      val m = 20000
      val consistent = ref 0 and accepted = ref 0 and reparsed = ref 0
      val exact = ref 0
      (* What the signature says comes back: a Path without its trailing
         spaces, and with the RFC parser a lower-cased Domain. *)
      fun dropSp s =
        Substring.string (Substring.dropr (fn ch => ch = #" ") (Substring.full s))
      fun readLenient (c : sc) = mk ( #name c, #value c, Option.map dropSp (#path c), #domain c
           , #maxAge c, #expires c, #secure c, #httpOnly c, #sameSite c )
      fun readRfc (c : sc) =
        let val c1 = readLenient c
        in
          mk ( #name c1, #value c1, #path c1
             , Option.map (String.map Char.toLower) (#domain c1)
             , #maxAge c1, #expires c1, #secure c1, #httpOnly c1, #sameSite c1 )
        end
      fun two () =
        let
          val c = genRec ()
          val checked = (SOME (C.buildChecked c)) handle _ => NONE
          val built = (SOME (C.build c)) handle C.Invalid _ => NONE
          val clean = (List.null (C.validate c)) handle _ => false
        in
          case checked of
              NONE => ()
            | SOME NONE => if not clean then consistent := !consistent + 1 else ()
            | SOME (SOME text) =>
                ( if clean andalso built = SOME text
                  then consistent := !consistent + 1 else ()
                ; accepted := !accepted + 1
                ; (* a cookie that passes validate reads back with either
                     parser, up to the documented exceptions *)
                  if C.parseSetCookie text = SOME (readLenient c)
                     andalso C.parseSetCookieRfc text = SOME (readRfc c)
                  then reparsed := !reparsed + 1 else ()
                ; if C.parseSetCookie text = SOME c
                     andalso C.parseSetCookieRfc text = SOME c
                  then exact := !exact + 1 else () )
        end
      fun loop2 0 = ()
        | loop2 i = (two (); loop2 (i - 1))
      val () = loop2 m
      val () = checkInt "buildChecked is SOME (build c) exactly when validate is empty"
        (m, !consistent)
      val () = checkBool "some records are accepted and most are refused"
        (true, !accepted > 20 andalso !accepted * 2 < m)
      val () = checkInt
        "every accepted cookie reads back with both parsers, but for Path spaces and Domain case"
        (!accepted, !reparsed)
      val () = checkBool "most of them exactly, not all"
        (true, !exact * 2 > !accepted andalso !exact < !accepted)
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun signed () =
    let
      val () = section "SignedCookie.readAny"
      val k1 = "key-one" and k2 = "key-two" and k3 = "key-three"
      fun tok (k, n, v) = #value (S.sign { key = k, name = n, value = v })
      val t1 = tok (k1, "auth", "alice")
      val t2 = tok (k2, "auth", "bob")
      fun any keys pairs = optStr (S.readAny { keys = keys, name = "auth" } pairs)
      val () = checkString "one key, one pair" ("SOME(alice)", any [k1] [("auth", t1)])
      val () = checkString "agrees with read on a single pair"
        (optStr (S.read { key = k1, name = "auth" } [("auth", t1)]), any [k1] [("auth", t1)])
      val () = checkString "an older key still verifies"
        ("SOME(alice)", any [k2, k1] [("auth", t1)])
      val () = checkString "no listed key verifies" ("NONE", any [k2, k3] [("auth", t1)])
      val () = checkString "no keys" ("NONE", any [] [("auth", t1)])
      val () = checkString "no pairs" ("NONE", any [k1] [])
      val () = checkString "a planted cookie in front does not mask the genuine one"
        ("SOME(alice)", any [k1] [("auth", "planted"), ("other", "x"), ("auth", t1)])
      val () = checkString "pairs are tried before keys"
        ("SOME(bob)", any [k1, k2] [("auth", t2), ("auth", t1)])
      val () = checkString "a token for another name is passed over"
        ("NONE", any [k1] [("auth", tok (k1, "session", "alice"))])
      val () = checkString "names are matched exactly"
        ("NONE", any [k1] [("Auth", t1)])
      val () = checkString "an expiring token is not a plain token"
        ("NONE",
         any [k1] [("auth", #value (S.signWithExpiry
                      { key = k1, name = "auth", value = "alice", expiresAt = 10 }))])

      val () = section "SignedCookie.signWithExpiry"
      (* Expected values computed independently from the layout in
         signed.sig. *)
      val sx = S.signWithExpiry
        { key = "rotating-key-2", name = "session", value = "alice", expiresAt = 1900000000 }
      val () = checkString "cookie name" ("session", #name sx)
      val () = checkString "token"
        ("YWxpY2U.1900000000.f0X3SsE35fWtjiDGavvS7wl7IGA7UWFCogENE6occnQ", #value sx)
      val () = checkString "no attributes are set"
        (show (C.cookie "session" (#value sx)), show sx)
      val () = checkString "empty value and negative time"
        (".-5.QVkn0mblFg8AMUA1aJseLms3YJXp8AW25EdibWt673w",
         #value (S.signWithExpiry
           { key = "rotating-key-2", name = "session", value = "", expiresAt = ~5 }))
      val () = checkString "binary value and time zero"
        ("AP8gYmluYXJ5.0.HkSKbKBeXrd3INpQBsjZJkbvPPbrxi8jDKQN-W_KOxk",
         #value (S.signWithExpiry
           { key = "k", name = "n", value = "\000\255 binary", expiresAt = 0 }))
      val () = checkString "the plain token of the demo, for comparison"
        ("dXNlci00Mg.FM92oUktEY5joLc0BXH-SHfQ9m2yTlkhbQ7LjfkMTYM",
         tok ("my-secret-key", "auth", "user-42"))
      val () = checkBool "the token builds as a cookie"
        (true, total (fn () => C.build sx))
      val () = checkString "and passes validate" ("", errs sx)
      val limit : LargeInt.int = 1000000000000000000
      val () = checkBool "expiresAt = 10^18 raises Cookie.Invalid"
        (true, invalid (fn () => S.signWithExpiry
           { key = "k", name = "n", value = "v", expiresAt = limit }))
      val () = checkBool "expiresAt = -10^18 raises Cookie.Invalid"
        (true, invalid (fn () => S.signWithExpiry
           { key = "k", name = "n", value = "v", expiresAt = ~limit }))

      val () = section "SignedCookie.readWithExpiry / readFresh"
      val key = "rotating-key-2"
      val name = "session"
      val tx = #value sx
      fun showVE NONE = "NONE"
        | showVE (SOME (v, e : LargeInt.int)) =
            v ^ "@" ^ (if e < 0 then "-" ^ LargeInt.toString (~e) else LargeInt.toString e)
      fun rwe v = showVE (S.readWithExpiry { key = key, name = name } [(name, v)])
      fun fresh now v =
        optStr (S.readFresh { key = key, name = name, now = now } [(name, v)])
      val () = checkString "readWithExpiry" ("alice@1900000000", rwe tx)
      val () = checkString "the largest supported time reads back"
        ("v@999999999999999999",
         rwe (#value (S.signWithExpiry
           { key = key, name = name, value = "v", expiresAt = limit - 1 })))
      val () = checkString "the smallest supported time reads back"
        ("v@-999999999999999999",
         rwe (#value (S.signWithExpiry
           { key = key, name = name, value = "v", expiresAt = 1 - limit })))
      val () = checkString "fresh one second before" ("SOME(alice)", fresh 1899999999 tx)
      val () = checkString "expired at the instant itself" ("NONE", fresh 1900000000 tx)
      val () = checkString "expired after" ("NONE", fresh 1900000001 tx)
      val () = checkString "fresh long before" ("SOME(alice)", fresh ~1 tx)
      val () = checkString "readWithExpiry still returns an expired one"
        ("alice@1900000000", rwe tx)
      val () = checkString "wrong key"
        ("NONE", showVE (S.readWithExpiry { key = "other", name = name } [(name, tx)]))
      val () = checkString "wrong name"
        ("NONE", showVE (S.readWithExpiry { key = key, name = "other" } [("other", tx)]))
      val () = checkString "absent"
        ("NONE", showVE (S.readWithExpiry { key = key, name = name } [("other", tx)]))
      (* The client cannot move the expiry. *)
      val parts = String.fields (fn c => c = #".") tx
      val (p0, m0) = (List.nth (parts, 0), List.nth (parts, 2))
      val () = checkStringList "altered tokens"
        (List.tabulate (14, fn _ => "NONE"),
         List.map rwe
           [ p0 ^ ".1900000001." ^ m0          (* later expiry *)
           , p0 ^ ".19000000000." ^ m0
           , p0 ^ ".01900000000." ^ m0         (* leading zero *)
           , p0 ^ ".+1900000000." ^ m0
           , p0 ^ ".-1900000000." ^ m0
           , p0 ^ ".~1900000000." ^ m0
           , p0 ^ ".." ^ m0                    (* no expiry *)
           , p0 ^ ".1900000000x." ^ m0
           , p0 ^ "." ^ m0                     (* two fields *)
           , p0 ^ ".1900000000"
           , p0 ^ ".1900000000."
           , tx ^ "="                          (* padding added *)
           , tx ^ ".x"                         (* a fourth field *)
           , "YWxpY2V." ^ "1900000000." ^ m0   (* unused payload bits set *)
           ])
      val () = checkString "\"-0\" is not accepted for 0"
        ("NONE",
         let
           val z = #value (S.signWithExpiry { key = key, name = name, value = "v", expiresAt = 0 })
           val zs = String.fields (fn c => c = #".") z
         in
           rwe (List.nth (zs, 0) ^ ".-0." ^ List.nth (zs, 2))
         end)
      val () = checkString "a plain token is not an expiring token"
        ("NONE", rwe (tok (key, name, "alice")))
      val () = checkString "a plain token whose value looks like an expiring payload"
        ("NONE", rwe (tok (key, name, "alice.1900000000")))
      val () = checkString "an expiry of 19 digits is refused without raising"
        ("NONE", rwe (p0 ^ ".1000000000000000000." ^ m0))
      val () = checkString "a very long expiry is refused without raising"
        ("NONE", rwe (p0 ^ "." ^ rep 50000 "9" ^ "." ^ m0))

      val expired = #value (S.signWithExpiry
        { key = key, name = name, value = "old", expiresAt = 100 })
      val () = checkString "an expired cookie in front does not mask a fresh one"
        ("SOME(alice)",
         optStr (S.readFresh { key = key, name = name, now = 200 }
                   [(name, expired), (name, "planted"), (name, tx)]))
      val () = checkString "readWithExpiry returns the first that verifies"
        ("old@100",
         showVE (S.readWithExpiry { key = key, name = name }
                   [(name, "planted"), (name, expired), (name, tx)]))

      val () = section "SignedCookie.readFreshAny"
      val older = #value (S.signWithExpiry
        { key = "rotating-key-1", name = name, value = "carol", expiresAt = 500 })
      fun fa keys now pairs =
        optStr (S.readFreshAny { keys = keys, name = name, now = now } pairs)
      val () = checkString "a retired key still verifies"
        ("SOME(carol)", fa [key, "rotating-key-1"] 499 [(name, older)])
      val () = checkString "but not once expired"
        ("NONE", fa [key, "rotating-key-1"] 500 [(name, older)])
      val () = checkString "nor when the key is no longer listed"
        ("NONE", fa [key] 499 [(name, older)])
      val () = checkString "no keys" ("NONE", fa [] 0 [(name, older)])
      val () = checkString "pairs are tried before keys"
        ("SOME(carol)", fa [key, "rotating-key-1"] 499 [(name, older), (name, tx)])
      val () = checkString "readFresh is readFreshAny with one key"
        (fa [key] 5 [(name, tx)], fresh 5 tx)
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  (* Large and hostile input: every new function stays linear and total. *)
  fun large () =
    let
      val () = section "large input"
      val n = 100000
      val pairs = List.tabulate (n, fn i => ("k" ^ Int.toString (i mod 1000), Int.toString i))
      val header = C.buildCookieHeader pairs
      val () = checkInt "buildCookieHeader over 100,000 pairs: size" (1177888, size header)
      val back = C.parseCookie header
      val () = checkBool "parseCookie gives the same pairs back" (true, back = pairs)
      val () = checkInt "lookupAll finds 100 of them" (100, List.length (C.lookupAll "k7" back))
      val () = checkString "lookup finds the first" ("SOME(7)", optStr (C.lookup "k7" back))
      val () = checkString "lookup of an absent name" ("NONE", optStr (C.lookup "zz" back))

      val raw = CharVector.tabulate (300000, fn i => Char.chr ((i * 7 + i div 256) mod 256))
      val enc = C.encodeValue raw
      val () = checkBool "encodeValue/decodeValue over 300,000 bytes"
        (true, C.decodeValue enc = SOME raw andalso size enc > size raw)
      val () = checkString "unquote over 300,000 bytes"
        (Int.toString (size enc), Int.toString (size (C.unquote ("\"" ^ enc ^ "\""))))
      val () = checkString "validate over a long value"
        ("PairTooLong", errs (C.cookie "n" enc))
      val () = checkString "validate over a long bad value"
        ("BadName,BadValue,BadPath,BadDomain,BadExpires,PairTooLong,AttributeTooLong",
         errs (mk (raw, raw, SOME raw, SOME raw, NONE, SOME raw, true, true, NONE)))

      val junk = rep 100000 "x9x " ^ "4 Jul 2031 05:06:07"
      val () = checkString "parseCookieDate after 100,000 other tokens"
        ("2031-07-04T05:06:07", showDt (C.parseCookieDate junk))
      val () = checkString "parseCookieDate on one token of 400,000 digits"
        ("NONE", showDt (C.parseCookieDate (rep 400000 "7")))
      val () = checkString "parseCookieDate on 400,000 delimiters"
        ("NONE", showDt (C.parseCookieDate (rep 400000 ",")))
      val () = checkString "parseCookieDate on 100,000 colons"
        ("NONE", showDt (C.parseCookieDate (rep 100000 "1:")))

      val extras = List.tabulate (n, fn i => ("x" ^ Int.toString i, if i mod 2 = 0 then "" else "v"))
      val text = C.buildExt (C.cookie "a" "b", extras)
      val () = checkBool "buildExt/parseSetCookieExt over 100,000 attributes"
        (true, C.parseSetCookieExt text = SOME (C.cookie "a" "b", extras))
      val () = checkBool "parseSetCookieRfcExt reads the same"
        (true, C.parseSetCookieRfcExt text = SOME (C.cookie "a" "b", extras))
      val () = checkBool "validateExt/buildExtChecked over 100,000 attributes"
        (true,
         List.null (C.validateExt (C.cookie "a" "b", extras))
         andalso C.buildExtChecked (C.cookie "a" "b", extras) = SOME text)
      val () = checkString "with one padded extra at the end"
        ("BadExtra", errsExt (C.cookie "a" "b", extras @ [("Secure ", "")]))
      val () = checkString "an extra of 300,000 spaces"
        ("AttributeTooLong,BadExtra",
         errsExt (C.cookie "a" "b", [("P", rep 300000 " ")]))
      val () = checkString "a Max-Age of 200,000 digits is clamped"
        (show (C.withMaxAge 2147483647 (C.cookie "a" "b")),
         showOpt (C.parseSetCookieRfc ("a=b; Max-Age=" ^ rep 200000 "9")))
      val () = checkString "and dropped by the lenient extended parser"
        (show (C.cookie "a" "b") ^ " + []",
         showExt (C.parseSetCookieExt ("a=b; Max-Age=-" ^ rep 200000 "9")))
      val () = checkString "200,000 zeros and a one"
        (show (C.withMaxAge 1 (C.cookie "a" "b")),
         showOpt (C.parseSetCookieRfc ("a=b; Max-Age=" ^ rep 200000 "0" ^ "1")))

      val key = "k"
      val good = #value (S.sign { key = key, name = "s", value = "v" })
      val many = List.tabulate (20000, fn i => ("s", "planted" ^ Int.toString i)) @ [("s", good)]
      val () = checkString "readAny past 20,000 planted cookies"
        ("SOME(v)", optStr (S.readAny { keys = [key], name = "s" } many))
      val goodX = #value (S.signWithExpiry { key = key, name = "s", value = "v", expiresAt = 9 })
      val manyX = List.tabulate (20000, fn i => ("s", "a.1." ^ Int.toString i)) @ [("s", goodX)]
      val () = checkString "readFresh past 20,000 planted cookies"
        ("SOME(v)", optStr (S.readFresh { key = key, name = "s", now = 8 } manyX))
      val bigVal = rep 100000 "payload "
      val () = checkBool "signWithExpiry/readFresh over an 800,000-byte value"
        (true,
         S.readFresh { key = key, name = "s", now = 0 }
           [("s", #value (S.signWithExpiry
                    { key = key, name = "s", value = bigVal, expiresAt = 1 }))]
         = SOME bigVal)
      val () = checkString "a token of 300,000 dots"
        ("NONE", optStr (S.readFresh { key = key, name = "s", now = 0 } [("s", rep 300000 ".")]))
    in
      ()
    end

  fun run () =
    ( existingSurface ()
    ; helpers ()
    ; dates ()
    ; validation ()
    ; extended ()
    ; generated ()
    ; signed ()
    ; large () )
end
