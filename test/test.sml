(* test.sml -- sml-cookie tests against RFC 6265 examples. *)

structure CookieTests =
struct
  open Harness

  fun run () =
    let
      (* ---- parseCookie (request header) ---- *)
      val () = section "parseCookie"
      val () = checkStringList "names"
        (["SID", "lang"],
         List.map #1 (Cookie.parseCookie "SID=31d4d96e407aad42; lang=en-US"))
      val () = checkStringList "values"
        (["31d4d96e407aad42", "en-US"],
         List.map #2 (Cookie.parseCookie "SID=31d4d96e407aad42; lang=en-US"))
      val () = checkInt "single pair" (1, List.length (Cookie.parseCookie "a=b"))
      val () = checkInt "empty" (0, List.length (Cookie.parseCookie ""))
      val () = checkString "valueless"
        ("", #2 (hd (Cookie.parseCookie "flag")))

      (* ---- build (Set-Cookie) ---- *)
      val () = section "build"
      val () = checkString "bare"
        ("SID=31d4d96e407aad42", Cookie.build (Cookie.cookie "SID" "31d4d96e407aad42"))
      val full =
        { name = "SID", value = "31d4d96e407aad42"
        , path = SOME "/", domain = SOME "example.com"
        , maxAge = NONE, expires = NONE
        , secure = true, httpOnly = true, sameSite = SOME Cookie.Lax }
      val () = checkString "with attributes"
        ("SID=31d4d96e407aad42; Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax",
         Cookie.build full)
      val () = checkString "max-age"
        ("x=y; Max-Age=3600",
         Cookie.build { name = "x", value = "y", path = NONE, domain = NONE
                      , maxAge = SOME 3600, expires = NONE, secure = false
                      , httpOnly = false, sameSite = NONE })

      fun withAge n =
        { name = "x", value = "y", path = NONE, domain = NONE
        , maxAge = SOME n, expires = NONE, secure = false
        , httpOnly = false, sameSite = NONE } : Cookie.set_cookie
      val () = checkString "negative max-age uses '-'"
        ("x=y; Max-Age=-1", Cookie.build (withAge ~1))
      val () = checkString "zero max-age" ("x=y; Max-Age=0", Cookie.build (withAge 0))
      val () = checkInt "negative max-age round-trip"
        (~1, valOf (#maxAge (valOf (Cookie.parseSetCookie (Cookie.build (withAge ~1))))))

      (* ---- build rejects fields that would inject attributes or headers ---- *)
      val () = section "build validation"
      fun rejected name (c : Cookie.set_cookie) =
        check name ((ignore (Cookie.build c); false)
                    handle Cookie.Invalid _ => true | _ => false)
      fun attrs (p, d, e) =
        { name = "x", value = "y", path = p, domain = d
        , maxAge = NONE, expires = e, secure = false
        , httpOnly = false, sameSite = NONE } : Cookie.set_cookie
      val () = rejected "';' in value" (Cookie.cookie "x" "v; Domain=evil.example")
      val () = rejected "CR LF in value" (Cookie.cookie "x" "v\r\nSet-Cookie: a=b")
      val () = rejected "LF in value" (Cookie.cookie "x" "v\n")
      val () = rejected "NUL in value" (Cookie.cookie "x" "v\000")
      val () = rejected "DEL in value" (Cookie.cookie "x" "v\127")
      val () = rejected "empty name" (Cookie.cookie "" "v")
      val () = rejected "'=' in name" (Cookie.cookie "a=b" "v")
      val () = rejected "';' in name" (Cookie.cookie "a;b" "v")
      val () = rejected "LF in name" (Cookie.cookie "a\nb" "v")
      val () = rejected "';' in path" (attrs (SOME "/; Secure", NONE, NONE))
      val () = rejected "';' in domain" (attrs (NONE, SOME "a.example; Path=/", NONE))
      val () = rejected "CR LF in expires" (attrs (NONE, NONE, SOME "x\r\ny"))
      val () = checkString "'=' and spaces in value are kept"
        ("x=a=b c, d", Cookie.build (Cookie.cookie "x" "a=b c, d"))

      val () = checkString "non-ASCII value is kept"
        ("x=\195\169", Cookie.build (Cookie.cookie "x" "\195\169"))

      (* ---- httpDate ---- *)
      val () = section "httpDate"
      (* RFC 7231 example: Sun, 06 Nov 1994 08:49:37 GMT *)
      val () = checkString "imf-fixdate"
        ("Sun, 06 Nov 1994 08:49:37 GMT",
         Cookie.httpDate { year = 1994, month = 11, day = 6 } (8, 49, 37))
      val () = checkString "expires in build"
        ("s=1; Expires=Sun, 06 Nov 1994 08:49:37 GMT",
         Cookie.build { name = "s", value = "1", path = NONE, domain = NONE
                      , maxAge = NONE
                      , expires = SOME (Cookie.httpDate { year = 1994, month = 11, day = 6 } (8, 49, 37))
                      , secure = false, httpOnly = false, sameSite = NONE })

      fun badDate name d t =
        check name ((ignore (Cookie.httpDate d t); false)
                    handle DateTime.Invalid _ => true | _ => false)
      val day = { year = 1994, month = 11, day = 6 }
      val () = badDate "hour 24" day (24, 0, 0)
      val () = badDate "minute 60" day (0, 60, 0)
      val () = badDate "second 60" day (0, 0, 60)
      val () = badDate "negative hour" day (~1, 0, 0)
      val () = badDate "month 13" { year = 1994, month = 13, day = 6 } (0, 0, 0)
      val () = badDate "year 10000" { year = 10000, month = 1, day = 1 } (0, 0, 0)
      val () = badDate "year 2^31 - 1" { year = 2147483647, month = 1, day = 1 } (0, 0, 0)
      val () = badDate "year -1" { year = ~1, month = 1, day = 1 } (0, 0, 0)
      val () = checkString "last second of the day"
        ("Sun, 06 Nov 1994 23:59:59 GMT", Cookie.httpDate day (23, 59, 59))
      val () = checkString "year is padded to four digits"
        ("Wed, 06 Nov 0999 01:02:03 GMT",
         Cookie.httpDate { year = 999, month = 11, day = 6 } (1, 2, 3))

      (* ---- parseSetCookie ---- *)
      val () = section "parseSetCookie"
      val sc = valOf (Cookie.parseSetCookie
        "SID=31d4d96e407aad42; Path=/; Domain=example.com; Max-Age=3600; Secure; HttpOnly; SameSite=Strict")
      val () = checkString "name" ("SID", #name sc)
      val () = checkString "value" ("31d4d96e407aad42", #value sc)
      val () = checkString "path" ("/", valOf (#path sc))
      val () = checkString "domain" ("example.com", valOf (#domain sc))
      val () = checkInt "max-age" (3600, valOf (#maxAge sc))
      val () = checkBool "secure" (true, #secure sc)
      val () = checkBool "httpOnly" (true, #httpOnly sc)
      val () = checkBool "samesite strict"
        (true, #sameSite sc = SOME Cookie.Strict)
      val () = checkBool "no expires" (true, #expires sc = NONE)
      val () = checkBool "missing name=val rejected"
        (true, not (isSome (Cookie.parseSetCookie "Secure; HttpOnly")))

      (* An oversized Max-Age must not overflow the default `int`: Int.fromString
         raises Overflow past 2^31 on a 32-bit int (MLton) but accepts it on a
         63-bit int (Poly/ML). The parser bounds it, so maxAge is NONE (as for
         any unparseable Max-Age) byte-identically on both compilers. *)
      val scBig = valOf (Cookie.parseSetCookie "x=y; Max-Age=999999999999")
      val () = checkBool "oversized max-age -> NONE"
        (true, #maxAge scBig = NONE)
      val () = checkString "oversized max-age keeps other fields"
        ("x", #name scBig)
      val scBoundary = valOf (Cookie.parseSetCookie "x=y; Max-Age=2147483648")
      val () = checkBool "max-age at 2^31 -> NONE"
        (true, #maxAge scBoundary = NONE)
      val () = checkBool "oversized max-age does not raise"
        (true, (Cookie.parseSetCookie "x=y; Max-Age=999999999999"; true)
               handle _ => false)
      val () = checkInt "normal max-age still parses"
        (3600, valOf (#maxAge (valOf (Cookie.parseSetCookie "x=y; Max-Age=3600"))))

      (* RFC 6265 5.2.2: optional '-' then digits, otherwise the attribute is
         ignored and an earlier valid Max-Age stands. *)
      fun ageOf s = #maxAge (valOf (Cookie.parseSetCookie s))
      val () = checkBool "max-age with trailing junk ignored"
        (true, ageOf "x=y; Max-Age=3600abc" = NONE)
      val () = checkBool "max-age with '+' ignored" (true, ageOf "x=y; Max-Age=+7" = NONE)
      val () = checkBool "max-age with '~' ignored" (true, ageOf "x=y; Max-Age=~7" = NONE)
      val () = checkBool "max-age '-' alone ignored" (true, ageOf "x=y; Max-Age=-" = NONE)
      val () = checkBool "max-age empty ignored" (true, ageOf "x=y; Max-Age=" = NONE)
      val () = checkBool "negative max-age" (true, ageOf "x=y; Max-Age=-7" = SOME ~7)
      val () = checkBool "invalid max-age keeps the earlier one"
        (true, ageOf "x=y; Max-Age=5; Max-Age=abc" = SOME 5)
      val () = checkBool "last valid max-age wins"
        (true, ageOf "x=y; Max-Age=5; Max-Age=6" = SOME 6)

      (* RFC 6265 5.2: the pair is the text before the first ';' *)
      fun rejects s = not (isSome (Cookie.parseSetCookie s))
      val () = checkBool "leading ';' rejected" (true, rejects "; a=b")
      val () = checkBool "empty name rejected" (true, rejects "=b")
      val () = checkBool "blank name rejected" (true, rejects "  =b; Path=/")
      val () = checkBool "empty header rejected" (true, rejects "")
      val () = checkString "empty attribute segments are skipped"
        ("/", valOf (#path (valOf (Cookie.parseSetCookie "a=b;; ;Path=/;"))))

      (* round-trip *)
      val () = checkString "build/parse round-trip"
        (Cookie.build full, Cookie.build (valOf (Cookie.parseSetCookie (Cookie.build full))))

      (* ---- signed cookies ---- *)
      val () = section "signed"
      val key = "secret-key"
      val signed = SignedCookie.sign { key = key, name = "auth", value = "user-42" }
      val () = checkString "signed cookie name" ("auth", #name signed)
      val () = checkBool "signed value differs from plain"
        (true, #value signed <> "user-42")
      val pairs = Cookie.parseCookie (Cookie.build signed)
      val () = checkString "read back signed value"
        ("user-42", valOf (SignedCookie.read { key = key, name = "auth" } pairs))
      val () = checkBool "wrong key rejected"
        (true, not (isSome (SignedCookie.read { key = "other", name = "auth" } pairs)))
      val () = checkBool "absent cookie -> NONE"
        (true, not (isSome (SignedCookie.read { key = key, name = "missing" } pairs)))
      (* tamper: flip a char in the payload portion *)
      val tampered = List.map (fn (k, v) =>
                       if k = "auth"
                       then (k, "X" ^ String.extract (v, 1, NONE))
                       else (k, v)) pairs
      val () = checkBool "tampered token rejected"
        (true, not (isSome (SignedCookie.read { key = key, name = "auth" } tampered)))

      (* the MAC is bound to the cookie name *)
      fun readAs name v = SignedCookie.read { key = key, name = name } [(name, v)]
      val token = #value signed
      val () = checkBool "token moved to another cookie rejected"
        (true, readAs "session" token = NONE)
      (* The second pair would share the first one's MAC input if name and value
         were simply joined with '='. *)
      val macPart = fn v => List.last (String.fields (fn c => c = #".") v)
      fun macOf (n, v) =
        macPart (#value (SignedCookie.sign { key = key, name = n, value = v }))
      val () = checkBool "name and value cannot be regrouped"
        (true, macOf ("a", "b=c") <> macOf ("a=b", "c"))

      (* only the exact issued string verifies *)
      val () = checkBool "issued token accepted" (true, readAs "auth" token = SOME "user-42")
      val () = checkBool "unused payload bits rejected"
        (true, readAs "auth" ("dXNlci00Mh" ^ String.extract (token, 10, NONE)) = NONE)
      val () = checkBool "added padding rejected" (true, readAs "auth" (token ^ "=") = NONE)
      val () = checkBool "empty value round-trips"
        (true, readAs "e" (#value (SignedCookie.sign { key = key, name = "e", value = "" }))
               = SOME "")
    in
      ()
    end
end
