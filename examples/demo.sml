(* demo.sml - RFC 6265 cookie build/parse and HMAC-signed cookie round-trip.
   Deterministic: no wall-clock, no unseeded randomness, no environment reads. *)

structure C = Cookie
structure S = SignedCookie

fun sameSiteToString ssOpt =
  case ssOpt of
      NONE => "-"
    | SOME C.Strict => "Strict"
    | SOME C.Lax => "Lax"
    | SOME C.None => "None"

fun optOr d s = Option.getOpt (s, d)
fun optIntOr d n = case n of SOME i => Int.toString i | NONE => d

val () = print "sml-cookie demo\n"

val () = print "\nBare cookie:\n"
val bare = C.cookie "SID" "31d4d96e407aad42"
val () = print ("  " ^ C.build bare ^ "\n")

val () = print "\nFully-attributed cookie:\n"
val full =
  { name = "SID", value = "31d4d96e407aad42"
  , path = SOME "/", domain = SOME "example.com"
  , maxAge = SOME 3600, expires = NONE
  , secure = true, httpOnly = true, sameSite = SOME C.Lax }
val fullStr = C.build full
val () = print ("  " ^ fullStr ^ "\n")

val () = print "\nRound-trip via parseSetCookie:\n"
val () =
  case C.parseSetCookie fullStr of
      NONE => print "  parse failed\n"
    | SOME sc =>
        print ("  name=" ^ #name sc ^ " value=" ^ #value sc
               ^ " path=" ^ optOr "-" (#path sc)
               ^ " domain=" ^ optOr "-" (#domain sc)
               ^ " maxAge=" ^ optIntOr "-" (#maxAge sc)
               ^ " secure=" ^ Bool.toString (#secure sc)
               ^ " httpOnly=" ^ Bool.toString (#httpOnly sc)
               ^ " sameSite=" ^ sameSiteToString (#sameSite sc) ^ "\n")

val () = print "\nExpires formatted as an IMF-fixdate:\n"
val expiresDate : DateTime.date = { year = 1994, month = 11, day = 6 }
val () = print ("  " ^ C.httpDate expiresDate (8, 49, 37) ^ "\n")

val () = print "\nSigned cookie round-trip:\n"
val key = "my-secret-key"
val signed = S.sign { key = key, name = "auth", value = "user-42" }
val () = print ("  Set-Cookie: " ^ C.build signed ^ "\n")
val pairs = C.parseCookie (#name signed ^ "=" ^ #value signed)
val () =
  case S.read { key = key, name = "auth" } pairs of
      SOME v => print ("  verified value = " ^ v ^ "\n")
    | NONE => print "  verification failed\n"

val () = print "\nTamper detection:\n"
val tampered =
  List.map (fn (n, v) => if n = "auth" then (n, v ^ "x") else (n, v)) pairs
val () =
  case S.read { key = key, name = "auth" } tampered of
      SOME v => print ("  unexpectedly verified: " ^ v ^ "\n")
    | NONE => print "  tampered cookie rejected (NONE)\n"

(* ---- Builders, strict validation and value encoding ---- *)
val () = print "\nBuilt with updaters and checked:\n"
val session =
  C.withSameSite C.Lax (C.withHttpOnly true (C.withSecure true
    (C.withMaxAge 1800 (C.withPath "/" (C.cookie "__Host-sid" "8f2c41d0")))))
val () =
  case C.buildChecked session of
      SOME text => print ("  " ^ text ^ "\n")
    | NONE => print "  refused\n"

val () = print "\nWhat validate reports for a careless cookie:\n"
val careless =
  C.withSameSite C.None (C.withDomain ".shop.example" (C.cookie "__Host-cart" "two items"))
val () =
  List.app (fn e => print ("  - " ^ C.errorToString e ^ "\n")) (C.validate careless)
val () =
  print ("  buildChecked: "
         ^ (case C.buildChecked careless of SOME _ => "built" | NONE => "NONE") ^ "\n")

val () = print "\nArbitrary text as a cookie value:\n"
val note = "caf\195\169; 50% off, \"today\""
val encoded = C.encodeValue note
val () = print ("  encoded: " ^ encoded ^ "\n")
val () =
  print ("  decodes back: "
         ^ Bool.toString (C.decodeValue encoded = SOME note) ^ "\n")

val () = print "\nDeleting a cookie:\n"
val () = print ("  " ^ C.build (C.withPath "/" (C.expire "__Host-sid")) ^ "\n")

(* ---- Dates ---- *)
val () = print "\nCookie dates (RFC 6265 5.1.1), three spellings of one instant:\n"
fun showDate s =
  print ("  " ^ StringCvt.padRight #" " 34 s ^ "-> "
         ^ (case C.parseCookieDate s of
                SOME dt => C.httpDateOf dt
              | NONE => "not a cookie date") ^ "\n")
val () =
  List.app showDate
    [ "Wed, 09 Jun 2032 10:18:14 GMT"
    , "Wednesday, 09-Jun-32 10:18:14 GMT"
    , "Wed Jun  9 10:18:14 2032"
    , "2032-06-09T10:18:14Z" ]
val () = print ("  one hour after the epoch: " ^ C.httpDateOfEpoch 3600 ^ "\n")

(* ---- Parsing as a user agent would ---- *)
fun showCookie (sc : C.set_cookie) =
  "domain=" ^ optOr "-" (#domain sc) ^ " path=" ^ optOr "-" (#path sc)
  ^ " maxAge="
  ^ (case #maxAge sc of
         NONE => "-"
       | SOME n => if n < 0 then "-" ^ Int.toString (~n) else Int.toString n)

val received = "pref=dark; Domain=.Shop.Example; Path=settings; Max-Age=99999999999; Partitioned; Priority=High"
val () = print "\nOne header, read three ways:\n"
val () = print ("  " ^ received ^ "\n")
val () =
  case C.parseSetCookie received of
      SOME sc => print ("  parseSetCookie:    " ^ showCookie sc ^ "\n")
    | NONE => print "  parseSetCookie:    NONE\n"
val () =
  case C.parseSetCookieRfc received of
      SOME sc => print ("  parseSetCookieRfc: " ^ showCookie sc ^ "\n")
    | NONE => print "  parseSetCookieRfc: NONE\n"
val () =
  case C.parseSetCookieExt received of
      SOME (_, extras) =>
        print ("  parseSetCookieExt: extras = "
               ^ String.concatWith ", "
                   (List.map (fn (k, v) => if v = "" then k else k ^ "=" ^ v) extras)
               ^ "\n")
    | NONE => print "  parseSetCookieExt: NONE\n"
val () =
  print ("  buildExt: "
         ^ C.buildExt (C.withSecure true (C.cookie "pref" "dark"), [("Partitioned", "")])
         ^ "\n")
(* An extra whose name would be trimmed into a real attribute is refused. *)
val () =
  print ("  buildExt with an extra named \"Secure \": "
         ^ ((C.buildExt (C.cookie "pref" "dark", [("Secure ", "")]))
            handle C.Invalid msg => "refused (" ^ msg ^ ")")
         ^ "\n")
val () =
  print ("  validateExt of the same: "
         ^ String.concatWith "; "
             (List.map C.errorToString
                (C.validateExt (C.cookie "pref" "dark", [("Secure ", "")])))
         ^ "\n")

(* ---- Request header helpers ---- *)
val () = print "\nRequest header:\n"
val requestHeader = C.buildCookieHeader [("lang", "en"), ("tab", "1"), ("tab", "2")]
val () = print ("  Cookie: " ^ requestHeader ^ "\n")
val requestPairs = C.parseCookie requestHeader
val () = print ("  lookup lang    = " ^ optOr "-" (C.lookup "lang" requestPairs) ^ "\n")
val () =
  print ("  lookupAll tab  = " ^ String.concatWith "," (C.lookupAll "tab" requestPairs) ^ "\n")

(* ---- Signed cookies that expire, and key rotation ---- *)
val () = print "\nSigned cookie with an expiry time (epoch seconds are an argument):\n"
val issued =
  S.signWithExpiry { key = "key-2", name = "login", value = "user-42", expiresAt = 2000000000 }
val () = print ("  Set-Cookie: " ^ C.build issued ^ "\n")
val loginPairs = [("login", "planted-by-someone-else"), ("login", #value issued)]
fun freshAt now =
  print ("  read at " ^ LargeInt.toString now ^ ": "
         ^ (case S.readFresh { key = "key-2", name = "login", now = now } loginPairs of
                SOME v => v
              | NONE => "NONE (expired or invalid)") ^ "\n")
val () = freshAt 1999999999
val () = freshAt 2000000000

val () = print "\nKey rotation:\n"
val oldCookie = S.sign { key = "key-1", name = "auth", value = "user-7" }
val oldPairs = [("auth", #value oldCookie)]
val () =
  print ("  new key only:        "
         ^ optOr "NONE" (S.readAny { keys = ["key-2"], name = "auth" } oldPairs) ^ "\n")
val () =
  print ("  new key, then old:   "
         ^ optOr "NONE" (S.readAny { keys = ["key-2", "key-1"], name = "auth" } oldPairs) ^ "\n")
