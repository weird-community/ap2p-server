(ns ap2p-services.mailbox-test
  "Mailbox tokens (the control-plane vector), the per-app store (deposit,
  replay, dedup, retention, ring buffer, restart) and the HTTP surface
  through `route`."
  (:require [cljs.test :refer [deftest is testing async]]
            [clojure.string :as str]
            [promesa.core :as p]
            [sqlite-cljs.query :as q]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.fixtures :as fx]
            [ap2p-services.mailbox-auth :as auth]
            [ap2p-services.mailbox-config :as mc]
            [ap2p-services.mailbox-server :as server]
            [ap2p-services.mailbox-store :as store]
            [ap2p-services.signal-server :as signal]))

(def vector-secret "0123456789abcdef")
(def vector-message "1787000000:app-uuid:deadbeef:bG9iYnk")
(def vector-sig (b/hmac-sha256-base64 vector-secret (str auth/+token-domain+ vector-message)))

(deftest control-plane-vector
  (is (= {:expiry 1787000000 :app-id "app-uuid" :room "lobby"} (auth/parse-token (str vector-message "." vector-sig) vector-secret)))
  (is (= (str vector-message "." vector-sig) (signal/mailbox-token vector-secret 1787000000 "app-uuid" "deadbeef" "lobby"))
      "the open mint signs with domain-separated HMAC-SHA256")
  (is (= :bad-signature (:error (auth/parse-token (str vector-message "." (b/hmac-sha1-base64 vector-secret vector-message)) vector-secret)))
      "raw coturn HMAC-SHA1 signature must be rejected"))

(deftest tampered-tokens-are-rejected
  (doseq [t [(str vector-message ".qmsWBAupi5ZO3RGvK4BgHkRuMlB=")
             (str "1787000000:other-app:deadbeef:bG9iYnk." vector-sig)
             (str "1787000000:app-uuid:deadbeef:b3RoZXI." vector-sig)
             (str "1799999999:app-uuid:deadbeef:bG9iYnk." vector-sig)
             vector-message "" "."]]
    (is (some? (:error (auth/parse-token t vector-secret))) t))
  (is (= :bad-signature (:error (auth/parse-token (str vector-message "." vector-sig) "wrong-secret")))))

(deftest room-scoping-expiry-and-app-scoped-tokens
  (let [room "a:b:c/orbitdb/zdpu"
        t (signal/mailbox-token vector-secret 1787000000 "app-uuid" "cafebabe" room)
        app-scoped (signal/mailbox-token vector-secret 1787000000 "app-uuid" "cafebabe" "")]
    (is (= room (:room (auth/parse-token t vector-secret))) "a room containing the separator survives")
    (is (nil? (auth/verify-token t vector-secret "app-uuid" room 1786999999)))
    (is (= :wrong-room (auth/verify-token t vector-secret "app-uuid" "other" 1786999999)))
    (is (= :wrong-app (auth/verify-token t vector-secret "other" room 1786999999)))
    (is (= :expired (auth/verify-token t vector-secret "app-uuid" room 1787000000)))
    (is (nil? (auth/verify-token app-scoped vector-secret "app-uuid" "any-room" 1786999999)) "valid in every room")))

(deftest bearer-header-parsing
  (is (= "tok" (auth/bearer-token "Bearer tok")))
  (is (= "tok" (auth/bearer-token "bEaReR   tok  ")))
  (is (nil? (auth/bearer-token "Basic tok")))
  (is (nil? (auth/bearer-token "Bearer ")))
  (is (nil? (auth/bearer-token nil))))

;; ---------------------------------------------------------------------------
;; The store
;; ---------------------------------------------------------------------------

(def limits {:ttl-hours 1 :max-mb 1 :max-message-kb 64})

(deftest deposit-replay-and-dedup
  (async done
    (let [clk (fx/clock)
          s (store/open! (fx/tmp-dir "ap2p-mb-") (:now clk))]
      (fx/done-after
       (p/let [r1 (store/append! s "room" (b/->bytes "one") limits ((:now clk)))
               r2 (store/append! s "room" (b/->bytes "two") limits ((:now clk)))
               again (store/append! s "room" (b/->bytes "one") limits ((:now clk)))
               other (store/append! s "other" (b/->bytes "one") limits ((:now clk)))
               fwd (store/read-page s "room" (js/BigInt 0) true 100 0)
               after (store/read-page s "room" (:seq r1) true 100 0)
               back (store/read-page s "room" (js/BigInt 0) false 1 0)
               empty-room (store/read-page s "nobody" (js/BigInt 0) true 100 0)]
         (is (false? (:deduped r1)))
         (is (= (inc (js/Number (js* "(~{} & 1048575n)" (:seq r1)))) (js/Number (js* "(~{} & 1048575n)" (:seq r2)))) "the counter advances within one millisecond")
         (is (= (js/Math.floor (/ ((:now clk)) 1)) (store/seq-ms (:seq r1))) "the high bits are the millisecond clock")
         (is (true? (:deduped again)))
         (is (= (str (:seq r1)) (str (:seq again))))
         (is (false? (:deduped other)) "dedup is per room")
         (is (= ["one" "two"] (map (comp b/bytes->string :payload) (:records fwd))))
         (is (= (:id r1) (b/hex (b/slice-bytes (b/sha256 "one") 0 16))))
         (is (= ["two"] (map (comp b/bytes->string :payload) (:records after))))
         (is (= ["two"] (map (comp b/bytes->string :payload) (:records back))))
         (is (true? (:has-more back)))
         (is (= (str (:seq r1)) (str (:oldest-seq fwd))))
         (is (= (str (:seq r2)) (str (:latest-seq fwd))))
         (is (= {:records [] :has-more false} (select-keys empty-room [:records :has-more])))
         (is (= (+ (* 3 46) 4 4 5 3 3 3) (store/size s)) "46 + room + payload per row")
         (store/close! s))
       done))))

(deftest ttl-eviction-and-expired-rows-are-never-served
  (async done
    (let [clk (fx/clock)
          s (store/open! (fx/tmp-dir "ap2p-mb-") (:now clk))]
      (fx/done-after
       (p/let [_ (store/append! s "r" (b/->bytes "old") limits ((:now clk)))
               _ ((:advance! clk) (* 30 60000))
               _ (store/append! s "r" (b/->bytes "new") limits ((:now clk)))
               _ ((:advance! clk) (* 31 60000))
               page (store/read-page s "r" (js/BigInt 0) true 100 (- ((:now clk)) 3600000))
               _ (is (= ["new"] (map (comp b/bytes->string :payload) (:records page))) "past the retention, unserved even before a sweep")
               freed (store/sweep! s limits ((:now clk)))
               _ (is (= (+ 46 1 3) freed))
               _ ((:advance! clk) (* 60 60000))
               _ (store/sweep! s limits ((:now clk)))]
         (is (= 0 (store/size s)))
         (store/close! s))
       done))))

(deftest ring-buffer-drops-the-oldest-over-the-cap
  (async done
    (let [clk (fx/clock)
          s (store/open! (fx/tmp-dir "ap2p-mb-") (:now clk))
          lim {:ttl-hours 1 :max-mb 1 :max-message-kb 1024}
          chunk (fn [i] (b/->bytes (str i (apply str (repeat 300000 "x")))))]
      (fx/done-after
       (p/let [_ (p/doseq [i (range 5)] (store/append! s "r" (chunk i) lim ((:now clk))))
               page (store/read-page s "r" (js/BigInt 0) true 100 0)]
         (is (= ["2" "3" "4"] (map #(subs (b/bytes->string (:payload %)) 0 1) (:records page))) "oldest first")
         (is (<= (store/size s) 1048576))
         (store/close! s))
       done))))

(deftest oversized-messages-are-refused
  (async done
    (let [s (store/open! (fx/tmp-dir "ap2p-mb-"))]
      (fx/done-after
       (p/let [r (store/append! s "r" (b/->bytes (apply str (repeat 2049 "x"))) {:max-message-kb 2} (b/now-ms))]
         (is (= {:error :too-large} r))
         (is (= 0 (store/size s)))
         (store/close! s))
       done))))

(deftest survives-a-restart-with-monotonic-seqs
  (async done
    (let [clk (fx/clock)
          dir (fx/tmp-dir "ap2p-mb-")
          s (store/open! dir (:now clk))]
      (fx/done-after
       (p/let [r1 (store/append! s "r" (b/->bytes "a") limits ((:now clk)))
               _ (store/close! s)
               s2 (store/open! dir (:now clk))
               r2 (store/append! s2 "r" (b/->bytes "b") limits ((:now clk)))
               page (store/read-page s2 "r" (js/BigInt 0) true 100 0)]
         (is (js* "(~{} > ~{})" (:seq r2) (:seq r1)) "the counter resumed within the same millisecond")
         (is (= ["a" "b"] (map (comp b/bytes->string :payload) (:records page))))
         (is (= (store/size s2) (+ 46 1 1 46 1 1)))
         (store/close! s2))
       done))))

;; ---------------------------------------------------------------------------
;; The HTTP surface
;; ---------------------------------------------------------------------------

(defn mb-config [& [{:keys [origins max-disk apps]}]]
  {"node" {"secret" vector-secret "max_disk_bytes" (or max-disk 0)}
   "apps" (or apps {"app-uuid" {"hosts" ["chat.example.com"] "origins" (or origins []) "open_mint" true "limits" {"mailbox_max_message_kb" 1}}})})

(defn setup [& [opts]]
  (let [clk (fx/clock 1786000000000)
        root (fx/tmp-dir "ap2p-mbs-")
        reg (fx/registry-of mc/parse (mb-config opts))
        m (server/make-manager root reg {:now-ms (:now clk) :log (fn [& _])})]
    (server/apply-config! m (c/current reg))
    {:clk clk :root root :reg reg :m m}))

(def token (signal/mailbox-token vector-secret 1787000000 "app-uuid" "cafebabe" ""))

(defn call [m method path & [{:keys [headers body host query] :or {host "chat.example.com"}}]]
  (server/route m "0.1.0"
                {:method method :path path :raw-path path :host host :query (or query {})
                 :headers (merge {"authorization" (str "Bearer " token)} headers) :remote-ip "127.0.0.1"}
                (fn [limit] (let [bytes (b/->bytes body)] (p/resolved {:bytes (b/slice-bytes bytes 0 (min (inc limit) (b/byte-length bytes))) :over? (> (b/byte-length bytes) limit)})))))

(defn json-of [r] (b/json-parse (:body r)))

(def room-path (str server/api-prefix (js/encodeURIComponent "/orbitdb/zdpu:x") "/messages"))

(deftest deposit-and-replay-over-http
  (async done
    (let [{:keys [m]} (setup)]
      (fx/done-after
       (p/let [d1 (call m "POST" room-path {:body "hello"})
               d2 (call m "POST" room-path {:body "hello"})
               r (call m "GET" room-path {:query {"after" "0" "limit" "10"}})
               bad-limit (call m "GET" room-path {:query {"limit" "0"}})
               bad-cursor (call m "GET" room-path {:query {"before" "-1"}})
               empty-body (call m "POST" room-path {:body ""})
               big (call m "POST" room-path {:body (apply str (repeat 1025 "x"))})
               health (call m "GET" "/healthz")]
         (is (= 201 (:status d1)))
         (is (= 200 (:status d2)))
         (is (= ["deduped" "expires_at" "id" "seq"] (keys (js->clj (.parse js/JSON (:body d1))))) "keys in byte order")
         (is (= (+ 1786000000 (* 24 3600)) (get (json-of d1) "expires_at")))
         (is (true? (get (json-of d2) "deduped")))
         (is (string? (get (json-of d1) "seq")) "seqs are strings")
         (is (= [{"seq" (get (json-of d1) "seq") "id" (get (json-of d1) "id") "ts" 1786000000000 "payload" "aGVsbG8="}] (get (json-of r) "messages")))
         (is (= [false (get (json-of d1) "seq") (get (json-of d1) "seq")] ((juxt #(get % "has_more") #(get % "oldest_seq") #(get % "latest_seq")) (json-of r))))
         (is (= [400 {"error" "bad_limit"}] [(:status bad-limit) (json-of bad-limit)]))
         (is (= [400 {"error" "bad_cursor"}] [(:status bad-cursor) (json-of bad-cursor)]))
         (is (= [400 {"error" "empty_body"}] [(:status empty-body) (json-of empty-body)]))
         (is (= [413 {"error" "message_too_large"}] [(:status big) (json-of big)]))
         (is (= {"ok" true "version" "0.1.0" "apps" 1 "cached_bytes" (+ 46 15 5) "max_disk_bytes" 0 "full" false "per_app" {"app-uuid" (+ 46 15 5)}} (json-of health))))
       done))))

(deftest tokens-gate-every-call
  (async done
    (let [{:keys [m clk]} (setup)
          other-room (signal/mailbox-token vector-secret 1787000000 "app-uuid" "cafebabe" "elsewhere")]
      (fx/done-after
       (p/let [missing (call m "GET" room-path {:headers {"authorization" ""}})
               bad (call m "GET" room-path {:headers {"authorization" "Bearer nope.x"}})
               scoped (call m "GET" room-path {:headers {"authorization" (str "Bearer " other-room)}})
               _ ((:set! clk) 1787000001000)
               expired (call m "GET" room-path)
               method (call m "PUT" room-path)]
         (is (= [401 {"error" "missing_token"}] [(:status missing) (json-of missing)]))
         (is (= [401 {"error" "invalid_token"}] [(:status bad) (json-of bad)]))
         (is (= [403 {"error" "token_out_of_scope"}] [(:status scoped) (json-of scoped)]))
         (is (= [401 {"error" "token_expired"}] [(:status expired) (json-of expired)]))
         (is (= 401 (:status method)) "the token is checked before the method"))
       done))))

(deftest origins-hosts-and-paths
  (async done
    (let [{:keys [m]} (setup {:origins ["https://ok.example"]})]
      (fx/done-after
       (p/let [refused (call m "GET" room-path {:headers {"origin" "https://evil.example"}})
               browser (call m "GET" room-path {:headers {"origin" "https://ok.example"}})
               daemon (call m "GET" room-path)
               preflight (call m "OPTIONS" room-path {:headers {"origin" "https://ok.example"}})
               unknown (call m "GET" room-path {:host "nope.example.com"})
               no-room (call m "GET" (str server/api-prefix "/messages"))
               bad-path (call m "GET" "/elsewhere")]
         (is (= [403 {"error" "origin_not_allowed"}] [(:status refused) (json-of refused)]))
         (is (= 200 (:status browser)))
         (is (= "https://ok.example" (get-in browser [:headers "Access-Control-Allow-Origin"])))
         (is (= 200 (:status daemon)) "no Origin: a daemon, admitted on its token")
         (is (= "*" (get-in daemon [:headers "Access-Control-Allow-Origin"])))
         (is (= [204 "GET, POST, OPTIONS"] [(:status preflight) (get-in preflight [:headers "Access-Control-Allow-Methods"])]))
         (is (= [404 {"error" "unknown_app"}] [(:status unknown) (json-of unknown)]))
         (is (= [404 {"error" "not_found"}] [(:status no-room) (json-of no-room)]))
         (is (= 404 (:status bad-path))))
       done))))

(deftest room-ids-with-slashes-round-trip
  (is (= "/orbitdb/zdpu:x" (server/room-from-path room-path)))
  (is (nil? (server/room-from-path (str server/api-prefix "%zz/messages"))))
  (is (nil? (server/room-from-path (str server/api-prefix (apply str (repeat 4097 "r")) "/messages"))) "rooms are capped at 4 KiB"))

(deftest a-full-node-refuses-deposits
  (async done
    (let [{:keys [m]} (setup {:max-disk 60})]
      (fx/done-after
       (p/let [first-one (call m "POST" room-path {:body "hello"})
               second-one (call m "POST" room-path {:body "world"})
               health (call m "GET" "/healthz")]
         (is (= 201 (:status first-one)))
         (is (= [507 {"error" "node_storage_full"}] [(:status second-one) (json-of second-one)]))
         (is (true? (get (json-of health) "full"))))
       done))))

(deftest disabling-the-mailbox-drops-its-data
  (async done
    (let [{:keys [m root reg]} (setup)]
      (fx/done-after
       (p/let [_ (call m "POST" room-path {:body "hello"})]
         (is (= ["app-uuid"] (b/subdirectories root)))
         (b/mkdirs! (b/path-join root "orphan-unmanaged"))
         (b/mkdirs! (b/path-join root "orphan-managed"))
         (b/write-private-text! (b/path-join root "orphan-managed" store/+marker-file+) "ap2p-mailbox-v1\n")
         (c/install! reg (mc/parse (fx/json (mb-config {:apps {}}))))
         (server/apply-config! m (c/current reg))
         (is (= ["orphan-unmanaged"] (b/subdirectories root)) "only manager-owned directories are removed")
         (is (= {} (server/sizes m))))
       done))))

(deftest per-room-eviction-and-replay-byte-cap
  (async done
    (let [clk (fx/clock)
          s (store/open! (fx/tmp-dir "ap2p-mb-cap-") (:now clk))
          lim {:ttl-hours 1 :max-mb 32 :max-message-kb 2048}
          big-msg (b/->bytes (apply str (repeat (* 600 1024) "z")))]
      (fx/done-after
       (p/let [_ (store/append! s "innocent" (b/->bytes "keep-me") lim ((:now clk)))
               ;; Flood "noisy" past the 4 MiB room cap (32/16 = 2 -> floor 4 MiB)
               _ (p/doseq [i (range 10)]
                   (store/append! s "noisy" (b/->bytes (str i (apply str (repeat (* 600 1024) "n")))) lim ((:now clk))))
               innocent-page (store/read-page s "innocent" (js/BigInt 0) true 10 0)
               _ (store/append! s "replay" big-msg lim ((:now clk)))
               _ (store/append! s "replay" (b/->bytes (str "2" (apply str (repeat (* 600 1024) "y")))) lim ((:now clk)))
               replay-page (store/read-page s "replay" (js/BigInt 0) true 10 0)]
         (is (= ["keep-me"] (mapv (comp b/bytes->string :payload) (:records innocent-page)))
             "flooding one room must not evict another room's mail")
         (is (= 1 (count (:records replay-page))) "1 MiB byte cap stops after first 600 KiB row")
         (is (true? (:has-more replay-page)))
         (store/close! s))
       done))))

(deftest a-suspended-app-keeps-its-data-and-is-refused-until-resumed
  (async done
    (let [{:keys [m root reg]} (setup)
          app (fn [suspended?] {"app-uuid" (cond-> {"hosts" ["chat.example.com"] "origins" [] "open_mint" true "limits" {"mailbox_max_message_kb" 1}}
                                             suspended? (assoc "suspended" true))})]
      (fx/done-after
       (p/let [d1 (call m "POST" room-path {:body "hello"})
               _ (c/install! reg (mc/parse (fx/json (mb-config {:apps (app true)}))))
               _ (server/apply-config! m (c/current reg))
               dirs (b/subdirectories root)
               sizes (server/sizes m)
               deposit (call m "POST" room-path {:body "world"})
               replay (call m "GET" room-path {:query {"after" "0"}})
               no-token (call m "GET" room-path {:headers {"authorization" ""}})
               _ (server/sweep-all! m)
               _ (c/install! reg (mc/parse (fx/json (mb-config {:apps (app false)}))))
               _ (server/apply-config! m (c/current reg))
               back (call m "GET" room-path {:query {"after" "0"}})]
         (is (= 201 (:status d1)))
         (is (= ["app-uuid"] dirs) "suspended: the app's data directory stays")
         (is (= {"app-uuid" (+ 46 15 5)} sizes) "and its rows")
         (is (= [402 {"error" "app_suspended"}] [(:status deposit) (json-of deposit)]) "nothing is taken while suspended")
         (is (= [402 {"error" "app_suspended"}] [(:status replay) (json-of replay)]) "nothing is served")
         (is (= 401 (:status no-token)) "the token is checked first")
         (is (= 200 (:status back)))
         (is (= ["aGVsbG8="] (mapv #(get % "payload") (get (json-of back) "messages"))) "resumed with everything it had"))
       done))))

(deftest secure-delete-zeroizes-expired-bytes-on-disk
  (async done
    (let [clk (fx/clock 1786000000000)
          dir (fx/tmp-dir "ap2p-mb-zd-")
          s (store/open! dir (:now clk))
          marker "AP2P-ZEROIZE-MARKER-9876543210-SECRET-PAYLOAD"
          contains-marker? (fn [path]
                             (when (b/stat path)
                               (>= (b/index-of-bytes (b/read-bytes path) marker) 0)))
          db-path (b/path-join dir "mailbox.sqlite")
          wal-path (b/path-join dir "mailbox.sqlite-wal")]
      (fx/done-after
       (p/let [sd (q/query-value! (:db @s) "PRAGMA secure_delete")
               _ (store/append! s "r" (b/->bytes marker) limits ((:now clk)))
               _ ((:advance! clk) (* 2 3600000))
               freed (store/sweep! s limits ((:now clk)))
               _ (store/close! s)]
         (is (= 1 (js/Number sd)) "PRAGMA secure_delete must be ON")
         (is (pos? freed))
         (is (not (contains-marker? db-path)) "expired payload bytes must not remain in sqlite file")
         (is (not (contains-marker? wal-path)) "expired payload bytes must not remain in WAL file"))
       done))))
