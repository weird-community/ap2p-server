(ns ap2p-services.mailbox-server
  "The mailbox's HTTP surface, plain HTTP on loopback behind the reverse
  proxy (which forwards the request URI verbatim, so percent-encoded room
  ids keep their slashes, and sets X-Real-IP):

  - `POST /mailbox/v1/rooms/<room>/messages` (body = the opaque payload):
    201 {deduped expires_at id seq}, 200 with deduped true when the
    payload is already held;
  - `GET /mailbox/v1/rooms/<room>/messages?after=|before=&limit=`: 200
    {has_more latest_seq messages [{id payload (base64) seq ts}]
    oldest_seq}, seqs as strings;
  - `GET /healthz`: {apps cached_bytes full max_disk_bytes ok per_app
    version}, what the node agent reports and bills from.

  Every API call needs `Authorization: Bearer <token>` (401 missing_token,
  invalid_token, token_expired; 403 token_out_of_scope). The origin
  allowlist is a browser control: a request with no Origin passes on its
  token alone; a disallowed Origin is 403 origin_not_allowed. Deposits are
  limited per address (60/min) and per app (1200/min), reads per address
  (120/min by default); deposits answer 507 node_storage_full at the node ceiling.

  An app the config marks `suspended` (its owner's credit ran out) is
  refused: every call answers 402 app_suspended after the token check,
  and nothing it holds is touched; the mark gone, it is served again with
  everything it had.

  The manager holds one store per configured app (a suspended one
  included: its data is kept and its own retention still applies), drops
  the data of apps that left the config (and of directories no app
  claims), and sweeps retention every minute."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.json-raw :as raw]
            [ap2p-services.mailbox-auth :as auth]
            [ap2p-services.mailbox-config :as mc]
            [ap2p-services.mailbox-store :as store]))

(def api-prefix "The path the reverse proxy forwards to the mailbox." "/mailbox/v1/rooms/")
(def +default-limit+ "Replay page size when none is asked." 100)
(def +max-limit+ "The largest replay page." 500)
(def +max-room-bytes+ "The longest room id, in bytes." 4096)
(def +max-int64+ "The largest cursor kept." (js/BigInt "9223372036854775807"))

;; ---------------------------------------------------------------------------
;; The manager
;; ---------------------------------------------------------------------------

(defn- cleanup-app-dir! [dir]
  (doseq [f ["mailbox.sqlite" "mailbox.sqlite-wal" "mailbox.sqlite-shm" ".ap2p-mailbox"]]
    (b/unlink-file! (b/path-join dir f)))
  (b/rmdir-if-empty! dir))

(defn- try-acquire-mb-inflight!
  ([inflight app-id ip-key reserve-bytes]
   (try-acquire-mb-inflight! inflight :deposit app-id ip-key reserve-bytes))
  ([inflight kind app-id ip-key reserve-bytes]
   (let [ok? (atom false)
         replay? (= :replay kind)
         ip-slot-cap (if replay? 16 4)
         app-slot-cap (if replay? 64 16)
         node-slot-cap (if replay? 256 128)
         per-ip-byte-cap (max (* 8 1048576) reserve-bytes)
         per-app-byte-cap (max (* 32 1048576) (* 2 reserve-bytes))
         node-byte-cap (max (* 128 1048576) (* 4 reserve-bytes))
         total-k (if replay? :replay-total :deposit-total)
         bytes-k (if replay? :replay-bytes :deposit-bytes)
         ip-k (if replay? :by-ip-replay :by-ip-deposit)
         app-k (if replay? :by-app-replay :by-app-deposit)
         ip-b-k (if replay? :by-ip-replay-bytes :by-ip-deposit-bytes)
         app-b-k (if replay? :by-app-replay-bytes :by-app-deposit-bytes)]
     (swap! inflight
            (fn [st]
              (let [total (get st total-k 0)
                    bytes (get st bytes-k 0)
                    by-ip (get st ip-k {})
                    by-app (get st app-k {})
                    by-ip-bytes (get st ip-b-k {})
                    by-app-bytes (get st app-b-k {})
                    ip-cnt (get by-ip ip-key 0)
                    app-cnt (get by-app app-id 0)
                    ip-b (get by-ip-bytes ip-key 0)
                    app-b (get by-app-bytes app-id 0)]
                (if (and (< ip-cnt ip-slot-cap)
                         (< app-cnt app-slot-cap)
                         (< total node-slot-cap)
                         (<= (+ ip-b reserve-bytes) per-ip-byte-cap)
                         (<= (+ app-b reserve-bytes) per-app-byte-cap)
                         (<= (+ bytes reserve-bytes) node-byte-cap))
                  (do (reset! ok? true)
                      (assoc st
                             total-k (inc total)
                             bytes-k (+ bytes reserve-bytes)
                             ip-k (assoc by-ip ip-key (inc ip-cnt))
                             app-k (assoc by-app app-id (inc app-cnt))
                             ip-b-k (assoc by-ip-bytes ip-key (+ ip-b reserve-bytes))
                             app-b-k (assoc by-app-bytes app-id (+ app-b reserve-bytes))))
                  (do (reset! ok? false) st)))))
     @ok?)))

(defn- release-mb-inflight!
  ([inflight app-id ip-key reserve-bytes]
   (release-mb-inflight! inflight :deposit app-id ip-key reserve-bytes))
  ([inflight kind app-id ip-key reserve-bytes]
   (let [replay? (= :replay kind)
         total-k (if replay? :replay-total :deposit-total)
         bytes-k (if replay? :replay-bytes :deposit-bytes)
         ip-k (if replay? :by-ip-replay :by-ip-deposit)
         app-k (if replay? :by-app-replay :by-app-deposit)
         ip-b-k (if replay? :by-ip-replay-bytes :by-ip-deposit-bytes)
         app-b-k (if replay? :by-app-replay-bytes :by-app-deposit-bytes)]
     (swap! inflight
            (fn [st]
              (let [by-ip (get st ip-k {})
                    by-app (get st app-k {})
                    by-ip-bytes (get st ip-b-k {})
                    by-app-bytes (get st app-b-k {})
                    next-ip (dec (get by-ip ip-key 0))
                    next-app (dec (get by-app app-id 0))
                    next-ip-b (- (get by-ip-bytes ip-key 0) reserve-bytes)
                    next-app-b (- (get by-app-bytes app-id 0) reserve-bytes)]
                (assoc st
                       total-k (max 0 (dec (get st total-k 0)))
                       bytes-k (max 0 (- (get st bytes-k 0) reserve-bytes))
                       ip-k (if (pos? next-ip) (assoc by-ip ip-key next-ip) (dissoc by-ip ip-key))
                       app-k (if (pos? next-app) (assoc by-app app-id next-app) (dissoc by-app app-id))
                       ip-b-k (if (pos? next-ip-b) (assoc by-ip-bytes ip-key next-ip-b) (dissoc by-ip-bytes ip-key))
                       app-b-k (if (pos? next-app-b) (assoc by-app-bytes app-id next-app-b) (dissoc by-app-bytes app-id)))))))))

(defn make-manager
  "The manager of data directory ROOT over the config registry REGISTRY.
   OPTS :now-ms, :log, :other-bytes-fn."
  ([root registry] (make-manager root registry {}))
  ([root registry {:keys [now-ms log other-bytes-fn]}]
   {:root root :registry registry :now (or now-ms b/now-ms) :log (or log b/log!)
    :other-bytes-fn (or other-bytes-fn (constantly 0))
    :stores (atom {})
    :inflight (atom {})
    :limiters {:deposit-ip (c/window-limiter 60 60000 (or now-ms b/now-ms))
               :deposit-app (c/window-limiter 1200 60000 (or now-ms b/now-ms))
               :read-ip (c/window-limiter 120 60000 (or now-ms b/now-ms))}}))

(defn config "The current mailbox config of M." [m] (c/current (:registry m)))

(defn store-of
  "The store of APP-ID, opened on first use."
  [m app-id]
  (or (get @(:stores m) app-id)
      (let [s (store/open! (b/path-join (:root m) app-id) (:now m))]
        (swap! (:stores m) assoc app-id s)
        s)))

(defn sizes "{app-id bytes} of the open stores of M." [m] (into {} (map (fn [[id s]] [id (store/size s)])) @(:stores m)))

(defn full?
  "True when the node ceiling is set and the stores' total reached it."
  [m]
  (let [max-disk (get-in (config m) [:node :max-disk-bytes] 0)
        other ((:other-bytes-fn m))]
    (and (pos? max-disk) (>= (+ (reduce + 0 (vals (sizes m))) other) max-disk))))

(defn apply-config!
  "Reconciles M against CONFIG: purges, closes, and deletes only mailbox
   files for stores whose app is gone (leaving any sibling files intact),
   and opens a store for every configured app."
  [m config]
  (let [apps (:apps config)]
    (doseq [[id s] @(:stores m) :when (not (contains? apps id))]
      (store/purge-and-close! s)
      (swap! (:stores m) dissoc id)
      (cleanup-app-dir! (b/path-join (:root m) id))
      ((:log m) "mailbox: dropped data for" id "(mailbox disabled or app removed)"))
    (doseq [d (b/subdirectories (:root m))
            :when (and (not (contains? apps d))
                       (store/managed-dir? (b/path-join (:root m) d)))]
      (cleanup-app-dir! (b/path-join (:root m) d)))
    (doseq [id (keys apps)]
      (try (store-of m id) (catch :default e ((:log m) "mailbox: cannot open store for" id (ex-message e)))))))

(defn sweep-all!
  "Applies retention and the byte caps to every configured app."
  [m]
  (p/all (for [[id app] (:apps (config m))]
           (-> (p/do (store/sweep! (store-of m id) (:limits app) ((:now m))))
               (p/catch (fn [e] ((:log m) "mailbox: sweep failed for" id (ex-message e))))))))

(defn close-all! "Closes every store of M." [m] (doseq [[_ s] @(:stores m)] (store/close! s)))

;; ---------------------------------------------------------------------------
;; Handlers
;; ---------------------------------------------------------------------------

(defn json-response
  "STATUS with the JSON of the map BODY (keys in byte order, a trailing
   newline) and the headers EXTRA."
  [status body extra]
  (let [render (fn render [v]
                 (cond (map? v) (b/go-escape (raw/render-object (map (fn [[k x]] [(name k) (render x)]) (sort-by (comp name key) v))))
                       (sequential? v) (str "[" (str/join "," (map render v)) "]")
                       :else (b/go-escape (.stringify js/JSON (clj->js v)))))]
    {:status status :headers (merge extra {"Content-Type" "application/json"}) :body (str (render body) "\n")}))

(defn- error [status code extra] (json-response status {"error" code} extra))

(defn room-from-path
  "The room of the raw (still percent-encoded) PATH
   `/mailbox/v1/rooms/<room>/messages`, or nil."
  [path]
  (when (and (str/starts-with? path api-prefix) (str/ends-with? path "/messages"))
    (let [encoded (subs path (count api-prefix) (- (count path) (count "/messages")))]
      (when-not (str/blank? encoded)
        (when-let [room (b/path-unescape encoded)]
          (when (<= (b/byte-length room) +max-room-bytes+) room))))))

(defn parse-cursor
  "The BigInt of the unsigned decimal S (at most 2^64-1, kept at most
   2^63-1), or nil."
  [s]
  (when (re-matches #"[0-9]+" (str s))
    (let [n (js/BigInt s)]
      (when (js* "(~{} <= 18446744073709551615n)" n)
        (if (js* "(~{} > ~{})" n +max-int64+) +max-int64+ n)))))

(defn deposit
  "A deposit of BODY ({:bytes :over? :timeout?}) in ROOM of APP."
  [m app room {:keys [bytes over? timeout?]} cors]
  (let [limits (:limits app)]
    (cond
      timeout? (p/resolved (error 408 "body_timeout" (assoc cors "Connection" "close")))
      (full? m) (p/resolved (error 507 "node_storage_full" cors))
      (or over? (> (b/byte-length bytes) (mc/max-message-bytes limits))) (p/resolved (error 413 "message_too_large" cors))
      (zero? (b/byte-length bytes)) (p/resolved (error 400 "empty_body" cors))
      :else
      (-> (p/let [s (store-of m (:id app))
                  now ((:now m))
                  r (store/append! s room bytes limits now)]
            (if (:error r)
              (error 413 "message_too_large" cors)
              (json-response (if (:deduped r) 200 201)
                             {"seq" (str (:seq r)) "id" (:id r)
                              "expires_at" (+ (js/Math.floor (/ (:ts r) 1000)) (/ (mc/ttl-ms limits) 1000))
                              "deduped" (:deduped r)}
                             cors)))
          (p/catch (fn [e] ((:log m) "mailbox: deposit failed:" (ex-message e)) (error 500 "storage_error" cors)))))))

(defn replay
  "A replay of ROOM of APP under the query QUERY."
  [m app room query cors & [ip-key]]
  (let [limit-s (get query "limit")
        limit (when (some? limit-s) (let [n (when (re-matches #"[+-]?[0-9]+" limit-s) (js/parseInt limit-s 10))] n))
        before (get query "before")
        after (get query "after")
        inflight (:inflight m)
        reserve (if inflight (max (* 1024 1024) (mc/max-message-bytes (:limits app))) 0)]
    (cond
      (and (some? limit-s) (not= "" limit-s) (or (nil? limit) (<= limit 0))) (p/resolved (error 400 "bad_limit" cors))
      (and (not (empty? before)) (nil? (parse-cursor before))) (p/resolved (error 400 "bad_cursor" cors))
      (and (empty? before) (not (empty? after)) (nil? (parse-cursor after))) (p/resolved (error 400 "bad_cursor" cors))
      (and inflight (not (try-acquire-mb-inflight! inflight :replay (:id app) (or ip-key "") reserve)))
      (p/resolved (error 429 "rate_limited" cors))
      :else
      (let [limit (if (and limit (pos? limit)) (min limit +max-limit+) +default-limit+)
            [forward? cursor] (cond (not (empty? before)) [false (parse-cursor before)]
                                    (not (empty? after)) [true (parse-cursor after)]
                                    :else [true (js/BigInt 0)])
            released? (atom false)
            release! (fn []
                       (when (and inflight (compare-and-set! released? false true))
                         (release-mb-inflight! inflight :replay (:id app) (or ip-key "") reserve)))]
        (-> (p/let [s (store-of m (:id app))
                    page (store/read-page s room cursor forward? limit (- ((:now m)) (mc/ttl-ms (:limits app))))]
              (let [resp (json-response 200 {"messages" (mapv (fn [r] {"seq" (str (:seq r)) "id" (:id r) "ts" (:ts r) "payload" (b/base64 (:payload r))}) (:records page))
                                             "has_more" (:has-more page)
                                             "oldest_seq" (str (:oldest-seq page))
                                             "latest_seq" (str (:latest-seq page))}
                                        cors)
                    body-len (b/byte-length (:body resp))]
                (cond-> (assoc resp
                               :write-timeout-ms (max 45000 (min 300000 (+ 15000 (* 1000 (quot (+ body-len 1023) 1024)))))
                               :write-idle-ms 30000)
                  inflight (assoc :on-close release!))))
            (p/catch (fn [e]
                       (release!)
                       ((:log m) "mailbox: replay failed:" (ex-message e))
                       (error 500 "storage_error" cors))))))))

(defn health
  "The /healthz document of M with VERSION."
  [m version]
  (let [sz (sizes m)
        cfg (config m)]
    (json-response 200 {"ok" true "version" version "apps" (:app-count cfg)
                        "cached_bytes" (reduce + 0 (vals sz))
                        "max_disk_bytes" (get-in cfg [:node :max-disk-bytes] 0)
                        "full" (full? m)
                        "per_app" sz}
                   {})))

(defn route
  "Resolves the response map of the request map REQ, BODY-FN (fn [] ->
   promise of {:bytes :over?}) reading the body up to the app's message
   cap."
  [m version req body-fn]
  (let [path (:path req)]
    (cond
      (= "/healthz" path) (p/resolved (health m version))
      (not (str/starts-with? path api-prefix)) (p/resolved {:status 404 :headers {"Content-Type" "text/plain; charset=utf-8" "X-Content-Type-Options" "nosniff"} :body "404 page not found\n"})
      :else
      (let [cfg (config m)
            app (c/app-by-host (:index cfg) (:host req))
            origin (get-in req [:headers "origin"])]
        (cond
          (nil? app) (p/resolved (error 404 "unknown_app" {}))
          (and (not (str/blank? origin)) (not (c/origin-allowed? (:origins app) origin))) (p/resolved (error 403 "origin_not_allowed" {}))
          :else
          (let [cors {"Vary" "Origin" "Access-Control-Allow-Origin" (if (str/blank? origin) "*" origin)
                      "Access-Control-Allow-Headers" "Authorization, Content-Type"
                      "Access-Control-Allow-Methods" "GET, POST, OPTIONS"}
                room (room-from-path (:raw-path req))
                secret (get-in cfg [:node :secret])
                token (auth/bearer-token (get-in req [:headers "authorization"]))
                {:keys [deposit-ip deposit-app read-ip]} (:limiters m)
                ip (c/address-key (c/client-ip req (get-in cfg [:node :trusted-proxies])))
                ip-key (str (:id app) "|" ip)
                dep-lim (:deposit-ip-per-min (:limits app) 0)
                rd-lim (:read-ip-per-min (:limits app) 0)]
            (cond
              (= "OPTIONS" (:method req)) (p/resolved {:status 204 :headers cors})
              (nil? room) (p/resolved (error 404 "not_found" cors))
              (str/blank? secret) (p/resolved (error 503 "mailbox_not_configured" cors))
              (nil? token) (p/resolved (error 401 "missing_token" cors))
              :else
              (case (auth/verify-token token secret (:id app) room (js/Math.floor (/ ((:now m)) 1000)))
                nil (if (:suspended app)
                      (p/resolved (error 402 "app_suspended" cors))
                      (case (:method req)
                      "POST" (if-not (and (if (pos? dep-lim)
                                            (c/allow! deposit-ip ip-key dep-lim)
                                            (c/allow! deposit-ip ip-key))
                                          (c/allow! deposit-app (:id app)))
                               (p/resolved (error 429 "rate_limited" cors))
                               (let [cap (mc/max-message-bytes (:limits app))
                                     inflight (:inflight m)]
                                 (if (and inflight (not (try-acquire-mb-inflight! inflight :deposit (:id app) ip-key cap)))
                                   (p/resolved (error 429 "rate_limited" cors))
                                   (-> (p/let [body (body-fn cap cap 1024)
                                               fresh-now ((:now m))
                                               cur-cfg (config m)
                                               cur-secret (get-in cur-cfg [:node :secret])
                                               cur-app (get-in cur-cfg [:apps (:id app)])
                                               auth-err (if (str/blank? cur-secret)
                                                          :invalid
                                                          (auth/verify-token token cur-secret (:id app) room (js/Math.floor (/ fresh-now 1000))))]
                                         (cond
                                           (str/blank? cur-secret) (error 503 "mailbox_not_configured" cors)
                                           (= :expired auth-err) (error 401 "token_expired" cors)
                                           auth-err (error 401 "invalid_token" cors)
                                           (nil? cur-app) (error 404 "unknown_app" cors)
                                           (:suspended cur-app) (error 402 "app_suspended" cors)
                                           :else (deposit m cur-app room body cors)))
                                       (p/finally (fn [] (when inflight (release-mb-inflight! inflight :deposit (:id app) ip-key cap))))))))
                      "GET" (if-not (if (pos? rd-lim)
                                      (c/allow! read-ip ip-key rd-lim)
                                      (c/allow! read-ip ip-key))
                              (p/resolved (error 429 "rate_limited" cors))
                              (replay m app room (:query req) cors ip-key))
                      (p/resolved (error 405 "method_not_allowed" cors))))
                :expired (p/resolved (error 401 "token_expired" cors))
                (:wrong-room :wrong-app) (p/resolved (error 403 "token_out_of_scope" cors))
                (p/resolved (error 401 "invalid_token" cors))))))))))

(defn start!
  "Binds the mailbox of M on HOST:PORT and starts the minute sweep.
   Resolves to {:server :port :stop! (fn [] -> promise)}."
  [m version host port]
  (doseq [l (vals (:limiters m))] (c/start-sweeps! l))
  (let [stop-sweep (b/every! 60000 #(sweep-all! m))
        server (b/http-server (fn [raw-req ^js res]
                                (let [req (b/request-map raw-req)
                                      req-timer (atom nil)
                                      clear-req-timer! (fn []
                                                         (when-let [t @req-timer]
                                                           (js/clearTimeout t)
                                                           (reset! req-timer nil)))
                                      t (js/setTimeout
                                         (fn []
                                           (clear-req-timer!)
                                           (let [^js sock (.-socket res)]
                                             (when (and sock (not (.-destroyed sock)))
                                               (.destroy sock))))
                                         30000)]
                                  (when (.-unref t) (.unref t))
                                  (reset! req-timer t)
                                  (.once res "close" clear-req-timer!)
                                  (.once res "finish" clear-req-timer!)
                                  (-> (route m version req (fn [limit & [reserve min-bps]]
                                                             (clear-req-timer!)
                                                             (let [eff (or reserve limit)
                                                                   bps (or min-bps 65536)
                                                                   raw-timeout (max 30000 (* 1000 (quot (+ (max 0 eff) (dec bps)) bps)))
                                                                   timeout (if (<= bps 1024) (min 300000 (+ 15000 raw-timeout)) raw-timeout)]
                                                               (b/read-body raw-req limit timeout 30000 bps))))
                                      (p/catch (fn [e] ((:log m) "mailbox: request failed:" (ex-message e))
                                                 (error 500 "storage_error" {})))
                                      (p/then (fn [resp] (clear-req-timer!) (b/respond! res resp))))))
                              nil
                              {:request-timeout-ms 0 :max-connections 4096})]
    (p/let [bound (b/listen! server host port)]
      {:server server :port bound :stop! (fn [] (stop-sweep) (p/let [_ (b/close-server! server)] (close-all! m)))})))
