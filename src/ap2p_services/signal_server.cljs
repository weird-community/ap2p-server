(ns ap2p-services.signal-server
  "The signal server's HTTP surface, plain HTTP on loopback behind the
  reverse proxy (which terminates TLS and sets X-Real-IP, trusted here):

  | path                        | what                                         |
  |-----------------------------|----------------------------------------------|
  | `/ws`                       | the room fan-out (WebSocket)                 |
  | `/y-webrtc` `/tracker` `/peerjs` | the compat dialects (WebSocket)         |
  | `/peerjs/id`                | a fresh PeerJS id (text/html)                |
  | `/turn-credentials`         | coturn REST credentials (origin-gated)       |
  | `/mailbox-credentials`      | the mailbox open mint (origin-gated)         |
  | `/.well-known/ap2p`         | the discovery descriptor (CORS `*`)          |
  | `/.well-known/ap2p/protocol.md` | the wire contract                        |
  | `/healthz`                  | liveness and counters (`?json=1` for JSON)   |

  The app is resolved from the Host header on every request; an unknown
  host is `404 unknown app`. Refusals are plain-text bodies with a
  trailing newline. `route` answers a request map without a socket (the
  suite drives it directly); `start!` binds the real server."
  (:require [clojure.string :as str]
            [goog.object :as gobj]
            [promesa.core :as p]
            [shadow.resource :as rc]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.json-raw :as raw]
            [ap2p-services.mailbox-auth :as mb-auth]
            [ap2p-services.pin-auth :as pin-auth]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-compat :as compat]
            [ap2p-services.signal-hub :as hub]))

(def protocol-version "The /ws wire-protocol version the descriptor advertises." "1")

(def protocol-doc "The customer-facing wire contract served at /.well-known/ap2p/protocol.md." (rc/inline "ap2p_services/protocol.md"))

(def +default-mailbox-ttl+ "Mailbox token lifetime in seconds when the mint names none." 3600)
(def +max-mailbox-ttl+ "The longest mailbox token lifetime (tokens verify offline, so they are capped)." (* 24 3600))
(def +discovery-topic+ "The pubsub peer-discovery topic every app's relay joins." "_peer-discovery._p2p._pubsub")

(defn make-state
  "The server state over the config registry REGISTRY: the shared
   signaling state (`ap2p-services.signal-hub/make-state`) plus the
   request limiters. OPTS :now-ms, :log, :random-hex (fn [n] -> hex of n
   random bytes), :uuid (fn [] -> a v4 UUID)."
  ([registry] (make-state registry {}))
  ([registry {:keys [now-ms random-hex uuid] :as opts}]
   (let [now (or now-ms b/now-ms)]
     (assoc (hub/make-state registry opts)
            :random-hex (or random-hex b/random-hex)
            :uuid (or uuid b/uuid-v4)
            :ws-servers (atom {})
            :limiters {:turn-ip (c/window-limiter 10 60000 now)
                       :turn-app (c/window-limiter 600 60000 now)
                       :mint-ip (c/window-limiter apps/+default-mailbox-mint-ip-per-min+ 60000 now)
                       :mint-app (c/window-limiter apps/+default-mailbox-mint-app-per-min+ 60000 now)
                       :pin-mint-ip (c/window-limiter apps/+default-pin-mint-ip-per-min+ 60000 now)
                       :pin-mint-app (c/window-limiter apps/+default-pin-mint-app-per-min+ 60000 now)
                       :discovery (c/window-limiter 60 60000 now)
                       :peerjs-id (c/window-limiter 60 60000 now)
                       :upgrades (c/window-limiter apps/+default-upgrades-per-ip-per-sec+ 1000 now)}))))

;; ---------------------------------------------------------------------------
;; Responses
;; ---------------------------------------------------------------------------

(defn text-error
  "The plain-text refusal of STATUS with MESSAGE (a trailing newline
   added), keeping the headers EXTRA already set."
  ([status message] (text-error status message {}))
  ([status message extra]
   {:status status
    :headers (merge extra {"Content-Type" "text/plain; charset=utf-8" "X-Content-Type-Options" "nosniff"})
    :body (str message "\n")}))

(defn not-found "The plain 404 of an unrouted path." [] (text-error 404 "404 page not found"))

(defn json-response
  "200 with the JSON TEXT (a trailing newline added when missing) and the
   headers EXTRA."
  ([text] (json-response text {}))
  ([text extra]
   {:status 200 :headers (merge extra {"Content-Type" "application/json"}) :body (if (str/ends-with? text "\n") text (str text "\n"))}))

(defn- q [s] (raw/quote-string s))

(defn- sorted-json
  "The JSON text of the nested data V with every map's keys in byte
   order."
  [v]
  (cond
    (map? v) (hub/frame (map (fn [[k x]] [(name k) (sorted-json x)]) (sort-by (comp name key) v)))
    (sequential? v) (str "[" (str/join "," (map sorted-json v)) "]")
    (nil? v) "null"
    :else (b/go-escape (.stringify js/JSON (clj->js v)))))

(defn- cors-reflect
  "The CORS headers reflecting ORIGIN (or `*` when the caller sent none)."
  [origin]
  {"Vary" "Origin" "Access-Control-Allow-Origin" (if (str/blank? origin) "*" origin)})

;; ---------------------------------------------------------------------------
;; Credential mints
;; ---------------------------------------------------------------------------

(defn turn-username
  "The coturn REST username for APP-ID expiring at EXPIRY (unix seconds):
   `<expiry>:<app id>:<nonce hex>` (the nonce keeps usernames unique so a
   per-user quota is never shared)."
  [expiry app-id nonce-hex]
  (str expiry ":" app-id ":" nonce-hex))

(defn- req-ip [state req]
  (c/client-ip req (:trusted-proxies (hub/config state))))

(defn- req-ip-key [state req]
  (c/address-key (req-ip state req)))

(defn turn-credentials
  "`/turn-credentials` of REQ: the origin allowlist (403), CORS reflecting
   the caller, OPTIONS answered empty, the per-address (10/min) and
   per-app (600/min) limits (429), the node secret (503 when unset), then
   {credential ttl urls username} with credential =
   base64(HMAC-SHA1(turn-secret, username))."
  [state app req]
  (let [origin (get-in req [:headers "origin"])]
    (if-not (c/origin-allowed? (:origins app) origin)
      (text-error 403 "origin not allowed")
      (let [cors (cors-reflect origin)
            {:keys [turn-ip turn-app]} (:limiters state)]
        (cond
          (= "OPTIONS" (:method req)) {:status 200 :headers cors :body ""}
          (not (and (c/allow! turn-ip (req-ip-key state req)) (c/allow! turn-app (:id app)))) (text-error 429 "rate limited" cors)
          :else
          (let [turn (:turn (hub/config state))]
            (if (str/blank? (:secret turn))
              (text-error 503 "turn not configured" cors)
              (let [ttl (if (pos? (:ttl turn)) (:ttl turn) apps/+default-turn-ttl+)
                    username (turn-username (+ (js/Math.floor (/ ((:now state)) 1000)) ttl) (:id app) ((:random-hex state) 4))]
                (json-response (sorted-json {"credential" (b/hmac-sha1-base64 (:secret turn) username)
                                             "ttl" ttl
                                             "urls" (:urls turn)
                                             "username" username})
                               cors)))))))))

(defn mailbox-token
  "The mailbox bearer token for APP-ID expiring at EXPIRY, scoped to ROOM
   (blank: every room of the app), signed with isolated mailbox SECRET:
   `<expiry>:<app id>:<nonce>:<base64url room>.<base64 HMAC-SHA256>`."
  [secret expiry app-id nonce-hex room]
  (let [message (str expiry ":" app-id ":" nonce-hex ":" (if (str/blank? room) "" (b/base64url-raw room)))]
    (str message "." (b/hmac-sha256-base64 secret (str mb-auth/+token-domain+ message)))))

(defn parse-atoi
  "The integer of the decimal string S (an optional sign, digits only), or
   nil."
  [s]
  (when (and (string? s) (re-matches #"[+-]?[0-9]+" s))
    (let [n (js/parseInt s 10)] (when (js/Number.isSafeInteger n) n))))

(defn mailbox-credentials
  "`/mailbox-credentials` of REQ, the open mint: 404 unless the app has a
   mailbox with open minting on, the origin allowlist (403), CORS, the
   app's per-address and per-app minute budgets (429), the mailbox secret
   (503), `ttl` (default 3600, capped at 86400; 400 bad ttl) and `room`
   (optional) from the query. Accepts GET, POST, or OPTIONS."
  [state app req]
  (let [mb (:mailbox app)]
    (if (or (nil? mb) (not (:open-mint mb)))
      (text-error 404 "mailbox minting is not open for this app")
      (let [origin (get-in req [:headers "origin"])]
        (if-not (c/origin-allowed? (:origins app) origin)
          (text-error 403 "origin not allowed")
          (let [cors (cors-reflect origin)
                {:keys [mint-ip mint-app]} (:limiters state)
                cfg (hub/config state)
                mb-secret (not-empty (:mailbox-secret cfg))
                ttl-param (get-in req [:query "ttl"])
                ttl (when-not (str/blank? ttl-param) (parse-atoi ttl-param))]
            (cond
              (= "OPTIONS" (:method req)) {:status 200 :headers cors :body ""}
              (not (contains? #{"GET" "POST"} (:method req))) (text-error 405 "method not allowed" cors)
              (not (and (c/allow! mint-ip (str (:id app) "|" (req-ip-key state req)) (apps/mailbox-mint-ip-per-min mb))
                        (c/allow! mint-app (:id app) (apps/mailbox-mint-app-per-min mb))))
              (text-error 429 "rate limited" cors)
              (str/blank? mb-secret) (text-error 503 "mailbox not configured" cors)
              (and (not (str/blank? ttl-param)) (or (nil? ttl) (<= ttl 0))) (text-error 400 "bad ttl" cors)
              :else
              (let [ttl (min (or ttl +default-mailbox-ttl+) +max-mailbox-ttl+)
                    room (get-in req [:query "room"])
                    now-sec (js/Math.floor (/ ((:now state)) 1000))
                    token (mailbox-token mb-secret (+ now-sec ttl) (:id app) ((:random-hex state) 4) room)]
                (json-response (sorted-json (cond-> {"token" token "ttl" ttl "expires_at" (+ now-sec ttl)
                                                     "endpoint" (str "https://" (c/host-only (:host req)) "/mailbox/v1")}
                                              (not (str/blank? room)) (assoc "room" room)))
                               cors)))))))))

(defn pin-credentials
  "`/pin-credentials` of REQ, the open mint for the app-scoped pinning sidekick."
  [state app req]
  (let [pn (:pins app)]
    (if (or (nil? pn) (not (:open-mint pn)))
      (text-error 404 "pin minting is not open for this app")
      (let [origin (get-in req [:headers "origin"])]
        (if-not (c/origin-allowed? (:origins app) origin)
          (text-error 403 "origin not allowed")
          (let [cors (cors-reflect origin)
                {:keys [pin-mint-ip pin-mint-app]} (:limiters state)
                cfg (hub/config state)
                p-secret (not-empty (:pin-secret cfg))
                ttl-param (get-in req [:query "ttl"])
                ttl (when-not (str/blank? ttl-param) (parse-atoi ttl-param))]
            (cond
              (= "OPTIONS" (:method req)) {:status 200 :headers cors :body ""}
              (not (contains? #{"GET" "POST"} (:method req))) (text-error 405 "method not allowed" cors)
              (:suspended app) (text-error 402 "app suspended" cors)
              (not (and (c/allow! pin-mint-ip (str (:id app) "|" (req-ip-key state req)) (apps/pin-mint-ip-per-min pn))
                        (c/allow! pin-mint-app (:id app) (apps/pin-mint-app-per-min pn))))
              (text-error 429 "rate limited" cors)
              (str/blank? p-secret) (text-error 503 "pins not configured" cors)
              (and (not (str/blank? ttl-param)) (or (nil? ttl) (<= ttl 0))) (text-error 400 "bad ttl" cors)
              :else
              (let [ttl (min (or ttl +default-mailbox-ttl+) +max-mailbox-ttl+)
                    now-sec (js/Math.floor (/ ((:now state)) 1000))
                    token (pin-auth/mint-token p-secret (+ now-sec ttl) (:id app) ((:random-hex state) 4) "rw")]
                (json-response (sorted-json {"token" token "ttl" ttl "expires_at" (+ now-sec ttl)
                                             "endpoint" (str "https://" (c/host-only (:host req)) "/pins/v1")
                                             "announce" false})
                               (merge cors {"Cache-Control" "private, no-store"
                                            "X-Content-Type-Options" "nosniff"}))))))))))

;; ---------------------------------------------------------------------------
;; Discovery
;; ---------------------------------------------------------------------------

(defn mailbox-descriptor
  "The descriptor's mailbox block of APP on HOST (nil without a mailbox):
   the endpoint, the effective limits, open_mint, and the mint endpoint
   and budgets when open minting is on."
  [app host]
  (when-let [mb (:mailbox app)]
    (cond-> [["endpoint" (q (str "https://" host "/mailbox/v1"))]
             ["ttl_hours" (str (apps/mailbox-ttl-hours mb))]
             ["max_mb" (str (apps/mailbox-max-mb mb))]
             ["max_message_kb" (str (apps/mailbox-max-message-kb mb))]
             ["open_mint" (str (boolean (:open-mint mb)))]]
      (:open-mint mb) (into [["mint_endpoint" (q (str "https://" host "/mailbox-credentials"))]
                             ["mint_ip_per_min" (str (apps/mailbox-mint-ip-per-min mb))]
                             ["mint_app_per_min" (str (apps/mailbox-mint-app-per-min mb))]]))))

(defn pins-descriptor
  "The descriptor's pins block of APP on HOST (nil when pins disabled)."
  [app host]
  (when-let [pn (:pins app)]
    (cond-> [["endpoint" (q (str "https://" host "/pins/v1"))]
             ["ttl_hours" (str (apps/pin-ttl-hours pn))]
             ["max_mb" (str (apps/pin-max-mb pn))]
             ["max_car_mb" (str (apps/pin-max-car-mb pn))]
             ["open_mint" (str (boolean (:open-mint pn)))]
             ["announce" "false"]]
      (:open-mint pn) (into [["mint_endpoint" (q (str "https://" host "/pin-credentials"))]
                             ["mint_ip_per_min" (str (apps/pin-mint-ip-per-min pn))]
                             ["mint_app_per_min" (str (apps/pin-mint-app-per-min pn))]]))))

(defn descriptor
  "The discovery descriptor text of APP fetched with the Host header HOST
   under the node limits NODE."
  [app host node]
  (let [peer-id (get-in app [:relay :peer-id])
        relay (when-not (str/blank? peer-id)
                (hub/frame [["peer_id" (q peer-id)]
                            ["multiaddrs" (str "[" (q (str "/dns4/" (c/host-only host) "/tcp/443/tls/ws/p2p/" peer-id)) "]")]
                            ["pubsub_discovery_topic" (q +discovery-topic+)]]))
        mailbox (some-> (mailbox-descriptor app host) hub/frame)
        pins (some-> (pins-descriptor app host) hub/frame)]
    (str (hub/frame [["protocol" (q "ap2p-signal")]
                     ["version" (q protocol-version)]
                     ["spec" (q (str "https://" host "/.well-known/ap2p/protocol.md"))]
                     ["endpoints" (hub/frame [["ws" (q (str "wss://" host "/ws"))]
                                              ["turn_credentials" (q (str "https://" host "/turn-credentials"))]])]
                     ["compat" (hub/frame [["y_webrtc" (q (str "wss://" host "/y-webrtc"))]
                                           ["webtorrent_tracker" (q (str "wss://" host "/tracker"))]
                                           ["peerjs" (hub/frame [["ws" (q (str "wss://" host "/peerjs"))]
                                                                 ["id" (q (str "https://" host "/peerjs/id"))]
                                                                 ["key" (q compat/+pj-key+)]
                                                                 ["path" (q "/")]])]])]
                     ["relay" relay]
                     ["mailbox" mailbox]
                     ["pins" pins]
                     ["limits" (hub/frame [["max_rooms" (str (apps/max-rooms app))]
                                           ["max_room_peers" (str (apps/max-room-peers app))]
                                           ["max_conns_per_ip" (str (apps/max-conns-per-ip app))]
                                           ["max_bytes_per_sec" (str (apps/max-bytes-per-sec app))]
                                           ["messages_per_sec" (str (apps/messages-per-sec app node))]
                                           ["message_burst" (str (apps/message-burst app node))]
                                           ["max_frame_bytes" (str (apps/node-max-frame-bytes node))]
                                           ["app_messages_per_sec" (str (apps/app-messages-per-sec node))]
                                           ["node_messages_per_sec" (str (apps/node-total-messages-per-sec node))]])]])
         "\n")))

(defn discovery
  "`/.well-known/ap2p[/...]` of REQ: CORS `*`, OPTIONS empty, 60/min per
   address (429), the spec at `/protocol.md`, the descriptor at the bare
   path, 404 for any other subpath."
  [state app req]
  (let [cors {"Access-Control-Allow-Origin" "*"}]
    (cond
      (= "OPTIONS" (:method req)) {:status 200 :headers cors :body ""}
      (not (c/allow! (get-in state [:limiters :discovery]) (req-ip-key state req))) (text-error 429 "rate limited" cors)
      (= "/.well-known/ap2p/protocol.md" (:path req)) {:status 200 :headers (assoc cors "Content-Type" "text/markdown; charset=utf-8") :body protocol-doc}
      (not= "/.well-known/ap2p" (:path req)) (text-error 404 "404 page not found" cors)
      :else (json-response (descriptor app (:host req) (hub/node-limits state)) cors))))

;; ---------------------------------------------------------------------------
;; PeerJS id and health
;; ---------------------------------------------------------------------------

(defn peerjs-id
  "`/peerjs/id`: origin-gated like the mints, 60/min per address, then a
   fresh id free in the app's realm as text/html."
  [state app req]
  (let [origin (get-in req [:headers "origin"])]
    (if-not (c/origin-allowed? (:origins app) origin)
      (text-error 403 "origin not allowed")
      (let [cors (cors-reflect origin)]
        (cond
          (= "OPTIONS" (:method req)) {:status 200 :headers cors :body ""}
          (not (c/allow! (get-in state [:limiters :peerjs-id]) (req-ip-key state req))) (text-error 429 "rate limited" cors)
          :else (let [id (loop [] (let [id ((:uuid state))] (if (compat/pj-id-available? state app id) id (recur))))]
                  {:status 200 :headers (assoc cors "Content-Type" "text/html") :body id}))))))

(defn healthz
  "`/healthz`: `ok rooms= peers= yw_topics= yw_subs= wt_swarms= wt_peers=
   pj_clients=` as text, or with `?json=1` {apps compat ok peers rooms}."
  [state req]
  (let [{:keys [rooms peers]} (hub/stats state)
        {:keys [topics subscribers]} (compat/yw-stats state)
        {:keys [swarms] wt-peers :peers} (compat/wt-stats state)
        pj (compat/pj-stats state)]
    (if (= "1" (get-in req [:query "json"]))
      (json-response (sorted-json {"ok" true "rooms" rooms "peers" peers "apps" (hub/stats-by-app state)
                                   "compat" {"y_webrtc" {"topics" topics "subscribers" subscribers}
                                             "tracker" {"swarms" swarms "peers" wt-peers}
                                             "peerjs" {"clients" pj}}}))
      {:status 200 :headers {"Content-Type" "text/plain; charset=utf-8"}
       :body (str "ok rooms=" rooms " peers=" peers " yw_topics=" topics " yw_subs=" subscribers
                  " wt_swarms=" swarms " wt_peers=" wt-peers " pj_clients=" pj "\n")})))

;; ---------------------------------------------------------------------------
;; Routing
;; ---------------------------------------------------------------------------

(def ws-paths "The WebSocket endpoints and their kinds." {"/ws" :ws "/y-webrtc" :y-webrtc "/tracker" :tracker "/peerjs" :peerjs})

(defn- token-list-contains? [header value]
  (boolean (some #(= (str/lower-case (str/trim %)) value) (str/split (str header) #","))))

(def ^:private subprotocol-re
  "A valid Sec-WebSocket-Protocol value as the `ws` server parses it:
   comma-separated tokens, blanks around them, none before the first."
  (let [token "[!#$%&'*+\\-.^_`|~0-9A-Za-z]+"]
    (re-pattern (str "(?![ \\t])[ \\t]*" token "[ \\t]*(?:,[ \\t]*" token "[ \\t]*)*"))))

(defn- subprotocols-ok?
  "True when the Sec-WebSocket-Protocol header V is absent or valid with
   no name twice (what `ws` accepts)."
  [v]
  (or (nil? v)
      (and (string? v) (re-matches subprotocol-re v)
           (let [names (map str/trim (str/split v #","))] (= (count names) (count (set names)))))))

(defn upgrade-refusal
  "The handshake refusal of the request REQ for APP (nil when the
   WebSocket handshake may proceed): 400 without `Connection: upgrade` or
   with an Upgrade header other than exactly `websocket`, 405 for a
   non-GET, 400 unless the version is exactly 13, 403 when the origin
   fails the app's allowlist, 400 for a bad key or a malformed
   Sec-WebSocket-Protocol. Every handshake the `ws` server would refuse is
   refused here first, so a refusal never happens after the slots were
   taken (`ap2p-services.binding/ws-upgrade!` releases them on an abort
   all the same)."
  [app req]
  (let [h (:headers req)
        refuse (fn [status] {:status status
                             :headers {"Sec-Websocket-Version" "13" "Content-Type" "text/plain; charset=utf-8" "X-Content-Type-Options" "nosniff"}
                             :body (str (b/status-text status) "\n")})
        k (str (get h "sec-websocket-key"))]
    (cond
      (not (token-list-contains? (get h "connection") "upgrade")) (refuse 400)
      (not= "websocket" (str/lower-case (str (get h "upgrade")))) (refuse 400)
      (not= "GET" (:method req)) (refuse 405)
      (not= 13 (js/Number (str (get h "sec-websocket-version")))) (refuse 400)
      (not (c/origin-allowed? (:origins app) (get h "origin"))) (refuse 403)
      (not (re-matches #"[A-Za-z0-9+/]{22}==" k)) (refuse 400)
      (not (subprotocols-ok? (get h "sec-websocket-protocol"))) (refuse 400)
      :else nil)))

(defn route
  "The response map {:status :headers :body} of the plain HTTP request map
   REQ (see `ap2p-services.binding/request-map`). A WebSocket path reached
   without a valid handshake answers the handshake refusal, after the app
   lookup and the per-address slot check."
  [state req]
  (let [path (:path req)
        app (hub/app-by-host state (:host req))]
    (cond
      (= "/healthz" path) (healthz state req)
      (not (or (contains? ws-paths path)
               (contains? #{"/peerjs/id" "/turn-credentials" "/mailbox-credentials" "/pin-credentials" "/.well-known/ap2p"} path)
               (str/starts-with? path "/.well-known/ap2p/")))
      (not-found)
      (nil? app) (text-error 404 "unknown app")
      (contains? ws-paths path)
      (if-let [ip-key (hub/acquire-ip! state app (req-ip state req))]
        (do (hub/drop-ip! state ip-key)
            (or (upgrade-refusal app req) (text-error 400 "Bad Request")))
        (text-error 429 "too many connections"))
      (= "/peerjs/id" path) (peerjs-id state app req)
      (= "/turn-credentials" path) (turn-credentials state app req)
      (= "/mailbox-credentials" path) (mailbox-credentials state app req)
      (= "/pin-credentials" path) (pin-credentials state app req)
      :else (discovery state app req))))

;; ---------------------------------------------------------------------------
;; WebSocket sessions
;; ---------------------------------------------------------------------------

(defn- ws-server-for [state limit]
  (or (get @(:ws-servers state) limit)
      (let [s (b/ws-server limit)] (swap! (:ws-servers state) assoc limit s) s)))

(defn- keepalive!
  "Pings CONN every ping period and closes it when no pong came within the
   pong wait. Returns {:pong! fn :stop! fn}."
  [state conn]
  (let [last-pong (atom ((:now state)))
        stop (b/every! hub/+ping-period-ms+
                       (fn []
                         (if (> (- ((:now state)) @last-pong) hub/+pong-wait-ms+)
                           ((:close! conn))
                           ((:ping! conn)))))]
    {:pong! (fn [] (reset! last-pong ((:now state)))) :stop! stop}))

(defn session-handlers
  "The callbacks of an accepted WebSocket of KIND for APP holding IP-KEY
   with BUDGETS, over the query QUERY: {:on-open (fn [conn])
   :on-message (fn [text bytes]) :on-close (fn [])}."
  [state kind app ip-key budgets query]
  (let [session (atom nil)
        frame-text (fn [text bytes] (or text (b/bytes->string bytes)))]
    {:on-open
     (fn [conn]
       (let [ka (keepalive! state conn)]
         (case kind
           :ws (reset! session {:ka ka :client (hub/new-client app conn ip-key budgets)})
           :peerjs (let [cc (compat/new-conn app conn ip-key budgets)
                         cl (compat/pj-open! state cc query)]
                     (reset! session {:ka ka :cc cc :cl cl}))
           (reset! session {:ka ka :cc (compat/new-conn app conn ip-key budgets)}))))
     :on-pong (fn [] (some-> @session :ka :pong! (apply [])))
     :on-message
     (fn [text bytes]
       (when-let [s @session]
         (let [n (b/byte-length bytes)]
           (case kind
             :ws (hub/on-frame! state (:client s) (frame-text text bytes) n)
             (case (let [r (hub/admit! state app budgets n)]
                     (when-not (#{:ok :close} r) (hub/throttle! state app budgets (:conn @(:cc s)) r))
                     r)
               :ok (let [t (frame-text text bytes)]
                     (case kind
                       :y-webrtc (compat/yw-on-frame! state (:cc s) t)
                       :tracker (compat/wt-on-frame! state (:cc s) t)
                       :peerjs (when (:cl s) (compat/pj-on-frame! state (:cl s) t))))
               :close ((:close! (:conn @(:cc s))))
               (when (and (= kind :peerjs) (:cl s)) (compat/pj-touch! state (:cl s))))))))
     :on-close
     (fn []
       (when-let [s @session]
         ((get-in s [:ka :stop!]))
         (case kind
           :ws (hub/teardown! state (:client s))
           (do (case kind
                 :y-webrtc (compat/yw-close! state (:cc s))
                 :tracker (compat/wt-close! state (:cc s))
                 :peerjs (when (:cl s) (compat/pj-close! state (:cl s) (:cc s))))
               (hub/drop-ip! state ip-key)))))}))

(defn- write-raw! [socket {:keys [status headers body]}]
  (b/raw-http-answer! socket (str status " " (b/status-text status)) headers (or body "")))

(defn on-upgrade!
  "The Node upgrade request RAW-REQ on SOCKET: attaches socket error
   listener first, then runs app lookup (404), upgrade rate (429),
   per-address/per-app slots (429), and handshake checks before upgrade."
  [state raw-req ^js socket head]
  (when (fn? (gobj/get socket "on"))
    (.on socket "error" (fn [_] nil)))
  (let [req (b/request-map raw-req)
        kind (get ws-paths (:path req))
        app (when kind (hub/app-by-host state (:host req)))]
    (cond
      (nil? kind) (write-raw! socket (text-error 404 "not found"))
      (nil? app) (write-raw! socket (text-error 404 "unknown app"))
      (not (c/allow! (get-in state [:limiters :upgrades]) (req-ip-key state req) (apps/upgrades-per-ip-per-sec (hub/node-limits state))))
      (write-raw! socket (text-error 429 "rate limited"))
      :else
      (if-let [ip-key (hub/acquire-ip! state app (req-ip state req))]
        (if-let [refusal (upgrade-refusal app req)]
          (do (hub/drop-ip! state ip-key) (write-raw! socket refusal))
          (let [budgets (hub/budgets app (hub/node-limits state) (:now state))
                handlers (session-handlers state kind app ip-key budgets (:query req))]
            (b/ws-upgrade! (ws-server-for state (:frame-limit budgets)) raw-req socket head
                           (assoc handlers
                                  :max-buffered-bytes (hub/send-buffer-bytes (:frame-limit budgets))
                                  :on-abort (fn [] (hub/drop-ip! state ip-key))))))
        (write-raw! socket (text-error 429 "too many connections"))))))

(defn start-timers!
  "The PeerJS queue sweep (every second), the silent-client reap and the
   app bucket sweep (`signal-hub/sweep-buckets!`, every five seconds), and
   the limiter sweeps (the upgrade limiter's every five
   seconds, the others' every five minutes). Returns a function stopping
   the PeerJS timers."
  [state]
  (doseq [l (vals (dissoc (:limiters state) :upgrades))] (c/start-sweeps! l))
  (c/start-sweeps! (get-in state [:limiters :upgrades]) 5000)
  (let [a (b/every! 1000 #(compat/pj-sweep-queues! state (- ((:now state)) compat/+pj-expire-after-ms+)))
        z (b/every! 5000 #(compat/pj-reap! state (- ((:now state)) compat/+pj-alive-timeout-ms+)))
        s (b/every! 5000 #(hub/sweep-buckets! state))]
    (fn [] (a) (z) (s))))

(defn start!
  "Binds the signal server of STATE on HOST:PORT. Resolves to {:server
   :port :stop! (fn [] -> promise)}."
  [state host port]
  (let [server (b/http-server (fn [raw-req res]
                                (let [resp (try (route state (b/request-map raw-req))
                                                (catch :default e
                                                  ((:log state) "request failed:" (ex-message e))
                                                  (text-error 500 "Internal Server Error")))]
                                  (b/respond! res resp)))
                              (fn [raw-req socket head] (on-upgrade! state raw-req socket head)))
        stop-timers (start-timers! state)]
    (p/let [bound (b/listen! server host port)]
      {:server server :port bound :stop! (fn [] (stop-timers) (b/close-server! server))})))
