(ns ap2p-services.unified-server
  "Single-port HTTP + WebSocket front router combining signaling, compat
  dialects, offline mailbox, and per-app lazy libp2p circuit relay v2.

  HTTP routing:
  - `GET /healthz`       -> unified JSON health document
  - `/mailbox/v1/*`      -> `mailbox-server/route`
  - everything else      -> `signal-server/route`

  WebSocket upgrade routing:
  - `/ws`, `/y-webrtc`, `/tracker`, `/peerjs` -> `signal-server/on-upgrade!`
  - `/`                                       -> lazy libp2p relay splice
                                                 (Host-matched, Origin-gated,
                                                  per-IP capped, token-bucketed)
  - everything else                           -> `signal-server/on-upgrade!`

  No client IP addresses are written to logs."
  (:require [clojure.string :as str]
            [goog.object :as gobj]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.libp2p :as libp2p]
            [ap2p-services.mailbox-config :as mc]
            [ap2p-services.mailbox-server :as mailbox]
            [ap2p-services.pin-config :as pc]
            [ap2p-services.pin-server :as pins]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.relay-front :as front]
            [ap2p-services.relay-manager :as relay]
            [ap2p-services.signal-apps :as sa]
            [ap2p-services.signal-hub :as hub]
            [ap2p-services.signal-server :as signal]))

(def ^:private ws-signal-paths #{"/ws" "/y-webrtc" "/tracker" "/peerjs"})

(defn- raw-answer! [socket status message]
  (b/raw-http-answer! socket
                      (str status " " (b/status-text status))
                      {"Content-Type" "text/plain; charset=utf-8"
                       "X-Content-Type-Options" "nosniff"}
                      (str message "\n")))

(defn- acquire-ip! [ip-conns ip max-conns]
  (when (< (get @ip-conns ip 0) max-conns)
    (swap! ip-conns update ip (fnil inc 0))
    true))

(defn- release-ip! [ip-conns ip]
  (swap! ip-conns (fn [m]
                    (let [n (dec (get m ip 0))]
                      (if (pos? n) (assoc m ip n) (dissoc m ip))))))

(defn make-node
  "Builds the unified node state over DATA-DIR and unified config
   registry UNIFIED-REG. OPTS :start-host, :connect, :now-ms, :log,
   :total-memory, :random-hex, :uuid."
  [data-dir unified-reg & [{:keys [start-host connect now-ms log total-memory random-hex uuid]}]]
  (let [now (or now-ms b/now-ms)
        log-fn (or log b/log!)
        sig-reg (c/registry {:path "" :parse sa/parse :empty sa/empty-config :log log-fn})
        mb-reg (c/registry {:path "" :parse mc/parse :empty mc/empty-config :log log-fn})
        pin-reg (c/registry {:path "" :parse pc/parse :empty pc/empty-config :log log-fn})
        sig-state (signal/make-state sig-reg (cond-> {:now-ms now :log log-fn}
                                               random-hex (assoc :random-hex random-hex)
                                               uuid (assoc :uuid uuid)))
        mb-ref (atom nil)
        pin-ref (atom nil)
        mb-manager (mailbox/make-manager data-dir mb-reg {:now-ms now :log log-fn
                                                          :other-bytes-fn (fn [] (if-let [pm @pin-ref] (pins/total-bytes pm) 0))})
        pin-manager (pins/make-manager (b/path-join data-dir "pins") pin-reg {:now-ms now :log log-fn
                                                                              :other-bytes-fn (fn [] (if-let [mm @mb-ref] (reduce + 0 (vals (mailbox/sizes mm))) 0))})
        _ (reset! mb-ref mb-manager)
        _ (reset! pin-ref pin-manager)
        relay-manager (relay/make-manager (cond-> {:start-host (or start-host libp2p/start-host!)
                                                   :bind-ports? false
                                                   :now-ms now
                                                   :log log-fn}
                                            connect (assoc :connect connect)
                                            total-memory (assoc :total-memory total-memory)))
        apply! (fn [cfg]
                 (when (:env-secret-overrode-file? cfg)
                   (log-fn "config: AP2P_SECRET overrides secret in config file"))
                 (mailbox/apply-config! mb-manager (:mailbox cfg))
                 (pins/apply-config! pin-manager (or (:pins cfg) pc/empty-config))
                 (c/install! sig-reg (:signal cfg))
                 (c/install! mb-reg (:mailbox cfg))
                 (c/install! pin-reg (or (:pins cfg) pc/empty-config))
                 (relay/enqueue-apply! relay-manager (:relay cfg)))]
    (when (and (:loaded? @unified-reg) (c/current unified-reg))
      (apply! (c/current unified-reg)))
    {:data-dir data-dir
     :unified-reg unified-reg
     :sig-reg sig-reg
     :mb-reg mb-reg
     :pin-reg pin-reg
     :sig-state sig-state
     :mb-manager mb-manager
     :pin-manager pin-manager
     :relay-manager relay-manager
     :relay-ip-conns (atom {})
     :now now
     :log log-fn
     :apply! apply!}))

(defn unified-health
  "Builds the unified /healthz JSON response."
  [node version]
  (let [sig-resp (signal/route (:sig-state node) {:method "GET" :path "/healthz" :raw-path "/healthz" :query {"json" "1"} :headers {} :host ""})
        relay-resp (relay/health-response (:relay-manager node) version {:method "GET" :path "/healthz"})
        mb-resp (mailbox/health (:mb-manager node) version)
        pin-resp (pins/health (:pin-manager node) version)
        body (b/json-text {"ok" true
                           "version" version
                           "signal" (b/json-parse (:body sig-resp))
                           "relay" (b/json-parse (:body relay-resp))
                           "mailbox" (b/json-parse (:body mb-resp))
                           "pins" (b/json-parse (:body pin-resp))})]
    {:status 200
     :headers {"Content-Type" "application/json"}
     :body body}))

(defn route-http
  "Routes an HTTP request map REQ through the unified node. Detailed
   /healthz is served only to direct loopback requests without X-Real-IP."
  [node version req body-fn]
  (let [path (:path req)]
    (cond
      (= "/healthz" path)
      (if (and (c/loopback-ip? (:remote-ip req))
               (str/blank? (get-in req [:headers "x-real-ip"])))
        (p/resolved (unified-health node version))
        (p/resolved {:status 200
                     :headers {"Content-Type" "application/json"}
                     :body "{\"ok\":true}\n"}))
      (str/starts-with? path "/mailbox/v1/") (mailbox/route (:mb-manager node) version req body-fn)
      (str/starts-with? path "/pins/v1/") (pins/route (:pin-manager node) version req body-fn)
      :else (p/resolved (signal/route (:sig-state node) req)))))

(defn- handle-relay-upgrade!
  [node raw-req socket head]
  (let [req (b/request-map raw-req)
        rm (:relay-manager node)
        entry (relay/entry-by-host rm (:host req))]
    (if (nil? entry)
      (raw-answer! socket 404 "unknown app")
      (let [cfg (:cfg @entry)
            limits (:limits cfg)
            origin (get-in req [:headers "origin"])
            sig-state (:sig-state node)
            trusted (:trusted-proxies (hub/config sig-state))
            ip (c/address-key (c/client-ip req trusted))
            ip-conns (:relay-ip-conns node)
            sock (b/tcp-socket socket)]
        (cond
          (not (and (= "GET" (:method req))
                    (= "websocket" (str/lower-case (str (get-in req [:headers "upgrade"]))))))
          (raw-answer! socket 404 "not found")

          (not (c/origin-allowed? (:origins cfg) origin))
          (raw-answer! socket 403 "origin not allowed")

          (not (c/allow! (get-in sig-state [:limiters :upgrades])
                         ip
                         (sa/upgrades-per-ip-per-sec (hub/node-limits sig-state))))
          (raw-answer! socket 429 "rate limited")

          (and (not (str/blank? ip))
               (not (acquire-ip! ip-conns [(:id cfg) ip] (rc/max-conns-per-ip limits))))
          (raw-answer! socket 429 "too many connections")

          :else
          (let [released (atom false)
                aborted? (atom false)
                release! (fn []
                           (when (and (not (str/blank? ip))
                                      (compare-and-set! released false true))
                             (release-ip! ip-conns [(:id cfg) ip])))
                raw-head (b/raw-upgrade-head raw-req head)]
            ((:on-error! sock) (fn [_] (reset! aborted? true) (release!)))
            ((:on-close! sock) (fn [_] (reset! aborted? true) (release!)))
            ((:pause! sock))
            (-> (relay/dial-host! rm entry)
                (p/then (fn [up]
                          (if @aborted?
                            (do ((:destroy! up)) (release!))
                            (do
                              ((:write! up) raw-head)
                              (swap! entry (fn [x] (-> x (update :conns inc) (assoc :last-active ((:now node))))))
                              (let [closed (atom 0)
                                    on-close (fn []
                                               (when (= 2 (swap! closed inc))
                                                 (release!)
                                                 (swap! entry (fn [x] (-> x (update :conns dec) (assoc :last-active ((:now node))))))))
                                    rate (rc/max-bytes-per-sec limits)
                                    burst (rc/byte-burst limits)]
                                (doseq [[s other] [[sock up] [up sock]]]
                                  ((:on-error! s) (fn [_] ((:destroy! s)) ((:destroy! other))))
                                  ((:on-close! s) (fn [_] ((:destroy! other)) (on-close))))
                                (front/splice! sock up (c/bucket rate burst (:now node)))
                                (front/splice! up sock (c/bucket rate burst (:now node)))
                                ((:resume! sock)))))))
                (p/catch (fn [e]
                           (release!)
                           (if (:ap2p-services/over-cap (ex-data e))
                             (raw-answer! socket 503 "Service Unavailable")
                             (do ((:log node) "relay upgrade dial failed for app" (:id cfg) (ex-message e))
                                 (raw-answer! socket 502 "Bad Gateway"))))))))))))

(defn on-upgrade!
  "Routes WebSocket upgrade requests: attaches error listener first,
   signaling paths to signal-server, vhost root `/` to lazy libp2p relay."
  [node raw-req ^js socket head]
  (when (fn? (gobj/get socket "on"))
    (.on socket "error" (fn [_] nil)))
  (let [req (b/request-map raw-req)
        path (:path req)]
    (cond
      (contains? ws-signal-paths path)
      (signal/on-upgrade! (:sig-state node) raw-req socket head)

      (= "/" path)
      (handle-relay-upgrade! node raw-req socket head)

      :else
      (signal/on-upgrade! (:sig-state node) raw-req socket head))))

(defn start!
  "Binds the unified server on HOST:PORT and starts background timers.
   Resolves to {:server :port :stop! (fn [] -> promise)}."
  [node version host port]
  (doseq [l (vals (:limiters (:mb-manager node)))] (c/start-sweeps! l))
  (let [stop-sig (signal/start-timers! (:sig-state node))
        stop-relay (relay/start-timers! (:relay-manager node))
        stop-mb (b/every! 60000 #(mailbox/sweep-all! (:mb-manager node)))
        stop-pin (b/every! 60000 #(do (pins/sweep-all! (:pin-manager node))
                                      (pins/sweep-byte-limiters! (:pin-manager node))))
        server (b/http-server
                (fn [raw-req ^js res]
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
                    (-> (route-http node version req
                                    (fn [limit & [reserve min-bps]]
                                      (clear-req-timer!)
                                      (let [eff (or reserve limit)
                                            bps (or min-bps 65536)
                                            timeout (cond
                                                      (and (<= bps 1024) (str/starts-with? (:path req) "/mailbox/"))
                                                      (min 300000 (pins/slow-body-timeout-ms eff))
                                                      (<= bps 1024)
                                                      (pins/slow-body-timeout-ms eff)
                                                      :else
                                                      (pins/body-timeout-ms eff))]
                                        (b/read-body raw-req limit timeout 30000 bps))))
                        (p/catch (fn [e]
                                   ((:log node) "request failed:" (ex-message e))
                                   {:status 500
                                    :headers {"Content-Type" "text/plain; charset=utf-8"
                                              "X-Content-Type-Options" "nosniff"}
                                    :body "Internal Server Error\n"}))
                        (p/then (fn [resp] (clear-req-timer!) (b/respond! res resp))))))
                (fn [raw-req socket head]
                  (on-upgrade! node raw-req socket head))
                {:request-timeout-ms 0 :max-connections 4096})]
    (p/let [bound (b/listen! server host port)]
      {:server server
       :port bound
       :stop! (fn []
                (stop-sig)
                (stop-relay)
                (stop-mb)
                (stop-pin)
                (p/do
                  (b/close-server! server)
                  (relay/close-all! (:relay-manager node))
                  (mailbox/close-all! (:mb-manager node))
                  (pins/close-all! (:pin-manager node))))})))
