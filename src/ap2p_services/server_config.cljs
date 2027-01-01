(ns ap2p-services.server-config
  "Single-file config (`ap2p.json`) with environment overrides for the
  unified ap2p-server node.

  Domain-separated subkeys derived from the master `secret` (>= 32 bytes,
  non-placeholder):
  - TURN REST secret: `HMAC-SHA256(secret, \"ap2p-turn-secret/v1\")`
  - Mailbox token secret: `HMAC-SHA256(secret, \"ap2p-mailbox-secret/v1\")`
  - Pin store token secret: `HMAC-SHA256(secret, \"ap2p-pin-secret/v1\")`
  - App relay Ed25519 seed (when omitted): `HMAC-SHA256(secret, \"ap2p-relay-seed/v1|\" + app-id)`

  `open_mint` defaults to `false`.

  Pure."
  (:require [clojure.string :as str]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.mailbox-config :as mc]
            [ap2p-services.pin-config :as pc]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.signal-apps :as sa]))

(def +min-secret-bytes+ 32)
(def +placeholder-secrets+
  #{"REPLACE_WITH_LONG_RANDOM_SECRET"
    "REPLACE_WITH_OUTPUT_OF_OPENSSL_RAND_HEX_32"
    "REPLACE_WITH_RANDOM_SECRET"
    "changeme"})

(def empty-config
  "The empty unified config before the first load."
  {:secret ""
   :env-secret-overrode-file? false
   :signal sa/empty-config
   :relay rc/empty-config
   :mailbox mc/empty-config
   :pins pc/empty-config})

(defn derive-turn-secret
  "Derives the isolated TURN REST HMAC secret from master SECRET."
  [secret]
  (b/hmac-sha256-hex secret "ap2p-turn-secret/v1"))

(defn derive-mailbox-secret
  "Derives the isolated mailbox token HMAC secret from master SECRET."
  [secret]
  (b/hmac-sha256-hex secret "ap2p-mailbox-secret/v1"))

(defn derive-pin-secret
  "Derives the isolated pin token HMAC secret from master SECRET."
  [secret]
  (b/hmac-sha256-hex secret "ap2p-pin-secret/v1"))

(defn derive-relay-seed
  "Derives a deterministic 64-char hex Ed25519 seed for APP-ID from SECRET."
  [secret app-id]
  (b/hmac-sha256-hex secret (str "ap2p-relay-seed/v1|" app-id)))

(defn- validate-secret! [secret]
  (when (or (< (b/byte-length secret) +min-secret-bytes+)
            (contains? +placeholder-secrets+ secret))
    (throw (ex-info "config: secret must be at least 32 bytes and not a placeholder"
                    {:type :ap2p-services/config-error :path [:secret]}))))

(defn- split-csv [s]
  (->> (str/split (str s) #",")
       (map str/trim)
       (remove str/blank?)
       vec))

(defn- non-blank [s]
  (let [t (str/trim (str s))]
    (when-not (str/blank? t) t)))

(defn- synthesize-default-app [env]
  (when-let [host (non-blank (get env "AP2P_HOST"))]
    (let [origins (if-let [o (non-blank (get env "AP2P_ORIGINS"))] (split-csv o) [])
          truthy? (fn [k] (= "true" (str/lower-case (str/trim (str (get env k))))))
          open-mint? (truthy? "AP2P_OPEN_MINT")
          pins-on? (truthy? "AP2P_PINS_ENABLED")
          pin-open-mint? (truthy? "AP2P_PIN_OPEN_MINT")]
      {"default" (cond-> {"hosts" [host]
                          "origins" origins
                          "relay" {"enabled" true}
                          "mailbox" {"enabled" true "open_mint" open-mint?}}
                   pins-on? (assoc "pins" {"enabled" true "open_mint" pin-open-mint?}))})))

(defn- relay-enabled? [relay-obj]
  (cond
    (nil? relay-obj) true
    (contains? relay-obj "enabled") (c/dec-bool (get relay-obj "enabled") [:relay :enabled])
    :else true))

(defn- mailbox-enabled? [mb-obj]
  (cond
    (nil? mb-obj) false
    (contains? mb-obj "enabled") (c/dec-bool (get mb-obj "enabled") [:mailbox :enabled])
    :else true))

(defn- pins-enabled? [pin-obj]
  (cond
    (nil? pin-obj) false
    (contains? pin-obj "enabled") (c/dec-bool (get pin-obj "enabled") [:pins :enabled])
    :else true))

(defn parse
  "Parses unified config TEXT with optional ENV string map overrides into
   {:secret :env-secret-overrode-file? :signal :relay :mailbox :pins}. Throws
   :ap2p-services/config-error on malformed JSON, invalid app IDs, weak or
   placeholder secrets, or mistyped fields."
  ([text] (parse text {}))
  ([text env]
   (let [f (c/decode-file text)
         node (or (c/dec-obj (get f "node") [:node]) {})
         turn (or (c/dec-obj (get f "turn") [:turn]) {})
         sig-limits (or (c/dec-obj (get f "limits") [:limits]) {})
         env-secret (non-blank (get env "AP2P_SECRET"))
         file-secret (c/dec-str (get f "secret") [:secret])
         secret (or env-secret file-secret "")
         env-overrode? (boolean (and env-secret
                                     (not (str/blank? file-secret))
                                     (not= env-secret file-secret)))
         trusted-proxies (if-let [tp (non-blank (get env "AP2P_TRUSTED_PROXIES"))]
                           (split-csv tp)
                           (or (c/dec-strs (get node "trusted_proxies") [:node :trusted_proxies]) []))
         turn-realm (or (non-blank (get env "AP2P_TURN_REALM"))
                        (c/dec-str (get turn "realm") [:turn :realm])
                        "")
         turn-urls (if-let [u (non-blank (get env "AP2P_TURN_URLS"))]
                     (split-csv u)
                     (c/dec-strs (get turn "urls") [:turn :urls]))
         turn-ttl (c/dec-int (get turn "ttl") [:turn :ttl])
         raw-apps (c/dec-obj (get f "apps") [:apps])
         apps-map (if (seq raw-apps)
                    raw-apps
                    (or (synthesize-default-app env) {}))
         _ (when (or (not (str/blank? secret)) (seq apps-map))
             (validate-secret! secret))
         turn-secret (if (str/blank? secret) "" (derive-turn-secret secret))
         mailbox-secret (if (str/blank? secret) "" (derive-mailbox-secret secret))
         pin-secret (if (str/blank? secret) "" (derive-pin-secret secret))
         parsed-apps
         (reduce-kv
          (fn [acc id m]
            (if (nil? m)
              acc
              (do
                (c/check-app-id! id [:apps id])
                (let [m (c/dec-obj m [:apps id])
                      p (fn [& ks] (into [:apps id] ks))
                      hosts (or (c/dec-strs (get m "hosts") (p :hosts)) [])
                      origins (or (c/dec-strs (get m "origins") (p :origins)) [])
                      suspended (c/dec-bool (get m "suspended") (p :suspended))
                      s-lim (or (c/dec-obj (get m "limits") (p :limits)) {})
                      relay-obj (c/dec-obj (get m "relay") (p :relay))
                      mb-obj (c/dec-obj (get m "mailbox") (p :mailbox))
                      pn-obj (c/dec-obj (get m "pins") (p :pins))
                      r-on? (relay-enabled? relay-obj)
                      m-on? (mailbox-enabled? mb-obj)
                      p-on? (pins-enabled? pn-obj)
                      r-lim (when relay-obj (or (c/dec-obj (get relay-obj "limits") (p :relay :limits)) {}))
                      r-seed (when r-on?
                               (let [given (non-blank (c/dec-str (get relay-obj "seed") (p :relay :seed)))]
                                 (cond
                                   given (if (and (b/hex->bytes given) (= 32 (b/byte-length (b/hex->bytes given))))
                                           given
                                           (throw (ex-info (str "config: apps." id ".relay.seed must be 64 hex chars")
                                                           {:type :ap2p-services/config-error :path (p :relay :seed)})))
                                   :else (derive-relay-seed secret id))))
                      r-peer-id (when r-on? (rc/peer-id-from-seed r-seed))
                      m-lim (when mb-obj (or (c/dec-obj (get mb-obj "limits") (p :mailbox :limits)) {}))
                      mb-ttl (when m-on? (c/dec-int (get m-lim "ttl_hours") (p :mailbox :limits :ttl_hours)))
                      mb-max-mb (when m-on? (c/dec-int (get m-lim "max_mb") (p :mailbox :limits :max_mb)))
                      mb-max-kb (when m-on? (c/dec-int (get m-lim "max_message_kb") (p :mailbox :limits :max_message_kb)))
                      mb-open (when m-on?
                                (if (contains? mb-obj "open_mint")
                                  (c/dec-bool (get mb-obj "open_mint") (p :mailbox :open_mint))
                                  false))
                      mb-mint-ip (when m-on? (c/dec-int (get m-lim "mint_ip_per_min") (p :mailbox :limits :mint_ip_per_min)))
                      mb-mint-app (when m-on? (c/dec-int (get m-lim "mint_app_per_min") (p :mailbox :limits :mint_app_per_min)))
                      mb-deposit-ip (when m-on? (c/dec-int (get m-lim "deposit_ip_per_min") (p :mailbox :limits :deposit_ip_per_min)))
                      mb-read-ip (when m-on? (c/dec-int (get m-lim "read_ip_per_min") (p :mailbox :limits :read_ip_per_min)))
                      p-lim (when pn-obj (or (c/dec-obj (get pn-obj "limits") (p :pins :limits)) {}))
                      p-ttl (when p-on? (c/dec-int (get p-lim "ttl_hours") (p :pins :limits :ttl_hours)))
                      p-max-mb (when p-on? (c/dec-int (get p-lim "max_mb") (p :pins :limits :max_mb)))
                      p-max-car-mb (when p-on? (c/dec-int (get p-lim "max_car_mb") (p :pins :limits :max_car_mb)))
                      p-open (when p-on?
                               (if (contains? pn-obj "open_mint")
                                 (c/dec-bool (get pn-obj "open_mint") (p :pins :open_mint))
                                 false))
                      p-mint-ip (when p-on? (c/dec-int (get p-lim "mint_ip_per_min") (p :pins :limits :mint_ip_per_min)))
                      p-mint-app (when p-on? (c/dec-int (get p-lim "mint_app_per_min") (p :pins :limits :mint_app_per_min)))
                      p-upload-ip (when p-on? (c/dec-int (get p-lim "upload_ip_per_min") (p :pins :limits :upload_ip_per_min)))
                      p-upload-app (when p-on? (c/dec-int (get p-lim "upload_app_per_min") (p :pins :limits :upload_app_per_min)))
                      p-read-ip (when p-on? (c/dec-int (get p-lim "read_ip_per_min") (p :pins :limits :read_ip_per_min)))
                      sig-app (cond-> {:id id
                                       :hosts hosts
                                       :origins origins
                                       :suspended suspended
                                       :limits {:max-rooms (c/dec-int (get s-lim "max_rooms") (p :limits :max_rooms))
                                                :max-room-peers (c/dec-int (get s-lim "max_room_peers") (p :limits :max_room_peers))
                                                :max-conns-per-ip (c/dec-int (get s-lim "max_conns_per_ip") (p :limits :max_conns_per_ip))
                                                :max-bytes-per-sec (c/dec-int (get s-lim "max_bytes_per_sec") (p :limits :max_bytes_per_sec))
                                                :messages-per-sec (c/dec-int (get s-lim "messages_per_sec") (p :limits :messages_per_sec))
                                                :message-burst (c/dec-int (get s-lim "message_burst") (p :limits :message_burst))}}
                                r-on? (assoc :relay {:peer-id r-peer-id})
                                m-on? (assoc :mailbox {:ttl-hours mb-ttl
                                                       :max-mb mb-max-mb
                                                       :max-message-kb mb-max-kb
                                                       :mint-ip-per-min mb-mint-ip
                                                       :mint-app-per-min mb-mint-app
                                                       :open-mint mb-open})
                                p-on? (assoc :pins {:ttl-hours p-ttl
                                                    :max-mb p-max-mb
                                                    :max-car-mb p-max-car-mb
                                                    :mint-ip-per-min p-mint-ip
                                                    :mint-app-per-min p-mint-app
                                                    :open-mint p-open}))
                      relay-app (when r-on?
                                  {:id id
                                   :port 0
                                   :seed r-seed
                                   :hosts hosts
                                   :origins origins
                                   :limits {:max-reservations (c/dec-int (get r-lim "max_reservations") (p :relay :limits :max_reservations))
                                            :max-circuits (c/dec-int (get r-lim "max_circuits") (p :relay :limits :max_circuits))
                                            :circuit-duration-sec (c/dec-int (get r-lim "circuit_duration_sec") (p :relay :limits :circuit_duration_sec))
                                            :circuit-data-mb (c/dec-int (get r-lim "circuit_data_mb") (p :relay :limits :circuit_data_mb))
                                            :max-bytes-per-sec (c/dec-int (get r-lim "max_bytes_per_sec") (p :relay :limits :max_bytes_per_sec))
                                            :max-conns-per-ip (c/dec-int (get r-lim "max_conns_per_ip") (p :relay :limits :max_conns_per_ip))}})
                      mb-app (when m-on?
                               {:id id
                                :hosts hosts
                                :origins origins
                                :open-mint mb-open
                                :suspended suspended
                                :limits (cond-> {:ttl-hours mb-ttl
                                                 :max-mb mb-max-mb
                                                 :max-message-kb mb-max-kb}
                                          (and mb-deposit-ip (pos? mb-deposit-ip)) (assoc :deposit-ip-per-min mb-deposit-ip)
                                          (and mb-read-ip (pos? mb-read-ip)) (assoc :read-ip-per-min mb-read-ip))})
                      pin-app (when p-on?
                                {:id id
                                 :hosts hosts
                                 :origins origins
                                 :open-mint p-open
                                 :suspended suspended
                                 :limits (cond-> {:ttl-hours p-ttl
                                                  :max-mb p-max-mb
                                                  :max-car-mb p-max-car-mb}
                                           (and p-upload-ip (pos? p-upload-ip)) (assoc :upload-ip-per-min p-upload-ip)
                                           (and p-upload-app (pos? p-upload-app)) (assoc :upload-app-per-min p-upload-app)
                                           (and p-read-ip (pos? p-read-ip)) (assoc :read-ip-per-min p-read-ip))})]
                  (cond-> (assoc-in acc [:signal id] sig-app)
                    relay-app (assoc-in [:relay id] relay-app)
                    mb-app (assoc-in [:mailbox id] mb-app)
                    pin-app (assoc-in [:pins id] pin-app))))))
          {:signal {} :relay {} :mailbox {} :pins {}}
          apps-map)
         sig-apps (:signal parsed-apps)
         relay-apps (:relay parsed-apps)
         mb-apps (:mailbox parsed-apps)
         pin-apps (:pins parsed-apps)]
     {:secret secret
      :env-secret-overrode-file? env-overrode?
      :signal {:turn {:secret turn-secret :realm turn-realm :ttl turn-ttl :urls turn-urls}
               :mailbox-secret mailbox-secret
               :pin-secret pin-secret
               :trusted-proxies trusted-proxies
               :limits {:messages-per-sec (c/dec-int (get sig-limits "messages_per_sec") [:limits :messages_per_sec])
                        :message-burst (c/dec-int (get sig-limits "message_burst") [:limits :message_burst])
                        :max-frame-bytes (c/dec-int (get sig-limits "max_frame_bytes") [:limits :max_frame_bytes])
                        :app-messages-per-sec (c/dec-int (get sig-limits "app_messages_per_sec") [:limits :app_messages_per_sec])
                        :node-messages-per-sec (c/dec-int (get sig-limits "node_messages_per_sec") [:limits :node_messages_per_sec])
                        :max-conns-per-app (c/dec-int (get sig-limits "max_conns_per_app") [:limits :max_conns_per_app])
                        :upgrades-per-ip-per-sec (c/dec-int (get sig-limits "upgrades_per_ip_per_sec") [:limits :upgrades_per_ip_per_sec])
                        :max-refused-frames (c/dec-int (get sig-limits "max_refused_frames") [:limits :max_refused_frames])
                        :min-frame-charge-bytes (c/dec-int (get sig-limits "min_frame_charge_bytes") [:limits :min_frame_charge_bytes])
                        :peerjs-queue-messages (c/dec-int (get sig-limits "peerjs_queue_messages") [:limits :peerjs_queue_messages])
                        :peerjs-queues-per-app (c/dec-int (get sig-limits "peerjs_queues_per_app") [:limits :peerjs_queues_per_app])}
               :apps sig-apps
               :index (c/host-index sig-apps)}
      :relay {:node {:hostname (c/dec-str (get node "hostname") [:node :hostname])
                     :idle-stop-min (c/dec-int (get node "idle_stop_min") [:node :idle_stop_min])
                     :max-active-hosts (c/dec-int (get node "max_active_hosts") [:node :max-active-hosts])}
              :apps relay-apps}
      :mailbox {:node {:secret mailbox-secret
                       :trusted-proxies trusted-proxies
                       :max-disk-bytes (c/dec-int (get node "max_disk_bytes") [:node :max_disk_bytes])}
                :apps mb-apps
                :app-count (count mb-apps)
                :index (c/host-index mb-apps)}
      :pins {:node {:secret pin-secret
                    :trusted-proxies trusted-proxies
                    :max-disk-bytes (c/dec-int (get node "max_disk_bytes") [:node :max_disk_bytes])}
             :apps pin-apps
             :app-count (count pin-apps)
             :index (c/host-index pin-apps)}})))
