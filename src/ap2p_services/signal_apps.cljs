(ns ap2p-services.signal-apps
  "The signal server's config (`signal-apps.json`, rendered by the node
  agent): the node's TURN credential material, the node-wide signaling
  knobs and the apps, each with its hostnames, its origin allowlist, its
  limits and, when enabled, its relay peer id and mailbox block. Zero
  values mean the built-in defaults below; the getters return the
  effective values. Pure."
  (:require [ap2p-services.common :as c]))

(def +default-max-rooms+ "Live signaling units per app (rooms, topics, swarms, PeerJS clients)." 500)
(def +default-max-room-peers+ "Peers per room, topic or swarm." 16)
(def +default-max-conns-per-ip+ "WebSocket connections per app and client address." 20)
(def +default-max-bytes-per-sec+
  "Sustained inbound bytes per second per connection: enough for the
   default message rate in ordinary signaling frames (6000 of about 170
   bytes)."
  (* 1024 1024))
(def +default-max-frame-bytes+ "The largest WebSocket frame accepted." (* 64 1024))
(def +default-messages-per-sec+ "Inbound messages per second per connection of an app that set none." 6000)
(def +default-message-burst+ "The message bucket's burst of an app that set neither a burst nor a rate." 12000)
(def +default-node-messages-per-sec+ "The node's cap on an app's message rate when the node sets none." 100000)
(def +default-node-message-burst+ "The node's cap on an app's burst when the node sets neither a burst nor a rate." 100000)
(def +default-app-messages-per-sec+
  "The frames per second one app may have relayed across all its
   connections on the node (burst twice that), when the node sets none:
   the bound that keeps one app, whatever its own per-connection limits,
   to a share of the node's single event loop. Each inbound frame counts
   one and a fan-out one per receiver past the first. 30000 lets five
   connections run at the 6000 default together; the node's total
   (`+default-node-total-messages-per-sec+`) bounds all apps together."
  30000)
(def +default-node-total-messages-per-sec+
  "The frames per second the node relays for all apps together (burst
   the same), when the node sets none, shared fairly among the apps
   sending (`ap2p-services.signal-hub/node-admit!`): about 70% of what one
   signal process relays of small /ws frames on one fast core (about
   52000 a second), leaving room for handshakes, fan-out and timers."
  36000)
(def +default-max-conns-per-app+ "WebSocket connections one app may hold on the node." 10000)
(def +default-upgrades-per-ip-per-sec+
  "WebSocket upgrades one client address may start per second, across
   apps: enough for a room of peers behind one address reconnecting at
   once after a restart, far below a handshake flood."
  50)
(def +default-max-refused-frames+ "Consecutive over-budget frames after which a connection is closed." 100)
(def +default-min-frame-charge-bytes+ "The fewest bytes a frame costs against the byte budget, so empty frames are not free." 32)
(def +default-peerjs-queue-messages+ "PeerJS messages queued for one offline destination." 64)
(def +default-peerjs-queues-per-app+ "PeerJS offline destinations queued per app." 128)
(def +default-turn-ttl+ "TURN credential lifetime in seconds when the config has none." 3600)

(def +default-mailbox-ttl-hours+ "Mailbox retention, hours." 24)
(def +default-mailbox-max-mb+ "Mailbox per-app ring buffer, MiB." 256)
(def +default-mailbox-max-message-kb+ "Mailbox message cap, KiB." 64)
(def +default-mailbox-mint-ip-per-min+ "Open-mint budget per app and client address, per minute." 10)
(def +default-mailbox-mint-app-per-min+ "Open-mint budget per app, per minute." 600)

(def +default-pin-ttl-hours+ "Pin retention, hours." 168)
(def +default-pin-max-mb+ "Pin per-app byte cap, MiB." 512)
(def +default-pin-max-car-mb+ "Pin max single CAR upload, MiB." 32)
(def +max-pin-max-car-mb+ "Hard ceiling on configured pin max_car_mb, MiB." 64)
(def +default-pin-mint-ip-per-min+ "Pin open-mint budget per app and client address, per minute." 10)
(def +default-pin-mint-app-per-min+ "Pin open-mint budget per app, per minute." 600)

(defn- int-or [v default] (if (pos? v) v default))

(defn parse-app
  "The app map of the decoded entry M of app ID: {:id :hosts :origins
   :limits {:max-rooms :max-room-peers :max-conns-per-ip
   :max-bytes-per-sec :messages-per-sec :message-burst} :relay {:peer-id}?
   :mailbox {:ttl-hours :max-mb :max-message-kb :mint-ip-per-min
   :mint-app-per-min :open-mint}?}."
  [id m]
  (let [p (fn [& ks] (into [:apps id] ks))
        l (or (c/dec-obj (get m "limits") (p :limits)) {})
        relay (c/dec-obj (get m "relay") (p :relay))
        mailbox (c/dec-obj (get m "mailbox") (p :mailbox))
        pins (c/dec-obj (get m "pins") (p :pins))]
    (cond-> {:id id
             :hosts (c/dec-strs (get m "hosts") (p :hosts))
             :origins (c/dec-strs (get m "origins") (p :origins))
             :limits {:max-rooms (c/dec-int (get l "max_rooms") (p :limits :max_rooms))
                      :max-room-peers (c/dec-int (get l "max_room_peers") (p :limits :max_room_peers))
                      :max-conns-per-ip (c/dec-int (get l "max_conns_per_ip") (p :limits :max_conns_per_ip))
                      :max-bytes-per-sec (c/dec-int (get l "max_bytes_per_sec") (p :limits :max_bytes_per_sec))
                      :messages-per-sec (c/dec-int (get l "messages_per_sec") (p :limits :messages_per_sec))
                      :message-burst (c/dec-int (get l "message_burst") (p :limits :message_burst))}}
      relay (assoc :relay {:peer-id (c/dec-str (get relay "peer_id") (p :relay :peer_id))})
      mailbox (assoc :mailbox {:ttl-hours (c/dec-int (get mailbox "ttl_hours") (p :mailbox :ttl_hours))
                               :max-mb (c/dec-int (get mailbox "max_mb") (p :mailbox :max_mb))
                               :max-message-kb (c/dec-int (get mailbox "max_message_kb") (p :mailbox :max_message_kb))
                               :mint-ip-per-min (c/dec-int (get mailbox "mint_ip_per_min") (p :mailbox :mint_ip_per_min))
                               :mint-app-per-min (c/dec-int (get mailbox "mint_app_per_min") (p :mailbox :mint_app_per_min))
                               :open-mint (c/dec-bool (get mailbox "open_mint") (p :mailbox :open_mint))})
      pins (assoc :pins {:ttl-hours (c/dec-int (get pins "ttl_hours") (p :pins :ttl_hours))
                         :max-mb (c/dec-int (get pins "max_mb") (p :pins :max_mb))
                         :max-car-mb (c/dec-int (get pins "max_car_mb") (p :pins :max_car_mb))
                         :mint-ip-per-min (c/dec-int (get pins "mint_ip_per_min") (p :pins :mint_ip_per_min))
                         :mint-app-per-min (c/dec-int (get pins "mint_app_per_min") (p :pins :mint_app_per_min))
                         :open-mint (c/dec-bool (get pins "open_mint") (p :pins :open_mint))}))))

(defn parse
  "The config of the file TEXT: {:turn {:secret :realm :ttl :urls}
   :limits {:messages-per-sec :message-burst :max-frame-bytes
   :app-messages-per-sec :node-messages-per-sec :max-conns-per-app :upgrades-per-ip-per-sec
   :max-refused-frames :min-frame-charge-bytes :peerjs-queue-messages
   :peerjs-queues-per-app} :apps {id app} :index (the host index)}. Throws :ap2p-services/config-error on a
   malformed file or a mistyped field."
  [text]
  (let [f (c/decode-file text)
        turn (or (c/dec-obj (get f "turn") [:turn]) {})
        limits (or (c/dec-obj (get f "limits") [:limits]) {})
        apps (->> (or (c/dec-obj (get f "apps") [:apps]) {})
                  (keep (fn [[id m]]
                          (when (some? m)
                            (c/check-app-id! id [:apps id])
                            [id (parse-app id (c/dec-obj m [:apps id]))])))
                  (into {}))]
    {:turn {:secret (c/dec-str (get turn "secret") [:turn :secret])
            :realm (c/dec-str (get turn "realm") [:turn :realm])
            :ttl (c/dec-int (get turn "ttl") [:turn :ttl])
            :urls (c/dec-strs (get turn "urls") [:turn :urls])}
     :mailbox-secret (c/dec-str (get f "mailbox_secret") [:mailbox_secret])
     :pin-secret (c/dec-str (get f "pin_secret") [:pin_secret])
     :trusted-proxies (c/dec-strs (get f "trusted_proxies") [:trusted_proxies])
     :limits {:messages-per-sec (c/dec-int (get limits "messages_per_sec") [:limits :messages_per_sec])
              :message-burst (c/dec-int (get limits "message_burst") [:limits :message_burst])
              :max-frame-bytes (c/dec-int (get limits "max_frame_bytes") [:limits :max_frame_bytes])
              :app-messages-per-sec (c/dec-int (get limits "app_messages_per_sec") [:limits :app_messages_per_sec])
              :node-messages-per-sec (c/dec-int (get limits "node_messages_per_sec") [:limits :node_messages_per_sec])
              :max-conns-per-app (c/dec-int (get limits "max_conns_per_app") [:limits :max_conns_per_app])
              :upgrades-per-ip-per-sec (c/dec-int (get limits "upgrades_per_ip_per_sec") [:limits :upgrades_per_ip_per_sec])
              :max-refused-frames (c/dec-int (get limits "max_refused_frames") [:limits :max_refused_frames])
              :min-frame-charge-bytes (c/dec-int (get limits "min_frame_charge_bytes") [:limits :min_frame_charge_bytes])
              :peerjs-queue-messages (c/dec-int (get limits "peerjs_queue_messages") [:limits :peerjs_queue_messages])
              :peerjs-queues-per-app (c/dec-int (get limits "peerjs_queues_per_app") [:limits :peerjs_queues_per_app])}
     :apps apps
     :index (c/host-index apps)}))

(def empty-config
  "The config served before the file first loads: no apps."
  {:turn {:secret "" :realm "" :ttl 0 :urls nil} :limits {} :apps {} :index (c/host-index {})})

;; ---------------------------------------------------------------------------
;; Effective limits
;; ---------------------------------------------------------------------------

(defn node-messages-per-sec "The node's cap on an app's message rate." [node] (int-or (or (:messages-per-sec node) 0) +default-node-messages-per-sec+))

(defn node-message-burst
  "The node's cap on an app's burst: explicit, else twice an explicit
   rate, else the default."
  [node]
  (cond (pos? (or (:message-burst node) 0)) (:message-burst node)
        (pos? (or (:messages-per-sec node) 0)) (* 2 (:messages-per-sec node))
        :else +default-node-message-burst+))

(defn node-max-frame-bytes "The node-wide frame cap." [node] (int-or (or (:max-frame-bytes node) 0) +default-max-frame-bytes+))
(defn app-messages-per-sec "The messages per second of one app across its connections on the node." [node] (int-or (or (:app-messages-per-sec node) 0) +default-app-messages-per-sec+))
(defn node-total-messages-per-sec "The frames per second of all apps together on the node." [node] (int-or (or (:node-messages-per-sec node) 0) +default-node-total-messages-per-sec+))
(defn max-conns-per-app "The WebSocket connections one app may hold on the node." [node] (int-or (or (:max-conns-per-app node) 0) +default-max-conns-per-app+))
(defn upgrades-per-ip-per-sec "The WebSocket upgrades per second of one client address." [node] (int-or (or (:upgrades-per-ip-per-sec node) 0) +default-upgrades-per-ip-per-sec+))
(defn max-refused-frames "The consecutive refused frames that close a connection." [node] (int-or (or (:max-refused-frames node) 0) +default-max-refused-frames+))
(defn min-frame-charge-bytes "The byte charge of the smallest frame." [node] (int-or (or (:min-frame-charge-bytes node) 0) +default-min-frame-charge-bytes+))
(defn peerjs-queue-messages "The PeerJS messages queued per offline destination." [node] (int-or (or (:peerjs-queue-messages node) 0) +default-peerjs-queue-messages+))
(defn peerjs-queues-per-app "The PeerJS offline destinations queued per app." [node] (int-or (or (:peerjs-queues-per-app node) 0) +default-peerjs-queues-per-app+))

(defn max-rooms "APP's room pool." [app] (int-or (get-in app [:limits :max-rooms] 0) +default-max-rooms+))
(defn max-room-peers "APP's peers per room." [app] (int-or (get-in app [:limits :max-room-peers] 0) +default-max-room-peers+))
(defn max-conns-per-ip "APP's connections per address." [app] (int-or (get-in app [:limits :max-conns-per-ip] 0) +default-max-conns-per-ip+))
(defn max-bytes-per-sec "APP's byte rate per connection." [app] (int-or (get-in app [:limits :max-bytes-per-sec] 0) +default-max-bytes-per-sec+))

(defn messages-per-sec
  "APP's message rate per connection: its own, else the node's when the
   node sets one, else the default; capped by the node's rate."
  [app node]
  (let [own (get-in app [:limits :messages-per-sec] 0)
        node-rate (or (:messages-per-sec node) 0)]
    (min (cond (pos? own) own
               (pos? node-rate) node-rate
               :else +default-messages-per-sec+)
         (node-messages-per-sec node))))

(defn message-burst
  "APP's burst per connection: its own, else twice its own rate, else the
   node's when the node sets a burst or a rate (twice the rate), else the
   default; capped by the node's burst."
  [app node]
  (let [burst (get-in app [:limits :message-burst] 0)
        rate (get-in app [:limits :messages-per-sec] 0)
        node-burst (or (:message-burst node) 0)
        node-rate (or (:messages-per-sec node) 0)]
    (min (cond (pos? burst) burst
               (pos? rate) (* 2 rate)
               (pos? node-burst) node-burst
               (pos? node-rate) (* 2 node-rate)
               :else +default-message-burst+)
         (node-message-burst node))))

(defn byte-burst
  "The byte bucket's burst of APP: four times the sustained rate, floored
   at one FRAME-BYTES frame (a frame above the burst could never pass)."
  [app frame-bytes]
  (max (* 4 (max-bytes-per-sec app)) frame-bytes))

(defn mailbox-ttl-hours "The mailbox retention of MB, hours." [mb] (int-or (or (:ttl-hours mb) 0) +default-mailbox-ttl-hours+))
(defn mailbox-max-mb "The mailbox ring buffer of MB, MiB." [mb] (int-or (or (:max-mb mb) 0) +default-mailbox-max-mb+))
(defn mailbox-max-message-kb "The mailbox message cap of MB, KiB." [mb] (int-or (or (:max-message-kb mb) 0) +default-mailbox-max-message-kb+))
(defn mailbox-mint-ip-per-min "The open-mint budget of MB per app and address, per minute." [mb] (int-or (or (:mint-ip-per-min mb) 0) +default-mailbox-mint-ip-per-min+))
(defn mailbox-mint-app-per-min "The open-mint budget of MB per app, per minute." [mb] (int-or (or (:mint-app-per-min mb) 0) +default-mailbox-mint-app-per-min+))

(defn pin-ttl-hours [pn] (int-or (or (:ttl-hours pn) 0) +default-pin-ttl-hours+))
(defn pin-max-mb [pn] (int-or (or (:max-mb pn) 0) +default-pin-max-mb+))
(defn pin-max-car-mb [pn] (min +max-pin-max-car-mb+ (int-or (or (:max-car-mb pn) 0) +default-pin-max-car-mb+)))
(defn pin-mint-ip-per-min [pn] (int-or (or (:mint-ip-per-min pn) 0) +default-pin-mint-ip-per-min+))
(defn pin-mint-app-per-min [pn] (int-or (or (:mint-app-per-min pn) 0) +default-pin-mint-app-per-min+))
