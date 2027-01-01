(ns ap2p-services.signal-compat
  "The compat endpoints: the signaling dialects of existing p2p
  ecosystems on the same app hostname, each namespaced per app and riding
  the gates of /ws (app from Host, origin allowlist, per-address slots,
  frame cap, message and byte budgets; an over-budget frame is dropped
  silently, as none of these protocols has an error for it).

  - `/y-webrtc`: the Yjs y-webrtc signaling server's topic pub/sub.
    subscribe/unsubscribe {topics} (no acks, non-string entries skipped),
    publish {topic ...} goes to every subscriber of the topic, the sender
    included, with a server-set `clients` count; ping answers pong;
    anything else is ignored. A topic is pruned with its last subscriber.
  - `/tracker`: the WebTorrent WebSocket tracker (what Trystero, P2PT and
    WebTorrent speak). 20-byte ids travel as strings of 20 code points
    below 0x100; an announce fans its offers out one each to random other
    peers of the swarm (at most 82), an announce with an answer is routed
    to its peer silently; failures are {\"failure reason\"} frames; a
    closing socket leaves every swarm it announced.
  - `/peerjs` (+ `GET /peerjs/id`): the PeerJS PeerServer (key `peerjs`,
    path `/`). Connect-time errors are the only closes; the same id with
    the same token reattaches; every relayed message has its src stamped;
    messages to a known-but-offline id queue and expire after 5 s
    (bouncing EXPIRE to each sender); clients silent for 90 s are reaped.

  The /ws rooms, y-webrtc topics, tracker swarms and PeerJS clients draw
  from one per-app `max_rooms` pool; subscribers and swarm peers count
  against `max_room_peers`."
  (:require [clojure.string :as str]
            [ap2p-services.binding :as b]
            [ap2p-services.json-raw :as raw]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-hub :as hub]))

(defn- q [s] (raw/quote-string s))

(defn- num-text [n] (str n))

(defn new-conn
  "A compat connection of APP on CONN (a binding connection map) holding
   IP-KEY, with BUDGETS."
  [app conn ip-key budgets]
  (atom {:app app :conn conn :ip-key ip-key :budgets budgets :id (:id conn)}))

(defn- send! [cc text] ((:send! (:conn @cc)) text))
(defn- close! [cc] ((:close! (:conn @cc))))

(defn- sorted-object
  "The JSON object text of the map M (key -> raw JSON text), keys in byte
   order (the order a Go map encodes in)."
  [m]
  (hub/frame (sort-by first m)))

;; ---------------------------------------------------------------------------
;; y-webrtc
;; ---------------------------------------------------------------------------

(defn- yw-decode [text]
  (let [v (b/json-parse-safe text)]
    (cond
      (nil? v) {:type "" :topics nil :topic ""}
      (not (map? v)) nil
      :else
      (let [t (get v "type") topics (get v "topics") topic (get v "topic")]
        (when (and (or (nil? t) (string? t)) (or (nil? topics) (vector? topics)) (or (nil? topic) (string? topic)))
          {:type (or t "") :topics topics :topic (or topic "")})))))

(defn- yw-drop! [state cc k]
  (let [subs (get @(:yw-topics state) k)]
    (when (contains? subs (:id @cc))
      (swap! cc update :subscribed disj k)
      (let [left (dissoc subs (:id @cc))]
        (if (empty? left)
          (do (swap! (:yw-topics state) dissoc k) (hub/release! state (first (str/split k #"/" 2))))
          (swap! (:yw-topics state) assoc k left))))))

(def +max-topics-per-conn+ "Maximum y-webrtc topics one connection may subscribe to." 64)
(def +max-swarms-per-conn+ "Maximum tracker swarm memberships one connection may hold." 64)
(def +max-pj-queue-bytes+ "Maximum queued bytes for one offline PeerJS destination." (* 256 1024))
(def +max-pj-app-queue-bytes+ "Maximum queued bytes across all offline PeerJS destinations of an app." (* 8 1024 1024))

(defn yw-subscribe!
  "Subscribes CC to every string of TOPICS, under the app's topic pool,
   per-connection topic cap, and per-topic subscriber cap."
  [state cc topics]
  (let [app (:app @cc)]
    (doseq [t topics :when (string? t)]
      (let [k (str (:id app) "/" t)
            already? (contains? (or (:subscribed @cc) #{}) k)
            subs (get @(:yw-topics state) k)]
        (when (and (or already? (< (count (or (:subscribed @cc) #{})) +max-topics-per-conn+))
                   (or (some? subs) (hub/try-acquire! state app)))
          (let [subs (or subs {})]
            (if (and (not (contains? subs (:id @cc))) (>= (count subs) (apps/max-room-peers app)))
              (when (empty? subs) (hub/release! state (:id app)))
              (do (swap! (:yw-topics state) assoc k (assoc subs (:id @cc) cc))
                  (swap! cc update :subscribed (fnil conj #{}) k)))))))))

(defn yw-on-frame!
  "One in-budget y-webrtc frame TEXT of CC."
  [state cc text]
  (when-let [{:keys [type topics topic]} (yw-decode text)]
    (case type
      "subscribe" (yw-subscribe! state cc topics)
      "unsubscribe" (doseq [t topics :when (string? t)] (yw-drop! state cc (str (:id (:app @cc)) "/" t)))
      "publish" (when-not (str/blank? topic)
                  (let [receivers (vals (get @(:yw-topics state) (str (:id (:app @cc)) "/" topic)))]
                    (when (seq receivers)
                      (let [fields (into {} (raw/object-fields text))
                            out (sorted-object (assoc fields "clients" (num-text (count receivers))))]
                        (hub/charge-fanout! state (:app @cc) (count receivers))
                        (doseq [r receivers] (send! r out))))))
      "ping" (send! cc (hub/frame [["type" (q "pong")]]))
      nil)))

(defn yw-close!
  "Unsubscribes CC from everything (socket closed)."
  [state cc]
  (doseq [k (:subscribed @cc)] (yw-drop! state cc k)))

(defn yw-stats
  "{:topics n :subscribers n} of the y-webrtc topics."
  [state]
  (let [t @(:yw-topics state)] {:topics (count t) :subscribers (reduce + 0 (map count (vals t)))}))

;; ---------------------------------------------------------------------------
;; WebTorrent tracker
;; ---------------------------------------------------------------------------

(def +wt-max-announce-peers+ "The most offers one announce fans out." 82)
(def +wt-interval-sec+ "The announce interval answered." 120)
(def +wt-scrape-interval-sec+ "The scrape min_request_interval answered." 600)

(defn bin->hex
  "The lowercase hex of the tracker binary string S (exactly 20 code
   points, each below 0x100), or nil for any other shape."
  [s]
  (when (string? s)
    (let [cps (mapv #(.codePointAt % 0) (js/Array.from s))]
      (when (and (= 20 (count cps)) (every? #(< % 256) cps))
        (apply str (map #(.padStart (.toString % 16) 2 "0") cps))))))

(defn hex->bin
  "The tracker binary string of the hex H."
  [h]
  (apply str (map (fn [[a c]] (js/String.fromCharCode (js/parseInt (str a c) 16))) (partition 2 h))))

(defn- wt-decode
  "The announce/scrape fields of TEXT, or nil when it does not decode
   (wrong JSON types included)."
  [text]
  (let [v (b/json-parse-safe text)]
    (cond
      (nil? v) {:action "" :peer-id "" :to-peer-id "" :event "" :offers []}
      (not (map? v)) nil
      :else
      (let [s (fn [k] (let [x (get v k)] (cond (nil? x) "" (string? x) x :else ::bad)))
            offers (get v "offers")
            m {:action (s "action") :peer-id (s "peer_id") :to-peer-id (s "to_peer_id") :event (s "event")}]
        (when (and (not (some #{::bad} (vals m)))
                   (or (nil? offers) (and (vector? offers) (every? #(or (nil? %) (map? %)) offers))))
          (let [fields (raw/object-fields text)
                f (fn [k] (raw/field fields k))
                offer-raws (if (vector? offers) (raw/array-elements (f "offers")) [])]
            (assoc m
                   :info-hash-raw (f "info_hash")
                   :info-hash (get v "info_hash")
                   :answer (f "answer")
                   :offer-id (f "offer_id")
                   :left (f "left")
                   :offers (mapv (fn [r]
                                   (let [ofs (or (raw/object-fields r) [])]
                                     {:offer (raw/field ofs "offer") :offer-id (raw/field ofs "offer_id")}))
                                 offer-raws))))))))

(defn- wt-failure! [cc action ih msg]
  (send! cc (sorted-object (cond-> {"action" (q action) "failure reason" (q msg)} (some? ih) (assoc "info_hash" (q ih))))))

(defn- wt-plain-failure! [cc msg]
  (send! cc (hub/frame [["failure reason" (q msg)]])))

(defn- swarm-counts [swarm]
  (reduce (fn [[c i] [_ p]] (if (:seeder p) [(inc c) i] [c (inc i)])) [0 0] swarm))

(defn- wt-insert [app swarm pid cc seeder]
  (when (< (count swarm) (apps/max-room-peers app))
    (assoc swarm pid {:conn cc :seeder seeder})))

(defn- conn-announced-count [cc]
  (reduce + 0 (map count (vals (:announced @cc)))))

(defn- track-announced! [cc ih-hex pid-hex]
  (swap! cc update-in [:announced ih-hex] (fnil conj #{}) pid-hex))

(defn- untrack-announced! [cc ih-hex pid-hex]
  (swap! cc update :announced
         (fn [m]
           (let [left (disj (get m ih-hex #{}) pid-hex)]
             (if (empty? left) (dissoc m ih-hex) (assoc m ih-hex left))))))

(defn wt-announce!
  "An announce M of CC (see the namespace doc)."
  [state cc m]
  (let [app (:app @cc)
        ih (:info-hash m)
        ih-hex (when (string? ih) (bin->hex ih))]
    (cond
      (not (string? ih)) (wt-plain-failure! cc "invalid info_hash")
      (nil? ih-hex) (wt-plain-failure! cc "invalid info_hash")
      :else
      (let [pid-hex (bin->hex (:peer-id m))]
        (if (nil? pid-hex)
          (wt-failure! cc "announce" ih "invalid peer_id")
          (let [k (str (:id app) "/" ih-hex)]
            (if (and (some? (:answer m)) (not= "null" (:answer m)))
              (let [to-hex (bin->hex (:to-peer-id m))]
                (cond
                  (nil? to-hex)
                  (wt-failure! cc "announce" ih "invalid `to_peer_id` (required with `answer`)")

                  (not (identical? cc (get-in @(:wt-swarms state) [k pid-hex :conn])))
                  nil

                  :else
                  (when-let [target (get-in @(:wt-swarms state) [k to-hex :conn])]
                    (send! target (sorted-object {"action" (q "announce") "answer" (raw/raw-or-null (:answer m))
                                                  "offer_id" (raw/raw-or-null (:offer-id m)) "peer_id" (q (:peer-id m))
                                                  "info_hash" (q ih)})))))
              (let [event (if (contains? #{"" "empty"} (:event m)) "update" (:event m))
                    seeder (= "0" (:left m))
                    offers (:offers m)
                    numwant (min (count offers) +wt-max-announce-peers+)
                    swarm (get @(:wt-swarms state) k)
                    existing (get swarm pid-hex)
                    ex-conn (some-> existing :conn deref :conn)
                    other-live? (and existing
                                     (not (identical? cc (:conn existing)))
                                     (not (if-let [f (:closed? ex-conn)] (boolean (f)) (boolean (some-> (:closed ex-conn) deref)))))]
                (cond
                  (and (nil? swarm) (= "stopped" event))
                  (send! cc (sorted-object {"action" (q "announce") "interval" (num-text +wt-interval-sec+)
                                            "info_hash" (q ih) "complete" "0" "incomplete" "0"}))

                  other-live?
                  (wt-failure! cc "announce" ih "peer_id in use")

                  (and (nil? existing)
                       (not= "stopped" event)
                       (>= (conn-announced-count cc) +max-swarms-per-conn+))
                  (wt-failure! cc "announce" ih "too many swarms")

                  (and (nil? swarm) (not (hub/try-acquire! state app)))
                  (wt-failure! cc "announce" ih "too many swarms")

                  :else
                  (let [swarm (or swarm {})
                        swarm' (case event
                                 "stopped" (dissoc swarm pid-hex)
                                 "completed" (if existing
                                               (assoc swarm pid-hex (assoc existing :conn cc :seeder true))
                                               (wt-insert app swarm pid-hex cc true))
                                 (if existing
                                   (assoc swarm pid-hex (cond-> (assoc existing :conn cc) seeder (assoc :seeder true)))
                                   (wt-insert app swarm pid-hex cc seeder)))]
                    (if (nil? swarm')
                      (do (when (empty? swarm) (hub/release! state (:id app)))
                          (wt-failure! cc "announce" ih "swarm full"))
                      (do
                        (if (empty? swarm')
                          (do (swap! (:wt-swarms state) dissoc k) (hub/release! state (:id app)))
                          (swap! (:wt-swarms state) assoc k swarm'))
                        (if (= "stopped" event)
                          (untrack-announced! cc ih-hex pid-hex)
                          (track-announced! cc ih-hex pid-hex))
                        (let [[complete incomplete] (swarm-counts swarm')
                              others (when (pos? numwant)
                                       (->> swarm' (remove (fn [[id _]] (= id pid-hex))) (map (comp :conn val)) shuffle (take numwant) vec))]
                          (send! cc (sorted-object {"action" (q "announce") "interval" (num-text +wt-interval-sec+)
                                                    "info_hash" (q ih) "complete" (num-text complete)
                                                    "incomplete" (num-text incomplete)}))
                          (hub/charge-fanout! state app (min (count others) (count offers)))
                          (doseq [[i conn] (map-indexed vector others) :when (< i (count offers))]
                            (let [{:keys [offer offer-id]} (nth offers i)]
                              (send! conn (sorted-object {"action" (q "announce") "offer" (raw/raw-or-null offer)
                                                          "offer_id" (raw/raw-or-null offer-id) "peer_id" (q (:peer-id m))
                                                          "info_hash" (q ih)})))))))))))))))))

(defn wt-scrape!
  "A scrape M of CC: the stats of the info_hash(es) named, or of every
   swarm of the app when none is."
  [state cc m]
  (let [app (:app @cc)
        prefix (str (:id app) "/")
        raw-ih (:info-hash-raw m)
        ih (:info-hash m)
        enumerate? (or (nil? raw-ih) (= "null" raw-ih))
        listed (cond enumerate? nil
                     (string? ih) [ih]
                     (and (vector? ih) (every? string? ih)) ih
                     :else ::bad)
        hexes (when (and (not enumerate?) (not= ::bad listed)) (mapv bin->hex listed))]
    (if (or (= ::bad listed) (some nil? hexes))
      (wt-plain-failure! cc "invalid info_hash")
      (let [swarms @(:wt-swarms state)
            hexes (if enumerate?
                    (keep (fn [k] (when (and (> (count k) (count prefix)) (str/starts-with? k prefix)) (subs k (count prefix)))) (keys swarms))
                    hexes)
            files (into {} (map (fn [h]
                                  (let [[complete incomplete] (swarm-counts (get swarms (str prefix h)))]
                                    [(hex->bin h) (sorted-object {"complete" (num-text complete) "incomplete" (num-text incomplete)
                                                                  "downloaded" (num-text complete)})])))
                        hexes)]
        (send! cc (sorted-object {"action" (q "scrape")
                                  "files" (sorted-object (into {} (map (fn [[k v]] [k v])) files))
                                  "flags" (sorted-object {"min_request_interval" (num-text +wt-scrape-interval-sec+)})}))))))

(defn wt-on-frame!
  "One in-budget tracker frame TEXT of CC."
  [state cc text]
  (let [m (wt-decode text)]
    (if (nil? m)
      (wt-plain-failure! cc "invalid message")
      (case (:action m)
        "announce" (wt-announce! state cc m)
        "scrape" (wt-scrape! state cc m)
        (wt-plain-failure! cc (str "invalid action in WS request: " (:action m)))))))

(defn wt-close!
  "Removes every peer CC announced from its swarms (socket closed): only
   entries this socket still owns, as an id may have re-announced
   elsewhere."
  [state cc]
  (let [app-id (:id (:app @cc))]
    (doseq [[ih pids] (:announced @cc)]
      (let [k (str app-id "/" ih)]
        (when-let [swarm (get @(:wt-swarms state) k)]
          (let [left (reduce (fn [s pid] (if (identical? cc (get-in s [pid :conn])) (dissoc s pid) s)) swarm pids)]
            (if (empty? left)
              (do (swap! (:wt-swarms state) dissoc k) (hub/release! state app-id))
              (swap! (:wt-swarms state) assoc k left))))))))

(defn wt-stats
  "{:swarms n :peers n} of the tracker swarms."
  [state]
  (let [s @(:wt-swarms state)] {:swarms (count s) :peers (reduce + 0 (map count (vals s)))}))

;; ---------------------------------------------------------------------------
;; PeerJS
;; ---------------------------------------------------------------------------

(def +pj-key+ "The PeerServer key." "peerjs")
(def +pj-expire-after-ms+ "A queue unread this long expires." 5000)
(def +pj-alive-timeout-ms+ "A client silent this long is reaped." 90000)

(defn pj-random-id
  "A version-4 UUID (the PeerServer id shape)."
  []
  (b/uuid-v4))

(defn- pj-msg
  "The relay envelope text: type, src, dst (omitted when blank), payload
   (raw JSON, omitted when nil)."
  [{:keys [type src dst payload]}]
  (hub/frame [["type" (q type)]
              ["src" (when-not (str/blank? src) (q src))]
              ["dst" (when-not (str/blank? dst) (q dst))]
              ["payload" payload]]))

(defn pj-error-frame
  "The ERROR (or TYPE) frame carrying {msg}."
  ([msg] (pj-error-frame "ERROR" msg))
  ([type msg] (pj-msg {:type type :payload (hub/frame [["msg" (q msg)]])})))

(defn- pj-decode [text]
  (let [v (b/json-parse-safe text)]
    (cond
      (nil? v) {:type "" :dst "" :payload nil}
      (not (map? v)) nil
      :else
      (let [s (fn [k] (let [x (get v k)] (cond (nil? x) "" (string? x) x :else ::bad)))
            m {:type (s "type") :src (s "src") :dst (s "dst")}]
        (when-not (some #{::bad} (vals m))
          (assoc m :payload (when (contains? v "payload") (raw/field (raw/object-fields text) "payload"))))))))

(defn- pj-remove! [state full-id]
  (when-let [cl (get @(:pj-clients state) full-id)]
    (swap! (:pj-clients state) dissoc full-id)
    (hub/release! state (:id (:app @cl)))))

(defn- pj-forget-queues!
  "Drops the queues FULL-IDS (`<app id>/<id>`) of STATE with their per-app
   counts and byte totals."
  [state full-ids]
  (doseq [k full-ids :when (contains? @(:pj-queues state) k)]
    (let [qbytes (or (get-in @(:pj-queues state) [k :bytes]) 0)
          app-id (first (str/split k #"/" 2))]
      (swap! (:pj-queues state) dissoc k)
      (swap! (:pj-queue-counts state)
             (fn [m] (let [n (dec (get m app-id 0))]
                       (if (pos? n) (assoc m app-id n) (dissoc m app-id)))))
      (swap! (:pj-queue-bytes state)
             (fn [m] (let [n (- (get m app-id 0) qbytes)]
                       (if (pos? n) (assoc m app-id n) (dissoc m app-id))))))))

(defn- pj-enqueue!
  "Queues M for FULL-DST of APP-ID, enforcing per-destination message and
   byte caps plus per-app queue and byte caps."
  [state app-id full-dst m]
  (let [node (hub/node-limits state)
        qu (get @(:pj-queues state) full-dst)
        mbytes (b/byte-length (str (:payload m)))
        app-bytes (get @(:pj-queue-bytes state) app-id 0)]
    (when (<= (+ app-bytes mbytes) +max-pj-app-queue-bytes+)
      (cond
        qu (when (and (< (count (:msgs qu)) (apps/peerjs-queue-messages node))
                      (<= (+ (or (:bytes qu) 0) mbytes) +max-pj-queue-bytes+))
             (swap! (:pj-queues state) update full-dst
                    (fn [q] (-> q (update :msgs conj m) (update :bytes (fnil + 0) mbytes))))
             (swap! (:pj-queue-bytes state) update app-id (fnil + 0) mbytes))
        (and (< (get @(:pj-queue-counts state) app-id 0) (apps/peerjs-queues-per-app node))
             (<= mbytes +max-pj-queue-bytes+))
        (do (swap! (:pj-queues state) assoc full-dst {:msgs [m] :bytes mbytes :last-read ((:now state))})
            (swap! (:pj-queue-counts state) update app-id (fnil inc 0))
            (swap! (:pj-queue-bytes state) update app-id (fnil + 0) mbytes))))))

(defn pj-relay!
  "Delivers M (src stamped) for APP to its dst: sent when the dst is
   attached, queued for an offline dst (at most
   `ap2p-services.signal-apps/peerjs-queue-messages` per destination and
   `peerjs-queues-per-app` destinations per app; past either the message
   is dropped), dropped silently for LEAVE/EXPIRE to an unknown one; a
   LEAVE without dst removes the sender."
  [state app m]
  (if (str/blank? (:dst m))
    (when (= "LEAVE" (:type m)) (pj-remove! state (str (:id app) "/" (:src m))))
    (let [full-dst (str (:id app) "/" (:dst m))
          dst (get @(:pj-clients state) full-dst)]
      (cond
        (and dst (:conn @dst)) (send! (:conn @dst) (pj-msg m))
        (contains? #{"LEAVE" "EXPIRE"} (:type m)) nil
        :else (pj-enqueue! state (:id app) full-dst m)))))

(defn pj-drain!
  "Sends the queued messages of FULL-ID, in order, to its attached socket."
  [state full-id]
  (let [qu (get @(:pj-queues state) full-id)]
    (pj-forget-queues! state [full-id])
    (when-let [conn (some-> (get @(:pj-clients state) full-id) deref :conn)]
      (doseq [m (:msgs qu)] (send! conn (pj-msg m))))))

(defn pj-open!
  "The connect of CC with the query QUERY {id token key}: missing params,
   a wrong key or an id taken with another token answer an error and close
   after the flush; the same token reattaches (no second OPEN); a new id
   takes a unit of the app's pool and gets OPEN. Returns the client atom,
   or nil when refused."
  [state cc {:strs [id token key]}]
  (let [app (:app @cc)
        refuse (fn [text] (send! cc text) ((:close-after-flush! (:conn @cc))) nil)]
    (cond
      (or (str/blank? id) (str/blank? token) (str/blank? key)) (refuse (pj-error-frame "No id, token, or key supplied to websocket server"))
      (not= key +pj-key+) (refuse (pj-error-frame "Invalid key provided"))
      :else
      (let [full-id (str (:id app) "/" id)
            cl (get @(:pj-clients state) full-id)]
        (cond
          (and cl (not= token (:token @cl))) (refuse (pj-error-frame "ID-TAKEN" "ID is taken"))
          cl (let [old (:conn @cl)]
               (swap! cl assoc :conn cc :last-ping ((:now state)))
               (when (and old (not (identical? old cc))) (close! old))
               (pj-drain! state full-id)
               cl)
          (not (hub/try-acquire! state app)) (refuse (pj-error-frame "Server has reached its concurrent user limit"))
          :else (let [cl (atom {:app app :id id :token token :last-ping ((:now state)) :conn cc :full-id full-id})]
                  (swap! (:pj-clients state) assoc full-id cl)
                  (send! cc (pj-msg {:type "OPEN"}))
                  (pj-drain! state full-id)
                  cl))))))

(defn pj-touch!
  "Refreshes CL's liveness (a HEARTBEAT, or a frame the budgets dropped:
   throttled means alive)."
  [state cl]
  (swap! cl assoc :last-ping ((:now state))))

(defn pj-on-frame!
  "One in-budget PeerJS frame TEXT of client CL."
  [state cl text]
  (when-let [m (pj-decode text)]
    (let [m (assoc m :src (:id @cl))]
      (case (:type m)
        "HEARTBEAT" (pj-touch! state cl)
        ("OFFER" "ANSWER" "CANDIDATE" "LEAVE" "EXPIRE") (pj-relay! state (:app @cl) m)
        nil))))

(defn pj-close!
  "Deregisters CL when CC is still its attached socket (a reconnect may
   have replaced it)."
  [state cl cc]
  (let [full-id (:full-id @cl)]
    (when (and (identical? cl (get @(:pj-clients state) full-id)) (identical? cc (:conn @cl)))
      (pj-remove! state full-id))))

(defn pj-sweep-queues!
  "Expires the queues unread since before CUTOFF-MS, bouncing EXPIRE to
   each distinct still-registered sender."
  [state cutoff-ms]
  (let [stale (filter (fn [[_ qu]] (< (:last-read qu) cutoff-ms)) @(:pj-queues state))
        bounces (for [[full-dst qu] stale
                      :let [[app-id dst-id] (str/split full-dst #"/" 2)]
                      src (distinct (remove str/blank? (map :src (:msgs qu))))
                      :let [cl (get @(:pj-clients state) (str app-id "/" src))]
                      :when cl]
                  [(:app @cl) {:type "EXPIRE" :src dst-id :dst src}])
        bounces (doall bounces)]
    (pj-forget-queues! state (map first stale))
    (doseq [[app m] bounces] (pj-relay! state app m))))

(defn pj-reap!
  "Closes and deregisters the clients silent since before CUTOFF-MS."
  [state cutoff-ms]
  (doseq [[full-id cl] @(:pj-clients state) :when (< (:last-ping @cl) cutoff-ms)]
    (let [conn (:conn @cl)]
      (pj-remove! state full-id)
      (when conn (close! conn)))))

(defn pj-stats
  "The live PeerJS client count."
  [state]
  (count @(:pj-clients state)))

(defn pj-id-available?
  "True when ID is free in APP's realm."
  [state app id]
  (nil? (get @(:pj-clients state) (str (:id app) "/" id))))
