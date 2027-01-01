(ns ap2p-services.signal-hub
  "The `/ws` room fan-out: peers of one app that join the same room id
  exchange opaque payloads, the relay stamping the sender. Rooms are keyed
  `<app id>/<room id>`, so equal room ids of two apps never meet, and every
  limit (rooms, peers per room, connections per address) is per app.

  The state is a map of atoms (`make-state`) shared with the compat
  adapters: the per-app unit ledger (one `max_rooms` pool across /ws
  rooms, y-webrtc topics, tracker swarms and PeerJS clients), the per-IP
  connection counts and the rooms. A connection is the map of
  `ap2p-services.binding/ws-upgrade!` (only its :id, :send! and :close!
  are used), so the suite drives the hub with fake connections.

  Wire: every frame is a JSON text with a `t` field. Client to relay:
  join {room peer}, signal {to payload}, leave, ping. Relay to client:
  peers {peers}, peer-joined {peer}, peer-left {peer}, signal {from
  payload}, pong, error {code} with the codes bad-message, not-joined,
  too-many-rooms, room-full, rate-limited (the connection's budget) and
  app-rate-limited (the app's budget on the node, or its share of the
  node's)."
  (:require [clojure.string :as str]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.json-raw :as raw]
            [ap2p-services.signal-apps :as apps]))

(def room-re "A room id: base64url of 32 bytes." #"[A-Za-z0-9_-]{43}")
(def peer-re "A peer id: hex of 16 bytes." #"[a-f0-9]{32}")

(def +min-send-buffer-bytes+
  "The unwritten bytes a receiver may hold before it is dropped as a slow
   consumer, at the least: 4 MiB is 64 frames at the default 64 KiB frame
   cap and tens of thousands of ordinary signaling frames, so a burst
   relayed in one pass never trips it, while a client that stopped
   reading costs the node at most that much memory."
  (* 4 1024 1024))
(def +ping-period-ms+ "How often the relay pings every WebSocket." 25000)
(def +pong-wait-ms+ "A connection silent to pings this long is closed." 60000)

(defn make-state
  "The shared signaling state over the config registry REGISTRY (its
   current config is read on every request, so a hot reload applies at
   once), with the clock NOW-MS (default the wall clock) and the logger
   LOG."
  ([registry] (make-state registry {}))
  ([registry {:keys [now-ms log]}]
   {:registry registry
    :now (or now-ms b/now-ms)
    :log (or log b/log!)
    :ledger (atom {})
    :per-ip (atom {})
    :app-conns (atom {})
    :app-buckets (atom {})
    :node-bucket (atom nil)
    :app-shares (atom {})
    :app-seen (atom {})
    :active (atom {})
    :rooms (atom {})
    :yw-topics (atom {})
    :wt-swarms (atom {})
    :pj-clients (atom {})
    :pj-queues (atom {})
    :pj-queue-counts (atom {})
    :pj-queue-bytes (atom {})}))

(defn config "The current signal config of STATE." [state] (c/current (:registry state)))

(defn app-by-host
  "The app serving the raw Host header HOST in STATE's config, or nil."
  [state host]
  (c/app-by-host (:index (config state)) host))

(defn node-limits "The node-wide signaling limits of STATE's config." [state] (:limits (config state)))

;; ---------------------------------------------------------------------------
;; The shared unit ledger and the per-IP connection counts
;; ---------------------------------------------------------------------------

(defn try-acquire!
  "Takes one of APP's `max_rooms` units in STATE's ledger; false when the
   pool is spent."
  [state app]
  (let [id (:id app)]
    (if (>= (get @(:ledger state) id 0) (apps/max-rooms app))
      false
      (do (swap! (:ledger state) update id (fnil inc 0)) true))))

(defn release!
  "Returns one unit of APP-ID to STATE's ledger."
  [state app-id]
  (swap! (:ledger state) (fn [m] (let [n (dec (get m app-id 0))] (if (pos? n) (assoc m app-id n) (dissoc m app-id))))))

(defn- dec-key [m k] (let [n (dec (get m k 0))] (if (pos? n) (assoc m k n) (dissoc m k))))

(defn acquire-ip!
  "Takes a connection slot for APP and client address IP (shared by /ws
   and every compat endpoint; an IPv6 address counted by its /64,
   `ap2p-services.common/address-key`). Returns the slot key, or nil when the app's
   per-address cap or its connection cap on the node
   (`ap2p-services.signal-apps/max-conns-per-app`) is reached."
  [state app ip]
  (let [k (str (:id app) "/" (c/address-key ip))]
    (when (and (< (get @(:per-ip state) k 0) (apps/max-conns-per-ip app))
               (< (get @(:app-conns state) (:id app) 0) (apps/max-conns-per-app (node-limits state))))
      (swap! (:per-ip state) update k (fnil inc 0))
      (swap! (:app-conns state) update (:id app) (fnil inc 0))
      k)))

(defn drop-ip!
  "Releases the connection slot IP-KEY (`<app id>/<address>`). The app's
   buckets stay (`sweep-buckets!` drops them once refilled), so a
   reconnect does not start them full again."
  [state ip-key]
  (let [app-id (first (str/split ip-key #"/" 2))]
    (swap! (:per-ip state) dec-key ip-key)
    (swap! (:app-conns state) dec-key app-id)))

;; ---------------------------------------------------------------------------
;; Budgets of one connection
;; ---------------------------------------------------------------------------

(defn budgets
  "The per-connection message and byte buckets of APP under the node
   limits NODE, snapshotted at accept: {:msg bucket :bytes bucket
   :frame-limit n :min-charge (the byte cost of the smallest frame)
   :max-refused (consecutive refused frames that close the connection)
   :refused (atom: the current run of refused frames) :app-refused (atom:
   the current run of frames the app's or the node's budget refused)}."
  [app node now-ms]
  (let [frame (apps/node-max-frame-bytes node)]
    {:msg (c/bucket (apps/messages-per-sec app node) (apps/message-burst app node) now-ms)
     :bytes (c/bucket (apps/max-bytes-per-sec app) (apps/byte-burst app frame) now-ms)
     :frame-limit frame
     :min-charge (apps/min-frame-charge-bytes node)
     :max-refused (apps/max-refused-frames node)
     :refused (atom 0)
     :app-refused (atom 0)}))

(defn send-buffer-bytes
  "The unwritten bytes a receiver may hold under the frame cap
   FRAME-BYTES: 64 frames, at least `+min-send-buffer-bytes+`."
  [frame-bytes]
  (max +min-send-buffer-bytes+ (* 64 frame-bytes)))

(defn within-budget?
  "Spends one message and BYTE-COUNT bytes (at least the budgets'
   :min-charge) of BUDGETS; false when either bucket refuses (the message
   bucket is charged first, as a refused frame still costs a message)."
  [budgets byte-count]
  (and (c/take! (:msg budgets) 1) (c/take! (:bytes budgets) (max byte-count (or (:min-charge budgets) 0)))))

(defn- refund-budget!
  "Gives back to BUDGETS the message and BYTE-COUNT bytes
   `within-budget?` spent."
  [budgets byte-count]
  (c/refund! (:msg budgets) 1)
  (c/refund! (:bytes budgets) (max byte-count (or (:min-charge budgets) 0))))

(defn app-bucket
  "The message bucket APP shares across all its connections on the node
   (`ap2p-services.signal-apps/app-messages-per-sec`, burst twice that),
   made on first use and remade when the node's value changes."
  [state app]
  (let [rate (apps/app-messages-per-sec (node-limits state))
        id (:id app)
        cur (get @(:app-buckets state) id)]
    (if (= rate (:rate cur))
      (:bucket cur)
      (let [bk (c/bucket rate (* 2 rate) (:now state))]
        (swap! (:app-buckets state) assoc id {:rate rate :bucket bk})
        bk))))

(def +active-window-ms+ "An app that sent within this window counts as active for the node's fair share." 1000)

(defn- node-bucket
  "STATE's node-total bucket (`ap2p-services.signal-apps/node-total-messages-per-sec`,
   burst the same), remade when the node's value changes."
  [state]
  (let [rate (apps/node-total-messages-per-sec (node-limits state))
        cur @(:node-bucket state)]
    (if (= rate (:rate cur))
      (:bucket cur)
      (let [bk (c/bucket rate rate (:now state))]
        (reset! (:node-bucket state) {:rate rate :bucket bk})
        bk))))

(defn active-apps
  "The number of apps of STATE that sent within `+active-window-ms+`
   (APP-ID among them, marked now), recounted at most every 100 ms and at
   once when APP-ID was not among the apps last counted."
  [state app-id]
  (let [now ((:now state))
        seen (swap! (:app-seen state) assoc app-id now)
        {:keys [at n ids]} @(:active state)]
    (if (and at (< (- now at) 100) (pos? n) (contains? ids app-id))
      n
      (let [cutoff (- now +active-window-ms+)
            live (into {} (filter (fn [[_ t]] (> t cutoff))) seen)]
        (reset! (:app-seen state) live)
        (reset! (:active state) {:at now :n (count live) :ids (set (keys live))})
        (count live)))))

(defn- share-bucket
  "APP's fair-share bucket under the node total RATE shared by N active
   apps (rate and burst RATE/N), its rate kept in step with N. A new one
   starts empty: an app's share fills over time, never at its arrival."
  [state app rate n]
  (let [share (max 1 (quot rate (max 1 n)))
        id (:id app)
        bk (get @(:app-shares state) id)]
    (if bk
      (do (when (not= share (:rate @bk)) (c/set-rate! bk share share)) bk)
      (let [bk (doto (c/bucket share share (:now state)) c/drain!)]
        (swap! (:app-shares state) assoc id bk)
        bk))))

(defn node-admit!
  "Admits one frame of APP against the node total, shared fairly among
   the apps sending: within its share (the total over the active apps) a
   frame is admitted while the total is above minus its burst, and spends
   it (its debt bounded so); beyond its share only while the total has
   tokens left, that is while other apps leave their shares unused. False
   when refused."
  [state app]
  (let [node (node-bucket state)
        share (share-bucket state app (:rate @node) (active-apps state (:id app)))]
    (cond
      (and (> (c/level node) (- (:burst @node))) (c/take! share 1)) (do (c/reserve! node 1) true)
      :else (c/take! node 1))))

(defn charge-deliveries!
  "Charges APP's buckets on the node (its own, its fair share and the
   node total) for N frames sent with no inbound frame paying for them
   (a fan-out's further receivers, the peer-left of a closed socket),
   unconditionally but each no lower than minus its burst: the app's next
   frames are refused until they refill."
  [state app n]
  (when (pos? n)
    (c/reserve-bounded! (app-bucket state app) n)
    (c/reserve-bounded! (node-bucket state) n)
    (when-let [share (get @(:app-shares state) (:id app))] (c/reserve-bounded! share n))))

(defn sweep-buckets!
  "Drops the buckets of the apps of STATE without a connection whose
   buckets have refilled (keeping them would change nothing)."
  [state]
  (let [conns @(:app-conns state)
        full? (fn [bk] (>= (c/level bk) (:burst @bk)))]
    (doseq [[id {:keys [bucket]}] @(:app-buckets state)
            :when (and (not (contains? conns id)) (full? bucket)
                       (if-let [share (get @(:app-shares state) id)] (full? share) true))]
      (swap! (:app-buckets state) dissoc id)
      (swap! (:app-shares state) dissoc id))
    (doseq [[id share] @(:app-shares state)
            :when (and (not (contains? conns id)) (not (contains? @(:app-buckets state) id)) (full? share))]
      (swap! (:app-shares state) dissoc id))))

(defn charge-fanout!
  "Charges APP for a frame relayed to N receivers: the inbound frame paid
   for one (`charge-deliveries!` for the others)."
  [state app n]
  (charge-deliveries! state app (dec n)))

(def +max-pause-ms+ "The longest a refused connection's reading is paused." 1000)

(defn throttle!
  "Pauses reading CONN (when it can: `:pause-for!`) after `admit!`
   answered RESULT for a frame of APP with BUDGETS, until the bucket that
   refused can take a frame again (at least 5 ms, at most
   `+max-pause-ms+`): a sender over its budget is held back by TCP
   instead of having every further frame read and refused."
  [state app budgets conn result]
  (when-let [pause (:pause-for! conn)]
    (let [wait (case result
                 (:refused-first :refused) (max (c/wait-ms (:msg budgets) 1) (c/wait-ms (:bytes budgets) (or (:min-charge budgets) 1)))
                 (:app-refused-first :app-refused)
                 (max (c/wait-ms (app-bucket state app) 1)
                      (if-let [share (get @(:app-shares state) (:id app))] (c/wait-ms share 1) 0))
                 0)]
      (pause (-> wait js/Math.ceil (max 5) (min +max-pause-ms+))))))

(defn admit!
  "Charges one inbound frame of BYTE-COUNT bytes of APP: first the
   connection's BUDGETS, then the app's bucket (`app-bucket`) and the
   node total (`node-admit!`). :ok (both runs of refusals reset);
   per-connection refusals :refused-first (the first of a run, worth an
   error frame), :refused (dropped) or :close (the run reached the
   budgets' :max-refused); app or node refusals :app-refused-first or
   :app-refused, which only throttle: they never count toward the close,
   and the connection's buckets are given back what the frame took."
  [state app budgets byte-count]
  (let [refused (:refused budgets)
        app-refused (:app-refused budgets)]
    (if-not (within-budget? budgets byte-count)
      (let [n (swap! refused inc)]
        (cond (>= n (:max-refused budgets)) :close
              (= n 1) :refused-first
              :else :refused))
      (if (and (c/take! (app-bucket state app) 1)
               (or (node-admit! state app)
                   (do (c/refund! (app-bucket state app) 1) false)))
        (do (reset! refused 0) (reset! app-refused 0) :ok)
        (do (refund-budget! budgets byte-count)
            (if (= 1 (swap! app-refused inc)) :app-refused-first :app-refused))))))

;; ---------------------------------------------------------------------------
;; Frames
;; ---------------------------------------------------------------------------

(defn frame
  "The JSON text of ENTRIES ([key raw-json-text] pairs, nil values
   skipped), with HTML-significant characters escaped."
  [entries]
  (b/go-escape (raw/render-object entries)))

(defn- q [s] (raw/quote-string s))

(defn error-frame "The error frame of CODE." [code] (frame [["t" (q "error")] ["code" (q code)]]))

(defn decode-message
  "The client frame TEXT as {:t :room :peer :to :token :payload (raw JSON text or
   nil)}, or nil when it is not a JSON object with string fields (null
   counting as empty)."
  [text]
  (let [v (b/json-parse-safe text)]
    (cond
      (nil? v) {:t "" :room "" :peer "" :to "" :token "" :payload nil}
      (not (map? v)) nil
      :else
      (let [s (fn [k] (let [x (get v k)] (cond (nil? x) "" (string? x) x :else ::bad)))
            m {:t (s "t") :room (s "room") :peer (s "peer") :to (s "to") :token (s "token")}]
        (when-not (some #{::bad} (vals m))
          (assoc m :payload (when (contains? v "payload") (raw/field (raw/object-fields text) "payload"))))))))

;; ---------------------------------------------------------------------------
;; Clients
;; ---------------------------------------------------------------------------

(defn- send! [client text] ((:send! (:conn @client)) text))

(defn new-client
  "A /ws client of APP on the connection CONN holding the slot IP-KEY,
   with BUDGETS."
  [app conn ip-key budgets]
  (atom {:app app :conn conn :ip-key ip-key :budgets budgets :room nil :peer nil}))

(defn handle-join
  "A join of CLIENT to ROOM as PEER: ids validated, one join per
   connection, the room created against the app's pool (too-many-rooms)
   or joined under the per-room cap (room-full). Replacing an existing
   live peer id requires the matching client reconnect TOKEN; otherwise
   it is refused with peer-id-taken."
  [state client {:keys [room peer token]}]
  (cond
    (not (and (re-matches room-re room) (re-matches peer-re peer))) (send! client (error-frame "bad-message"))
    (some? (:room @client)) (send! client (error-frame "bad-message"))
    :else
    (let [app (:app @client)
          room-key (str (:id app) "/" room)
          existing (get @(:rooms state) room-key)]
      (if (and (nil? existing) (not (try-acquire! state app)))
        (send! client (error-frame "too-many-rooms"))
        (let [members (or existing {})
              old (get members peer)
              old-conn (some-> old deref :conn)
              old-live? (and old (not (if-let [f (:closed? old-conn)] (boolean (f)) (boolean (some-> (:closed old-conn) deref)))))
              token-ok? (and old (not (str/blank? (:token @old))) (= (:token @old) token))]
          (cond
            (and old-live? (not token-ok?))
            (send! client (error-frame "peer-id-taken"))

            (and (nil? old) (>= (count members) (apps/max-room-peers app)))
            (do (when (nil? existing) (release! state (:id app)))
                (send! client (error-frame "room-full")))

            :else
            (let [others (dissoc members peer)]
              (swap! (:rooms state) assoc room-key (assoc others peer client))
              (swap! client assoc :room room-key :peer peer :token (or token ""))
              (when old ((:close! (:conn @old))))
              (send! client (frame [["t" (q "peers")] ["peers" (.stringify js/JSON (clj->js (vec (keys others))))]]))
              (charge-fanout! state app (inc (count others)))
              (doseq [[_ o] others] (send! o (frame [["t" (q "peer-joined")] ["peer" (q peer)]]))))))))))

(defn handle-signal
  "Forwards PAYLOAD (raw JSON) from CLIENT to peer TO of its room as a
   signal frame stamped with the sender; a peer that left is dropped
   silently."
  [state client {:keys [to payload]}]
  (let [{:keys [room peer]} @client]
    (cond
      (nil? room) (send! client (error-frame "not-joined"))
      (or (not (re-matches peer-re to)) (str/blank? payload)) (send! client (error-frame "bad-message"))
      :else
      (when-let [target (get-in @(:rooms state) [room to])]
        (send! target (frame [["t" (q "signal")] ["from" (q peer)] ["payload" payload]]))))))

(defn teardown!
  "Removes CLIENT from its room (the others told peer-left; an emptied
   room pruned and its unit returned) and releases its connection slot.
   Idempotent."
  [state client]
  (let [{:keys [room peer ip-key app torn?]} @client]
    (when-not torn?
      (swap! client assoc :torn? true :room nil :peer nil)
      ((:close! (:conn @client)))
      (drop-ip! state ip-key)
      (when room
        (let [members (get @(:rooms state) room)]
          (when (identical? client (get members peer))
            (let [left (dissoc members peer)]
              (if (empty? left)
                (do (swap! (:rooms state) dissoc room) (release! state (:id app)))
                (swap! (:rooms state) assoc room left))
              (charge-deliveries! state app (count left))
              (doseq [[_ o] left] (send! o (frame [["t" (q "peer-left")] ["peer" (q peer)]]))))))))))

(defn on-frame!
  "Processes one inbound frame (its text, and its byte count) of CLIENT:
   the budgets (`admit!`: the first frame of a run the connection's
   budget refuses answers rate-limited, the next are dropped, a long run
   closes the connection; the first of a run the app's or the node's
   budget refuses answers app-rate-limited, the next are dropped),
   the decode (bad-message), then join, signal, leave (the connection
   closes, the room told peer-left), ping (pong) or bad-message."
  [state client text byte-count]
  (case (let [{:keys [app budgets conn]} @client
              r (admit! state app budgets byte-count)]
          (when-not (#{:ok :close} r) (throttle! state app budgets conn r))
          r)
    :refused-first (send! client (error-frame "rate-limited"))
    :refused nil
    :app-refused-first (send! client (error-frame "app-rate-limited"))
    :app-refused nil
    :close ((:close! (:conn @client)))
    (let [m (decode-message text)]
      (if (nil? m)
        (send! client (error-frame "bad-message"))
        (case (:t m)
          "join" (handle-join state client m)
          "signal" (handle-signal state client m)
          "leave" (teardown! state client)
          "ping" (send! client (frame [["t" (q "pong")]]))
          (send! client (error-frame "bad-message")))))))

;; ---------------------------------------------------------------------------
;; Stats
;; ---------------------------------------------------------------------------

(defn stats
  "{:rooms n :peers n} of STATE's /ws rooms."
  [state]
  (let [rooms @(:rooms state)]
    {:rooms (count rooms) :peers (reduce + 0 (map count (vals rooms)))}))

(defn stats-by-app
  "{app-id {:rooms n :peers n}} of STATE's /ws rooms."
  [state]
  (reduce (fn [m [k members]]
            (let [app-id (first (str/split k #"/" 2))]
              (-> m (update-in [app-id :rooms] (fnil inc 0)) (update-in [app-id :peers] (fnil + 0) (count members)))))
          {}
          @(:rooms state)))
