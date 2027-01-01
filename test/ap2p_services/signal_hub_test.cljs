(ns ap2p-services.signal-hub-test
  "The signal config's effective limits and the /ws room fan-out, driven
  with fake connections."
  (:require [cljs.test :refer [deftest is testing]]
            [ap2p-services.common :as c]
            [ap2p-services.fixtures :as fx]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-hub :as hub]))

(def room-a (apply str (repeat 43 "A")))
(def room-b (apply str (repeat 43 "B")))
(defn peer [c] (apply str (repeat 32 c)))

(defn config
  ([] (config {}))
  ([{:keys [limits node]}]
   {"turn" {"secret" "s" "ttl" 3600 "urls" ["turn:x"]}
    "limits" (or node {})
    "apps" {"app-1" {"hosts" ["one.example.com" "*.wild.example.com"] "origins" [] "limits" (or limits {})}
            "app-2" {"hosts" ["two.example.com"] "origins" ["https://ok.example"]}
            "gone" nil}}))

(defn setup
  ([] (setup {}))
  ([opts]
   (let [clk (fx/clock)
         reg (fx/registry-of apps/parse (config opts))
         state (hub/make-state reg {:now-ms (:now clk) :log (fn [& _])})]
     {:state state :clk clk})))

(defn connect
  "A /ws client of the app on HOST with a fake connection."
  [state host]
  (let [app (hub/app-by-host state host)
        conn (fx/fake-conn)
        ip-key (hub/acquire-ip! state app "10.0.0.1")]
    {:conn conn :client (hub/new-client app conn ip-key (hub/budgets app (hub/node-limits state) (:now state)))}))

(defn send! [state {:keys [client]} v]
  (let [t (if (string? v) v (fx/json v))] (hub/on-frame! state client t (count t))))

(deftest node-limits-defaults-and-overrides
  (is (= 100000 (apps/node-messages-per-sec {})) "an unset node caps at the platform's per-app ceiling")
  (is (= 100000 (apps/node-message-burst {})))
  (is (= 65536 (apps/node-max-frame-bytes {})))
  (is (= 100 (apps/node-messages-per-sec {:messages-per-sec 100})))
  (is (= 200 (apps/node-message-burst {:messages-per-sec 100})) "a rate without a burst keeps the 2x ratio")
  (is (= 150 (apps/node-message-burst {:messages-per-sec 100 :message-burst 150}))))

(deftest app-message-limits-are-capped-by-the-node
  (let [node {:messages-per-sec 50 :message-burst 80}]
    (is (= 50 (apps/messages-per-sec {:limits {:messages-per-sec 500}} node)) "an override never exceeds the node")
    (is (= 20 (apps/messages-per-sec {:limits {:messages-per-sec 20}} node)))
    (is (= 50 (apps/messages-per-sec {:limits {}} node)) "the 6000 default, capped by the node")
    (is (= 80 (apps/message-burst {:limits {}} node)) "the 12000 default, capped by the node")
    (is (= 40 (apps/message-burst {:limits {:messages-per-sec 20}} node)) "2x the app's rate")
    (is (= 80 (apps/message-burst {:limits {:messages-per-sec 45}} node)) "2x capped by the node burst")
    (is (= 70 (apps/message-burst {:limits {:message-burst 70}} node)))
    (is (= [6000 12000] [(apps/messages-per-sec {:limits {}} {}) (apps/message-burst {:limits {}} {})]) "no setting anywhere: the defaults")
    (is (= [20000 40000] [(apps/messages-per-sec {:limits {:messages-per-sec 20000}} {}) (apps/message-burst {:limits {:messages-per-sec 20000}} {})])
        "unset node: the app's own rate, above the default, is the limit")
    (is (= [100000 100000] [(apps/messages-per-sec {:limits {:messages-per-sec 200000}} {}) (apps/message-burst {:limits {:messages-per-sec 200000}} {})])
        "unset node: the built-in cap holds")
    (is (= [6000 12000] (let [n {:messages-per-sec 6000}] [(apps/messages-per-sec {:limits {:messages-per-sec 20000}} n) (apps/message-burst {:limits {:messages-per-sec 20000}} n)]))
        "a node rate without a burst caps the burst at twice the rate")
    (is (= (* 4 1048576) (apps/byte-burst {:limits {}} 65536)))
    (is (= 65536 (apps/byte-burst {:limits {:max-bytes-per-sec 100}} 65536)) "floored at one frame")))

(deftest a-node-rate-is-the-rate-of-apps-without-their-own
  (let [rate (fn [app node] [(apps/messages-per-sec {:limits app} node) (apps/message-burst {:limits app} node)])]
    (is (= [150000 300000] (rate {} {:messages-per-sec 150000})) "a node rate above the customer ceiling: apps without their own run at it")
    (is (= [20000 40000] (rate {:messages-per-sec 20000} {:messages-per-sec 150000})) "an app's own rate under it")
    (is (= [30 60] (rate {} {:messages-per-sec 30 :message-burst 60})) "a node set low: apps without their own get it")
    (is (= [6000 7000] (rate {} {:message-burst 7000})) "a node burst alone: the default rate, the node's burst")
    (is (= [20000 7000] (rate {:messages-per-sec 20000} {:message-burst 7000})) "twice the app's rate, capped by the node burst")
    (is (= [100000 100000] (rate {:messages-per-sec 100000 :message-burst 100000} {:messages-per-sec 150000})))
    (is (= [6000 12000] (rate {:messages-per-sec 6000 :message-burst 12000} {:messages-per-sec 100000 :message-burst 100000}))
        "the control plane's explicit values: the app's own, under the node's caps")))

(deftest node-protections-default-and-override
  (is (= 36000 (apps/node-total-messages-per-sec {})))
  (is (= 1048576 (apps/max-bytes-per-sec {:limits {}})))
  (is (= [30000 10000 50 100 32 64 128]
         ((juxt apps/app-messages-per-sec apps/max-conns-per-app apps/upgrades-per-ip-per-sec apps/max-refused-frames
                apps/min-frame-charge-bytes apps/peerjs-queue-messages apps/peerjs-queues-per-app) {})))
  (let [node (:limits (apps/parse (fx/json (config {:node {"app_messages_per_sec" 7 "max_conns_per_app" 8 "upgrades_per_ip_per_sec" 9
                                                           "max_refused_frames" 10 "min_frame_charge_bytes" 11
                                                           "peerjs_queue_messages" 12 "peerjs_queues_per_app" 13}}))))]
    (is (= [7 8 9 10 11 12 13]
           ((juxt apps/app-messages-per-sec apps/max-conns-per-app apps/upgrades-per-ip-per-sec apps/max-refused-frames
                  apps/min-frame-charge-bytes apps/peerjs-queue-messages apps/peerjs-queues-per-app) node)))))

(deftest a-run-of-refused-frames-answers-once-then-closes
  (let [{:keys [state clk]} (setup {:limits {"messages_per_sec" 1 "message_burst" 1} :node {"max_refused_frames" 5}})
        a (connect state "one.example.com")]
    (send! state a {"t" "ping"})
    (dotimes [_ 3] (send! state a {"t" "ping"}))
    (is (= [{"t" "pong"} {"t" "error" "code" "rate-limited"}] (fx/frames (:conn a))) "one error frame for the run, the rest dropped")
    ((:advance! clk) 1000)
    (send! state a {"t" "ping"})
    (is (= {"t" "pong"} (fx/last-frame (:conn a))) "an admitted frame ends the run")
    (dotimes [_ 4] (send! state a {"t" "ping"}))
    (is (nil? @(:closed (:conn a))))
    (send! state a {"t" "ping"})
    (is (= :abrupt @(:closed (:conn a))) "the fifth refusal in a row closes the connection")))

(deftest one-app-shares-a-message-budget-across-its-connections
  (let [{:keys [state clk]} (setup {:node {"app_messages_per_sec" 2}})
        a (connect state "one.example.com")
        b (connect state "one.example.com")
        other (connect state "two.example.com")]
    (dotimes [_ 3] (send! state a {"t" "ping"}))
    (send! state b {"t" "ping"})
    (is (= 4 (count (filter #{{"t" "pong"}} (concat (fx/frames (:conn a)) (fx/frames (:conn b)))))) "a burst of twice the rate")
    (send! state b {"t" "ping"})
    (is (= {"t" "error" "code" "app-rate-limited"} (fx/last-frame (:conn b))) "the app's budget is spent, whichever connection sends")
    (dotimes [_ 4] (send! state other {"t" "ping"}))
    (is (= 4 (count (fx/frames (:conn other)))) "another app's budget is its own")
    ((:advance! clk) 1000)
    (send! state b {"t" "ping"})
    (is (= {"t" "pong"} (fx/last-frame (:conn b))) "refilled at the node's rate")))

(deftest app-refusals-throttle-without-closing-or-charging-the-connection
  (let [{:keys [state clk]} (setup {:limits {"messages_per_sec" 1 "message_burst" 3} :node {"app_messages_per_sec" 1 "max_refused_frames" 3}})
        a (connect state "one.example.com")
        msg (:msg (:budgets @(:client a)))]
    (dotimes [_ 2] (send! state a {"t" "ping"}))
    (dotimes [_ 10] (send! state a {"t" "ping"}))
    (is (= [{"t" "pong"} {"t" "pong"} {"t" "error" "code" "app-rate-limited"}] (fx/frames (:conn a))) "one app-rate-limited frame for the run")
    (is (nil? @(:closed (:conn a))) "ten app refusals in a row do not close")
    (is (= 1 (js/Math.round (:tokens @msg))) "the connection's bucket was given back what the refused frames took")
    ((:advance! clk) 1000)
    (send! state a {"t" "ping"})
    (is (= {"t" "pong"} (fx/last-frame (:conn a))))))

(deftest the-node-total-is-shared-fairly-among-busy-apps
  (let [{:keys [state clk]} (setup {:node {"node_messages_per_sec" 100}})
        a (connect state "one.example.com")
        b (connect state "two.example.com")
        pongs (fn [c] (count (filter #{{"t" "pong"}} (fx/frames (:conn c)))))
        round (fn [] (fx/clear! (:conn a)) (fx/clear! (:conn b))
                (dotimes [_ 100] (send! state a {"t" "ping"}))
                (dotimes [_ 100] (send! state b {"t" "ping"}))
                [(pongs a) (pongs b)])]
    (round)
    (let [rounds (vec (repeatedly 6 (fn [] ((:advance! clk) 500) (round))))]
      (is (= [25 25] (peek rounds)) "two busy apps: half of the node's 50 per half second each, whoever sends first")
      (is (every? (fn [[x y]] (>= y 25)) (rest rounds)) "the app that sends second never drops below its share"))))

(deftest an-idle-node-lets-one-app-reach-its-own-budget
  (let [{:keys [state clk]} (setup {:node {"node_messages_per_sec" 1000 "app_messages_per_sec" 60}})
        a (connect state "one.example.com")
        pongs #(count (filter #{{"t" "pong"}} (fx/frames (:conn a))))]
    (dotimes [_ 300] (send! state a {"t" "ping"}))
    (is (= 120 (pongs)) "the app's own burst, not the node's, is the bound")
    ((:advance! clk) 1000)
    (fx/clear! (:conn a))
    (dotimes [_ 300] (send! state a {"t" "ping"}))
    (is (= 60 (pongs)) "then the app's own rate")))

(deftest joins-and-leaves-spend-the-app-budget-per-receiver
  (let [{:keys [state]} (setup {:node {"app_messages_per_sec" 100}})
        app (hub/app-by-host state "one.example.com")
        [x y z] (repeatedly 3 #(connect state "one.example.com"))]
    (doseq [[c p] [[x "a"] [y "b"] [z "c"]]] (send! state c {"t" "join" "room" room-a "peer" (peer p)}))
    (is (= 194 (js/Math.round (:tokens @(hub/app-bucket state app)))) "three joins and their peer-joined to 0, 1 and 2 others")
    (hub/teardown! state (:client z))
    (is (= 192 (js/Math.round (:tokens @(hub/app-bucket state app)))) "a close tells the two left, and the app pays")))

(deftest new-apps-cannot-overdraw-the-node-total
  (let [{:keys [state clk]} (setup)
        admitted (atom {})
        try! (fn [id]
               (let [app {:id id} ab (hub/app-bucket state app)]
                 (when (and (c/take! ab 1) (or (hub/node-admit! state app) (do (c/refund! ab 1) false)))
                   (swap! admitted update id (fnil inc 0)))))
        attackers (map #(str "a" %) (range 10))
        node #(:bucket @(:node-bucket state))]
    (dotimes [_ 1000] ((:advance! clk) 1) (dotimes [_ 60] (try! "H")))
    (reset! admitted {})
    (dotimes [_ 200] ((:advance! clk) 1) (dotimes [_ 100] (try! "H") (doseq [a attackers] (try! a))))
    (is (<= (reduce + (vals @admitted)) (+ (* 36000 0.2) 36000))
        "ten apps arriving in one millisecond and flooding: within the node total for 200 ms plus one burst")
    (is (>= (c/level (node)) -36000) "the node's debt stays within its burst")
    (reset! admitted {})
    (dotimes [_ 2000] ((:advance! clk) 1) (dotimes [_ 30] (try! "H") (doseq [a attackers] (try! a))))
    (is (<= (reduce + (vals @admitted)) (+ (* 36000 2) 36000)) "and over the next two seconds")
    (is (>= (get @admitted "H") (* 0.9 (/ (* 36000 2) 11))) "the app that was there keeps about its share")))

(deftest an-app-reconnecting-keeps-its-spent-buckets
  (let [{:keys [state clk]} (setup {:node {"app_messages_per_sec" 10}})
        app (hub/app-by-host state "one.example.com")
        k (hub/acquire-ip! state app "10.0.0.1")]
    (dotimes [_ 20] (c/take! (hub/app-bucket state app) 1))
    (hub/drop-ip! state k)
    (hub/acquire-ip! state app "10.0.0.1")
    (is (< (c/level (hub/app-bucket state app)) 1) "a reconnect finds the bucket as it was left")
    (hub/drop-ip! state (str (:id app) "/10.0.0.1"))
    (hub/sweep-buckets! state)
    (is (contains? @(:app-buckets state) (:id app)) "kept while not refilled")
    ((:advance! clk) 2000)
    (hub/sweep-buckets! state)
    (is (not (contains? @(:app-buckets state) (:id app))) "dropped once refilled")))

(deftest a-close-charges-an-app-at-most-one-burst-into-debt
  (let [{:keys [state]} (setup {:node {"app_messages_per_sec" 10}})
        app (hub/app-by-host state "one.example.com")]
    (hub/charge-deliveries! state app 1000000)
    (is (= -20 (c/level (hub/app-bucket state app))))
    (is (= (- apps/+default-node-total-messages-per-sec+) (c/level (:bucket @(:node-bucket state)))))))

(deftest connection-slots-count-an-ipv6-subscriber-by-its-64
  (let [{:keys [state]} (setup {:limits {"max_conns_per_ip" 2}})
        app (hub/app-by-host state "one.example.com")]
    (is (some? (hub/acquire-ip! state app "2001:db8:1:2::1")))
    (is (some? (hub/acquire-ip! state app "2001:db8:1:2::ffff")))
    (is (nil? (hub/acquire-ip! state app "2001:db8:1:2:aaaa::3")) "a third address of the same /64 is over the cap")
    (is (some? (hub/acquire-ip! state app "2001:db8:1:3::1")) "another /64 is not")
    (hub/drop-ip! state (str (:id app) "/2001:db8:1:2::/64"))
    (is (some? (hub/acquire-ip! state app "2001:db8:1:2::9")))))

(deftest an-app-has-a-connection-cap-on-the-node
  (let [{:keys [state]} (setup {:node {"max_conns_per_app" 2}})
        app (hub/app-by-host state "one.example.com")
        k1 (hub/acquire-ip! state app "10.0.0.1")
        k2 (hub/acquire-ip! state app "10.0.0.2")]
    (is (and k1 k2))
    (is (nil? (hub/acquire-ip! state app "10.0.0.3")) "a third address of the app is refused")
    (is (some? (hub/acquire-ip! state (hub/app-by-host state "two.example.com") "10.0.0.3")) "another app is not")
    (hub/app-bucket state app)
    (hub/drop-ip! state k1)
    (is (some? (hub/acquire-ip! state app "10.0.0.3")) "a released slot is free again")
    (hub/drop-ip! state k2)
    (is (contains? @(:app-buckets state) (:id app)) "the shared bucket stays while a connection does")))

(deftest an-empty-frame-costs-the-minimum-charge
  (let [{:keys [state]} (setup {:limits {"max_bytes_per_sec" 1} :node {"min_frame_charge_bytes" 40000}})
        a (connect state "one.example.com")]
    (send! state a "{}")
    (send! state a "{}")
    (is (= [{"t" "error" "code" "bad-message"} {"t" "error" "code" "rate-limited"}] (fx/frames (:conn a)))
        "two bytes charged as 40000 against a 65536 burst: the second frame is refused")))

(deftest config-parses-every-field-and-skips-null-apps
  (let [cfg (apps/parse (fx/json (assoc-in (config {:limits {"max_rooms" 3}}) ["apps" "app-1" "mailbox"] {"open_mint" true "max_mb" 9})))]
    (is (= #{"app-1" "app-2"} (set (keys (:apps cfg)))))
    (is (= 3 (get-in cfg [:apps "app-1" :limits :max-rooms])))
    (is (= {:ttl-hours 0 :max-mb 9 :max-message-kb 0 :mint-ip-per-min 0 :mint-app-per-min 0 :open-mint true} (get-in cfg [:apps "app-1" :mailbox])))
    (is (= "s" (get-in cfg [:turn :secret])))))

(deftest join-and-signal-forwarding
  (let [{:keys [state]} (setup)
        a (connect state "one.example.com")
        b (connect state "one.example.com")]
    (send! state a {"t" "join" "room" room-a "peer" (peer "a")})
    (is (= {"t" "peers" "peers" []} (fx/last-frame (:conn a))))
    (send! state b {"t" "join" "room" room-a "peer" (peer "b")})
    (is (= {"t" "peers" "peers" [(peer "a")]} (fx/last-frame (:conn b))))
    (is (= {"t" "peer-joined" "peer" (peer "b")} (fx/last-frame (:conn a))))
    (send! state b (str "{\"t\":\"signal\",\"to\":\"" (peer "a") "\",\"from\":\"" (peer "c") "\",\"payload\":{\"sdp\":\"x\",\"n\":12345678901234567890}}"))
    (is (= (str "{\"t\":\"signal\",\"from\":\"" (peer "b") "\",\"payload\":{\"sdp\":\"x\",\"n\":12345678901234567890}}") (peek @(:sent (:conn a))))
        "from is stamped by the relay; the payload is relayed verbatim")
    (send! state a {"t" "ping"})
    (is (= {"t" "pong"} (fx/last-frame (:conn a))))
    (send! state a {"t" "leave"})
    (is (= :abrupt @(:closed (:conn a))))
    (is (= {"t" "peer-left" "peer" (peer "a")} (fx/last-frame (:conn b))))
    (is (= {:rooms 1 :peers 1} (hub/stats state)))
    (hub/teardown! state (:client b))
    (is (= {:rooms 0 :peers 0} (hub/stats state)))
    (is (= {} @(:ledger state)) "the emptied room returned its unit")
    (is (= {} @(:per-ip state)))))

(deftest rooms-are-isolated-per-app
  (let [{:keys [state]} (setup)
        a (connect state "one.example.com")
        b (connect state "two.example.com")]
    (send! state a {"t" "join" "room" room-a "peer" (peer "a")})
    (send! state b {"t" "join" "room" room-a "peer" (peer "b")})
    (is (= {"t" "peers" "peers" []} (fx/last-frame (:conn b))) "the same room id in another app is another room")
    (is (= {"app-1" {:rooms 1 :peers 1} "app-2" {:rooms 1 :peers 1}} (hub/stats-by-app state)))))

(deftest wildcard-host-routes-to-the-app
  (let [{:keys [state]} (setup)]
    (is (= "app-1" (:id (hub/app-by-host state "deep.wild.example.com"))))
    (is (nil? (hub/app-by-host state "unknown.example.com")))))

(deftest validation-errors-and-room-full
  (let [{:keys [state]} (setup {:limits {"max_room_peers" 2}})
        [a b c] (repeatedly 3 #(connect state "one.example.com"))]
    (doseq [bad [{"t" "join" "room" "short" "peer" (peer "a")}
                 {"t" "join" "room" room-a "peer" "XYZ"}
                 {"t" "nope"}
                 {"t" 5}
                 "[1,2]"
                 "not json"]]
      (fx/clear! (:conn a))
      (send! state a bad)
      (is (= {"t" "error" "code" "bad-message"} (fx/last-frame (:conn a))) (pr-str bad)))
    (send! state a {"t" "signal" "to" (peer "b") "payload" 1})
    (is (= {"t" "error" "code" "not-joined"} (fx/last-frame (:conn a))))
    (send! state a {"t" "join" "room" room-a "peer" (peer "a")})
    (send! state a {"t" "join" "room" room-b "peer" (peer "a")})
    (is (= {"t" "error" "code" "bad-message"} (fx/last-frame (:conn a))) "one join per connection")
    (send! state a {"t" "signal" "to" (peer "b")})
    (is (= {"t" "error" "code" "bad-message"} (fx/last-frame (:conn a))) "a signal needs a payload")
    (fx/clear! (:conn a))
    (send! state a {"t" "signal" "to" (peer "f") "payload" 1})
    (is (empty? @(:sent (:conn a))) "a signal to an absent peer is dropped silently")
    (send! state b {"t" "join" "room" room-a "peer" (peer "b")})
    (send! state c {"t" "join" "room" room-a "peer" (peer "c")})
    (is (= {"t" "error" "code" "room-full"} (fx/last-frame (:conn c))))))

(deftest per-app-room-limit
  (let [{:keys [state]} (setup {:limits {"max_rooms" 1}})
        a (connect state "one.example.com")
        b (connect state "one.example.com")]
    (send! state a {"t" "join" "room" room-a "peer" (peer "a")})
    (send! state b {"t" "join" "room" room-b "peer" (peer "b")})
    (is (= {"t" "error" "code" "too-many-rooms"} (fx/last-frame (:conn b))))
    (hub/teardown! state (:client a))
    (fx/clear! (:conn b))
    (send! state b {"t" "join" "room" room-b "peer" (peer "b")})
    (is (= {"t" "peers" "peers" []} (fx/last-frame (:conn b))) "the unit came back with the emptied room")))

(deftest per-connection-message-rate-limit
  (let [{:keys [state clk]} (setup {:limits {"messages_per_sec" 2 "message_burst" 3}})
        a (connect state "one.example.com")]
    (dotimes [_ 3] (send! state a {"t" "ping"}))
    (is (= 3 (count (filter #(= {"t" "pong"} %) (fx/frames (:conn a))))))
    (send! state a {"t" "ping"})
    (is (= {"t" "error" "code" "rate-limited"} (fx/last-frame (:conn a))))
    ((:advance! clk) 500)
    (send! state a {"t" "ping"})
    (is (= {"t" "pong"} (fx/last-frame (:conn a))) "refilled at the app's rate")))

(deftest byte-budget-limits-large-frames
  (let [{:keys [state]} (setup {:limits {"max_bytes_per_sec" 1000}})
        a (connect state "one.example.com")
        big (fx/json {"t" "ping" "pad" (apply str (repeat 30000 "x"))})]
    (dotimes [_ 3] (send! state a big))
    (is (= {"t" "pong"} (first (fx/frames (:conn a)))) "the burst is floored at one frame")
    (is (= {"t" "error" "code" "rate-limited"} (fx/last-frame (:conn a))))))

(deftest duplicate-peer-replaces-the-old-connection
  (let [{:keys [state]} (setup)
        a1 (connect state "one.example.com")
        a2 (connect state "one.example.com")
        a3 (connect state "one.example.com")
        b (connect state "one.example.com")]
    (send! state a1 {"t" "join" "room" room-a "peer" (peer "a") "token" "tok-a"})
    (send! state b {"t" "join" "room" room-a "peer" (peer "b")})
    ;; Without matching token, live peer-id cannot be hijacked
    (send! state a3 {"t" "join" "room" room-a "peer" (peer "a") "token" "wrong"})
    (is (= {"t" "error" "code" "peer-id-taken"} (fx/last-frame (:conn a3))))
    (is (nil? @(:closed (:conn a1))))
    ;; With matching token, reconnect replaces and closes the old connection
    (send! state a2 {"t" "join" "room" room-a "peer" (peer "a") "token" "tok-a"})
    (is (= :abrupt @(:closed (:conn a1))))
    (is (= {"t" "peers" "peers" [(peer "b")]} (fx/last-frame (:conn a2))))
    (fx/clear! (:conn b))
    (hub/teardown! state (:client a1))
    (is (empty? @(:sent (:conn b))) "the replaced socket's teardown is silent")
    (send! state b {"t" "signal" "to" (peer "a") "payload" "hi"})
    (is (= {"t" "signal" "from" (peer "b") "payload" "hi"} (fx/last-frame (:conn a2))))))

(deftest per-ip-slots-are-capped-per-app
  (let [{:keys [state]} (setup {:limits {"max_conns_per_ip" 2}})
        app (hub/app-by-host state "one.example.com")]
    (is (some? (hub/acquire-ip! state app "1.1.1.1")))
    (is (some? (hub/acquire-ip! state app "1.1.1.1")))
    (is (nil? (hub/acquire-ip! state app "1.1.1.1")))
    (is (some? (hub/acquire-ip! state (hub/app-by-host state "two.example.com") "1.1.1.1")) "another app has its own slots")
    (hub/drop-ip! state "app-1/1.1.1.1")
    (is (some? (hub/acquire-ip! state app "1.1.1.1")))))
