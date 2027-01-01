(ns ap2p-services.signal-compat-test
  "The y-webrtc, WebTorrent tracker and PeerJS dialects with fake
  connections."
  (:require [cljs.test :refer [deftest is testing]]
            [ap2p-services.fixtures :as fx]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-compat :as compat]
            [ap2p-services.signal-hub :as hub]))

(defn setup [& [limits node]]
  (let [clk (fx/clock)
        reg (fx/registry-of apps/parse {"limits" (or node {})
                                        "apps" {"app-1" {"hosts" ["one.example.com"] "limits" (or limits {})}
                                                "app-2" {"hosts" ["two.example.com"]}}})]
    {:clk clk :state (hub/make-state reg {:now-ms (:now clk) :log (fn [& _])})}))

(defn cc [state host]
  (let [app (hub/app-by-host state host)
        conn (fx/fake-conn)]
    {:conn conn :cc (compat/new-conn app conn (str (:id app) "/1.1.1.1") nil)}))

;; ---------------------------------------------------------------------------
;; y-webrtc
;; ---------------------------------------------------------------------------

(deftest y-webrtc-publish-fans-out-to-every-subscriber-with-the-count
  (let [{:keys [state]} (setup)
        a (cc state "one.example.com") b (cc state "one.example.com")]
    (compat/yw-on-frame! state (:cc a) (fx/json {"type" "subscribe" "topics" ["room" 5 nil]}))
    (compat/yw-on-frame! state (:cc b) (fx/json {"type" "subscribe" "topics" ["room"]}))
    (compat/yw-on-frame! state (:cc a) "{\"type\":\"publish\",\"topic\":\"room\",\"data\":{\"n\":12345678901234567890},\"clients\":99}")
    (doseq [x [a b]]
      (is (= "{\"clients\":2,\"data\":{\"n\":12345678901234567890},\"topic\":\"room\",\"type\":\"publish\"}" (peek @(:sent (:conn x))))
          "the sender included, the count injected, the rest verbatim in key order"))
    (compat/yw-on-frame! state (:cc a) (fx/json {"type" "ping"}))
    (is (= {"type" "pong"} (fx/last-frame (:conn a))))
    (fx/clear! (:conn a))
    (doseq [ignored [(fx/json {"type" "publish" "topic" "nobody"}) (fx/json {"type" "unknown"}) "[1]" "nope" (fx/json {"type" 1})]]
      (compat/yw-on-frame! state (:cc a) ignored))
    (is (empty? @(:sent (:conn a))) "unknown and malformed frames are ignored")
    (is (= {:topics 1 :subscribers 2} (compat/yw-stats state)))))

(deftest y-webrtc-topics-are-per-app-and-cleaned-up
  (let [{:keys [state]} (setup {"max_rooms" 1 "max_room_peers" 1})
        a (cc state "one.example.com") b (cc state "two.example.com") c (cc state "one.example.com")]
    (compat/yw-on-frame! state (:cc a) (fx/json {"type" "subscribe" "topics" ["t" "u"]}))
    (compat/yw-on-frame! state (:cc b) (fx/json {"type" "subscribe" "topics" ["t"]}))
    (compat/yw-on-frame! state (:cc c) (fx/json {"type" "subscribe" "topics" ["t"]}))
    (is (= #{"app-1/t" "app-2/t"} (set (keys @(:yw-topics state)))) "u over the topic pool, c over the subscriber cap")
    (compat/yw-on-frame! state (:cc b) (fx/json {"type" "publish" "topic" "t"}))
    (is (empty? @(:sent (:conn a))) "apps never meet")
    (compat/yw-close! state (:cc a))
    (compat/yw-on-frame! state (:cc b) (fx/json {"type" "unsubscribe" "topics" ["t"]}))
    (is (= {} @(:yw-topics state)))
    (is (= {} @(:ledger state)) "every unit returned")))

;; ---------------------------------------------------------------------------
;; WebTorrent tracker
;; ---------------------------------------------------------------------------

(defn bin [c] (apply str (repeat 20 c)))
(def ih (str (js/String.fromCharCode 0xff) (apply str (repeat 19 "i"))))

(deftest tracker-announce-offer-answer
  (let [{:keys [state]} (setup)
        a (cc state "one.example.com") b (cc state "one.example.com")]
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "a") "numwant" 50 "offers" []}))
    (is (= {"action" "announce" "interval" 120 "info_hash" ih "complete" 0 "incomplete" 1} (fx/last-frame (:conn a))))
    (compat/wt-on-frame! state (:cc b) (str "{\"action\":\"announce\",\"info_hash\":" (fx/json ih) ",\"peer_id\":\"" (bin "b") "\",\"left\":0,"
                                            "\"offers\":[{\"offer\":{\"type\":\"offer\",\"sdp\":\"S\"},\"offer_id\":\"o1\"},{\"offer\":{\"sdp\":\"2\"},\"offer_id\":\"o2\"}]}"))
    (is (= {"action" "announce" "interval" 120 "info_hash" ih "complete" 1 "incomplete" 1} (fx/last-frame (:conn b))) "left 0 is a seeder")
    (is (= {"action" "announce" "info_hash" ih "offer" {"type" "offer" "sdp" "S"} "offer_id" "o1" "peer_id" (bin "b")} (fx/last-frame (:conn a)))
        "one offer per other peer; extras unused")
    (fx/clear! (:conn b))
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "a") "to_peer_id" (bin "b") "answer" {"sdp" "A"} "offer_id" "o1"}))
    (is (= {"action" "announce" "answer" {"sdp" "A"} "info_hash" ih "offer_id" "o1" "peer_id" (bin "a")} (fx/last-frame (:conn b))))
    (fx/clear! (:conn a))
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "a") "to_peer_id" (bin "z") "answer" {"sdp" "A"}}))
    (is (empty? @(:sent (:conn a))) "an answer to a gone peer is fully silent")))

(deftest tracker-swarms-are-per-app-and-capped
  (let [{:keys [state]} (setup {"max_rooms" 1 "max_room_peers" 1})
        a (cc state "one.example.com") b (cc state "two.example.com") c (cc state "one.example.com")]
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "a") "offers" []}))
    (compat/wt-on-frame! state (:cc b) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "b") "offers" [{"offer" 1 "offer_id" "x"}]}))
    (is (empty? (filter #(contains? % "offer") (fx/frames (:conn a)))) "apps never meet")
    (compat/wt-on-frame! state (:cc c) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "c")}))
    (is (= {"action" "announce" "failure reason" "swarm full" "info_hash" ih} (fx/last-frame (:conn c))))
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" (bin "j") "peer_id" (bin "a")}))
    (is (= {"action" "announce" "failure reason" "too many swarms" "info_hash" (bin "j")} (fx/last-frame (:conn a))))))

(deftest tracker-stopped-and-close-remove-peers
  (let [{:keys [state]} (setup)
        a (cc state "one.example.com") b (cc state "one.example.com")]
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "a")}))
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "x")}))
    (compat/wt-on-frame! state (:cc b) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "b")}))
    (is (= {:swarms 1 :peers 3} (compat/wt-stats state)))
    (compat/wt-on-frame! state (:cc b) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "b") "event" "stopped"}))
    (is (= {:swarms 1 :peers 2} (compat/wt-stats state)))
    (compat/wt-close! state (:cc a))
    (is (= {:swarms 0 :peers 0} (compat/wt-stats state)) "every id the socket announced leaves")
    (is (= {} @(:ledger state)))
    (compat/wt-on-frame! state (:cc b) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "b") "event" "stopped"}))
    (is (= {"action" "announce" "interval" 120 "info_hash" ih "complete" 0 "incomplete" 0} (fx/last-frame (:conn b))) "stopped on no swarm still answers")
    ;; Announced map must not grow on answer-only or invalid frames, and live peer_id cannot be hijacked
    (let [c (cc state "one.example.com")
          d (cc state "one.example.com")]
      (compat/wt-on-frame! state (:cc c) (fx/json {"action" "announce" "info_hash" (bin "q") "peer_id" (bin "q") "to_peer_id" (bin "z") "answer" {"sdp" "A"}}))
      (is (empty? (:announced @(:cc c))) "answer frame must not populate :announced")
      (compat/wt-on-frame! state (:cc c) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "c")}))
      (compat/wt-on-frame! state (:cc d) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "c")}))
      (is (= {"action" "announce" "failure reason" "peer_id in use" "info_hash" ih} (fx/last-frame (:conn d)))))))

(deftest tracker-scrape-and-errors
  (let [{:keys [state]} (setup)
        a (cc state "one.example.com")
        ih2 (bin "k")]
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "a") "left" 0}))
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "scrape" "info_hash" [ih ih2]}))
    (is (= {"action" "scrape" "files" {ih {"complete" 1 "downloaded" 1 "incomplete" 0} ih2 {"complete" 0 "downloaded" 0 "incomplete" 0}}
            "flags" {"min_request_interval" 600}}
           (fx/last-frame (:conn a))))
    (compat/wt-on-frame! state (:cc a) (fx/json {"action" "scrape"}))
    (is (= [ih] (keys (get (fx/last-frame (:conn a)) "files"))) "no info_hash: every swarm of the app")
    (doseq [[frame want] [["nope" {"failure reason" "invalid message"}]
                          [(fx/json {"action" "dance"}) {"failure reason" "invalid action in WS request: dance"}]
                          [(fx/json {"action" "announce" "info_hash" "short"}) {"failure reason" "invalid info_hash"}]
                          [(fx/json {"action" "announce" "info_hash" ih "peer_id" "x"}) {"action" "announce" "failure reason" "invalid peer_id" "info_hash" ih}]
                          [(fx/json {"action" "announce" "info_hash" ih "peer_id" (bin "a") "answer" 1}) {"action" "announce" "failure reason" "invalid `to_peer_id` (required with `answer`)" "info_hash" ih}]
                          [(fx/json {"action" "scrape" "info_hash" 5}) {"failure reason" "invalid info_hash"}]]]
      (compat/wt-on-frame! state (:cc a) frame)
      (is (= want (fx/last-frame (:conn a))) frame))
    (is (= (bin "a") (compat/hex->bin (compat/bin->hex (bin "a")))))
    (is (nil? (compat/bin->hex (str (bin "a") "Ā"))))))

;; ---------------------------------------------------------------------------
;; PeerJS
;; ---------------------------------------------------------------------------

(defn pj-open [state host q]
  (let [{:keys [conn cc]} (cc state host)]
    {:conn conn :cc cc :cl (compat/pj-open! state cc q)}))

(deftest peerjs-open-and-relay
  (let [{:keys [state]} (setup)
        a (pj-open state "one.example.com" {"id" "a" "token" "t" "key" "peerjs"})
        b (pj-open state "one.example.com" {"id" "b" "token" "t" "key" "peerjs"})]
    (is (= {"type" "OPEN"} (fx/last-frame (:conn a))))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "OFFER" "src" "spoofed" "dst" "b" "payload" {"sdp" 1} "extra" true}))
    (is (= "{\"type\":\"OFFER\",\"src\":\"a\",\"dst\":\"b\",\"payload\":{\"sdp\":1}}" (peek @(:sent (:conn b)))) "src stamped, only the envelope survives")
    (fx/clear! (:conn b))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "OPEN" "dst" "b"}))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "HEARTBEAT"}))
    (is (empty? @(:sent (:conn b))) "client-sent OPEN is ignored; HEARTBEAT has no reply")
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "LEAVE"}))
    (is (= 1 (compat/pj-stats state)) "LEAVE without dst removes the sender")))

(deftest peerjs-connect-errors
  (let [{:keys [state]} (setup)]
    (doseq [[q want] [[{"id" "a" "token" "t"} "No id, token, or key supplied to websocket server"]
                      [{"id" "a" "token" "t" "key" "nope"} "Invalid key provided"]]]
      (let [{:keys [conn cl]} (pj-open state "one.example.com" q)]
        (is (nil? cl))
        (is (= {"type" "ERROR" "payload" {"msg" want}} (fx/last-frame conn)))
        (is (= :graceful @(:closed conn)) "closed after the error flushes")))))

(deftest peerjs-id-taken-and-reconnect
  (let [{:keys [state]} (setup)
        a1 (pj-open state "one.example.com" {"id" "a" "token" "t1" "key" "peerjs"})
        taken (pj-open state "one.example.com" {"id" "a" "token" "other" "key" "peerjs"})
        a2 (pj-open state "one.example.com" {"id" "a" "token" "t1" "key" "peerjs"})]
    (is (= {"type" "ID-TAKEN" "payload" {"msg" "ID is taken"}} (fx/last-frame (:conn taken))))
    (is (empty? @(:sent (:conn a2))) "a reconnect gets no second OPEN")
    (is (= :abrupt @(:closed (:conn a1))) "the old socket is closed")
    (compat/pj-close! state (:cl a1) (:cc a1))
    (is (= 1 (compat/pj-stats state)) "the replaced socket's close does not deregister")
    (compat/pj-close! state (:cl a2) (:cc a2))
    (is (= 0 (compat/pj-stats state)))
    (is (= {} @(:ledger state)))))

(deftest peerjs-queue-and-expire
  (let [{:keys [state clk]} (setup)
        a (pj-open state "one.example.com" {"id" "a" "token" "t" "key" "peerjs"})
        b (pj-open state "one.example.com" {"id" "b" "token" "t" "key" "peerjs"})]
    (compat/pj-close! state (:cl b) (:cc b))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "LEAVE" "dst" "b"}))
    (is (empty? @(:pj-queues state)) "LEAVE to an unknown dst is dropped")
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "OFFER" "dst" "b" "payload" 1}))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "CANDIDATE" "dst" "b" "payload" 2}))
    (let [b2 (pj-open state "one.example.com" {"id" "b" "token" "t" "key" "peerjs"})]
      (is (= [{"type" "OPEN"} {"type" "OFFER" "src" "a" "dst" "b" "payload" 1} {"type" "CANDIDATE" "src" "a" "dst" "b" "payload" 2}]
             (fx/frames (:conn b2))) "drained in order on connect")
      (compat/pj-close! state (:cl b2) (:cc b2)))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "OFFER" "dst" "b" "payload" 3}))
    (fx/clear! (:conn a))
    ((:advance! clk) 4000)
    (compat/pj-sweep-queues! state (- ((:now clk)) compat/+pj-expire-after-ms+))
    (is (= 1 (count @(:pj-queues state))))
    ((:advance! clk) 2000)
    (compat/pj-sweep-queues! state (- ((:now clk)) compat/+pj-expire-after-ms+))
    (is (empty? @(:pj-queues state)))
    (is (= {"type" "EXPIRE" "src" "b" "dst" "a"} (fx/last-frame (:conn a))) "the sender learns the message expired")))

(deftest a-fan-out-costs-the-app-one-per-receiver
  (let [{:keys [state]} (setup {} {"app_messages_per_sec" 5})
        subs (repeatedly 4 #(cc state "one.example.com"))
        app (hub/app-by-host state "one.example.com")]
    (doseq [x subs] (compat/yw-on-frame! state (:cc x) (fx/json {"type" "subscribe" "topics" ["t"]})))
    (compat/yw-on-frame! state (:cc (first subs)) (fx/json {"type" "publish" "topic" "t"}))
    (is (= :ok (hub/admit! state app (hub/budgets app {} (:now state)) 10)) "a burst of 10, the publish to 4 took 3 past its inbound frame: 7 left")
    (dotimes [_ 6] (hub/admit! state app (hub/budgets app {} (:now state)) 10))
    (is (= :app-refused-first (hub/admit! state app (hub/budgets app {} (:now state)) 10)) "the app's bucket is spent")))

(deftest peerjs-queues-are-capped
  (let [{:keys [state]} (setup {} {"peerjs_queue_messages" 2 "peerjs_queues_per_app" 1})
        a (pj-open state "one.example.com" {"id" "a" "token" "t" "key" "peerjs"})]
    (doseq [n [1 2 3]] (compat/pj-on-frame! state (:cl a) (fx/json {"type" "OFFER" "dst" "b" "payload" n})))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "OFFER" "dst" "c" "payload" 9}))
    (is (= ["app-1/b"] (keys @(:pj-queues state))) "a second destination of the app is not queued")
    (is (= ["1" "2"] (map :payload (get-in @(:pj-queues state) ["app-1/b" :msgs]))) "the third message to one destination is dropped")
    (let [b (pj-open state "one.example.com" {"id" "b" "token" "t" "key" "peerjs"})]
      (is (= 3 (count @(:sent (:conn b)))) "OPEN and the two queued")
      (is (= {} @(:pj-queue-counts state)) "the drained queue frees its slot"))
    (compat/pj-on-frame! state (:cl a) (fx/json {"type" "OFFER" "dst" "c" "payload" 9}))
    (is (= ["app-1/c"] (keys @(:pj-queues state))))))

(deftest peerjs-reaps-silent-clients
  (let [{:keys [state clk]} (setup)
        a (pj-open state "one.example.com" {"id" "a" "token" "t" "key" "peerjs"})
        b (pj-open state "one.example.com" {"id" "b" "token" "t" "key" "peerjs"})]
    ((:advance! clk) 60000)
    (compat/pj-on-frame! state (:cl b) (fx/json {"type" "HEARTBEAT"}))
    ((:advance! clk) 31000)
    (compat/pj-reap! state (- ((:now clk)) compat/+pj-alive-timeout-ms+))
    (is (= :abrupt @(:closed (:conn a))))
    (is (nil? @(:closed (:conn b))))
    (is (= 1 (compat/pj-stats state)))
    (compat/pj-touch! state (:cl b))
    (is (= ((:now clk)) (:last-ping @(:cl b))) "a throttled frame still counts as alive")))

(deftest peerjs-realm-is-per-app-and-shares-the-pool
  (let [{:keys [state]} (setup {"max_rooms" 1})
        a (pj-open state "one.example.com" {"id" "a" "token" "t" "key" "peerjs"})
        x (pj-open state "two.example.com" {"id" "a" "token" "other" "key" "peerjs"})
        full (pj-open state "one.example.com" {"id" "c" "token" "t" "key" "peerjs"})]
    (is (= {"type" "OPEN"} (fx/last-frame (:conn x))) "the same id in another app is free")
    (is (= {"type" "ERROR" "payload" {"msg" "Server has reached its concurrent user limit"}} (fx/last-frame (:conn full))))
    (is (some? (:cl a)))
    (is (compat/pj-id-available? state (hub/app-by-host state "one.example.com") "zzz"))))
