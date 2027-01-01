(ns ap2p-services.unified-server-test
  "Tests for server_config, single-port unified_server routing (/healthz,
  discovery, TURN/mailbox credential mints, /ws two-peer signaling,
  mailbox deposit/dedup/replay, live libp2p circuit-relay-v2 upgrade at
  /, hot-reload without dropping /ws, security regressions, and zero
  client-IP logging)."
  (:require [cljs.test :refer [deftest is async]]
            [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.fixtures :as fx]
            [ap2p-services.libp2p :as libp2p]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.server-config :as sc]
            [ap2p-services.unified-server :as unified]))

(defn- http-req [port method path & [{:keys [headers body]}]]
  (js/Promise.
   (fn [resolve reject]
     (let [http (js/require "node:http")
           opts #js {:hostname "127.0.0.1"
                     :port port
                     :path path
                     :method method
                     :headers (clj->js (or headers {}))}
           req (.request http opts
                         (fn [^js res]
                           (let [chunks #js []]
                             (.on res "data" #(.push chunks %))
                             (.on res "end" #(resolve {:status (.-statusCode res)
                                                       :headers (js->clj (.-headers res))
                                                       :body (.toString (.concat js/Buffer chunks) "utf8")}))))) ]
       (.on req "error" reject)
       (when body (.write req (b/->bytes body)))
       (.end req)))))

(deftest server-config-parsing-and-env-overrides
  (is (map? (b/env)))
  (is (some? (get (b/env) "PATH")))
  (let [secret "test-secret-value-for-unit-tests-32b"
        parsed (sc/parse (fx/json {"secret" "file-secret-value-for-unit-tests-32b"
                                   "turn" {"realm" "file.example.com" "urls" ["stun:file.example.com:3478"]}
                                   "apps" {"app1" {"hosts" ["a.example.com"]
                                                   "origins" ["https://app.example.com"]
                                                   "mailbox" {"enabled" true}}}})
                         {"AP2P_SECRET" secret
                          "AP2P_TURN_REALM" "env.example.com"
                          "AP2P_TURN_URLS" "stun:t.example.com:3478, turn:t.example.com:3478?transport=udp"})
        derived-seed (sc/derive-relay-seed secret "app1")]
    (is (= secret (:secret parsed)))
    (is (true? (:env-secret-overrode-file? parsed)))
    (is (= (sc/derive-turn-secret secret) (get-in parsed [:signal :turn :secret])))
    (is (= (sc/derive-mailbox-secret secret) (get-in parsed [:signal :mailbox-secret])))
    (is (= (sc/derive-mailbox-secret secret) (get-in parsed [:mailbox :node :secret])))
    (is (not= (get-in parsed [:signal :turn :secret]) (get-in parsed [:mailbox :node :secret])))
    (is (false? (get-in parsed [:mailbox :apps "app1" :open-mint])) "open_mint defaults to false")
    (is (= "env.example.com" (get-in parsed [:signal :turn :realm])))
    (is (= ["stun:t.example.com:3478" "turn:t.example.com:3478?transport=udp"]
           (get-in parsed [:signal :turn :urls])))
    (is (= derived-seed (get-in parsed [:relay :apps "app1" :seed])))
    (is (= (rc/peer-id-from-seed derived-seed)
           (get-in parsed [:signal :apps "app1" :relay :peer-id])))
    (is (contains? (get-in parsed [:mailbox :apps]) "app1")))
  (let [synth (sc/parse "{}" {"AP2P_SECRET" "synth-secret-value-at-least-32-bytes"
                              "AP2P_HOST" "node.example.com"
                              "AP2P_ORIGINS" "https://one.example.com,https://two.example.com"})]
    (is (= ["node.example.com"] (get-in synth [:signal :apps "default" :hosts])))
    (is (= ["https://one.example.com" "https://two.example.com"]
           (get-in synth [:signal :apps "default" :origins])))
    (is (false? (get-in synth [:mailbox :apps "default" :open-mint])))
    (is (contains? (get-in synth [:relay :apps]) "default"))
    (is (contains? (get-in synth [:mailbox :apps]) "default"))
    (is (not (contains? (get-in synth [:pins :apps]) "default"))))
  (let [synth-pins (sc/parse "{}" {"AP2P_SECRET" "synth-secret-value-at-least-32-bytes"
                                   "AP2P_HOST" "node.example.com"
                                   "AP2P_PINS_ENABLED" "true"
                                   "AP2P_PIN_OPEN_MINT" "true"})]
    (is (contains? (get-in synth-pins [:pins :apps]) "default"))
    (is (true? (get-in synth-pins [:pins :apps "default" :open-mint])))
    (is (not= (sc/derive-mailbox-secret "synth-secret-value-at-least-32-bytes")
              (sc/derive-pin-secret "synth-secret-value-at-least-32-bytes"))))
  (let [example-text (str/replace (b/read-text "deploy/ap2p.example.json")
                                  "REPLACE_WITH_LONG_RANDOM_SECRET"
                                  "example-secret-value-at-least-32-bytes!")
        example-parsed (sc/parse example-text)]
    (is (contains? (get-in example-parsed [:pins :apps]) "default"))
    (is (false? (get-in example-parsed [:pins :apps "default" :open-mint]))))
  (is (thrown? js/Error (sc/parse (fx/json {"apps" {"a" {"hosts" ["a.example.com"]}}}))))
  (is (thrown? js/Error (sc/parse (fx/json {"secret" "too-short"}))))
  (is (thrown? js/Error (sc/parse (fx/json {"secret" "REPLACE_WITH_LONG_RANDOM_SECRET"}))))
  (is (thrown? js/Error (sc/parse (fx/json {"secret" "valid-secret-value-at-least-32-bytes!"
                                            "apps" {"../bad" {"hosts" ["a.example.com"]}}}))))
  (is (thrown? js/Error (sc/parse (fx/json {"secret" "valid-secret-value-at-least-32-bytes!"
                                            "apps" {"a:b" {"hosts" ["a.example.com"]}}}))))
  ;; Untrusted remote-ip must ignore spoofed X-Real-IP
  (is (= "203.0.113.9" (c/client-ip {:remote-ip "203.0.113.9" :headers {"x-real-ip" "1.2.3.4"}} [])))
  (is (= "1.2.3.4" (c/client-ip {:remote-ip "127.0.0.1" :headers {"x-real-ip" "1.2.3.4"}} [])))
  (is (= "1.2.3.4" (c/client-ip {:remote-ip "10.0.0.2" :headers {"x-real-ip" "1.2.3.4"}} ["private"]))))

(deftest single-port-http-ws-mailbox-reload-and-no-ip-logging
  (async done
    (let [logs (atom [])
          log-fn (fn [& args] (swap! logs conj (str/join " " (map str args))))
          secret "unit-test-shared-secret-value-32b!"
          data-dir (fx/tmp-dir "ap2p-uni-data-")
          sibling-dir (b/path-join data-dir "keep-sibling")
          _ (b/mkdirs! sibling-dir)
          cfg1 (sc/parse (fx/json {"secret" secret
                                   "turn" {"realm" "turn.example.com"
                                           "urls" ["stun:turn.example.com:3478"]}
                                   "apps" {"demo" {"hosts" ["demo.example.com"]
                                                   "origins" []
                                                   "relay" {"enabled" true}
                                                   "mailbox" {"enabled" true "open_mint" true}}}}))
          reg (c/registry {:path "" :parse sc/parse :empty sc/empty-config :log log-fn})
          ;; make-node before config load must NOT wipe sibling directories
          node (unified/make-node data-dir reg {:log log-fn})
          room (apply str (repeat 43 "A"))
          peer-a (apply str (repeat 32 "a"))
          peer-b (apply str (repeat 32 "b"))
          sentinel-ip "203.0.113.77"]
      (is (some? (b/stat sibling-dir)) "make-node must not wipe sibling dirs on startup")
      (fx/done-after
       (p/let [_ (do (c/install! reg cfg1) ((:apply! node) cfg1))
               {:keys [port stop!]} (unified/start! node "0.1.0" "127.0.0.1" 0)
               h-local (http-req port "GET" "/healthz")
               h-pub (http-req port "GET" "/healthz" {:headers {"x-real-ip" sentinel-ip}})
               disc (http-req port "GET" "/.well-known/ap2p" {:headers {"host" "demo.example.com" "x-real-ip" sentinel-ip}})
               turn (http-req port "GET" "/turn-credentials" {:headers {"host" "demo.example.com" "x-real-ip" sentinel-ip}})
               mb-cred (http-req port "GET" (str "/mailbox-credentials?room=" room) {:headers {"host" "demo.example.com" "x-real-ip" sentinel-ip}})
               tok (get (b/json-parse (:body mb-cred)) "token")
               mb-post1 (http-req port "POST" (str "/mailbox/v1/rooms/" room "/messages")
                                  {:headers {"host" "demo.example.com"
                                             "authorization" (str "Bearer " tok)
                                             "x-real-ip" sentinel-ip}
                                   :body "opaque-ciphertext"})
               mb-post2 (http-req port "POST" (str "/mailbox/v1/rooms/" room "/messages")
                                  {:headers {"host" "demo.example.com"
                                             "authorization" (str "Bearer " tok)
                                             "x-real-ip" sentinel-ip}
                                   :body "opaque-ciphertext"})
               mb-get (http-req port "GET" (str "/mailbox/v1/rooms/" room "/messages?after=0&limit=10")
                                {:headers {"host" "demo.example.com"
                                           "authorization" (str "Bearer " tok)
                                           "x-real-ip" sentinel-ip}})
               ws-url (str "ws://127.0.0.1:" port "/ws")
               ca (b/ws-client ws-url {"Host" "demo.example.com" "X-Real-IP" sentinel-ip})
               cb (b/ws-client ws-url {"Host" "demo.example.com" "X-Real-IP" sentinel-ip})
               _ ((:send! ca) (fx/json {"t" "join" "room" room "peer" peer-a}))
               _ ((:send! cb) (fx/json {"t" "join" "room" room "peer" peer-b}))
               _ (fx/wait-for #(>= (count @(:messages ca)) 2) 2000)
               _ ((:send! ca) (fx/json {"t" "signal" "to" peer-b "payload" {"hello" "world"}}))
               _ (fx/wait-for #(some (fn [m] (str/includes? m "\"hello\":\"world\"")) @(:messages cb)) 2000)
               ;; Hot-reload adding a second host without dropping ca/cb
               cfg2 (sc/parse (fx/json {"secret" secret
                                        "turn" {"realm" "turn.example.com"
                                                "urls" ["stun:turn.example.com:3478"]}
                                        "apps" {"demo" {"hosts" ["demo.example.com" "alt.example.com" "127.0.0.1"]
                                                        "origins" []
                                                        "relay" {"enabled" true}
                                                        "mailbox" {"enabled" true "open_mint" true}}}}))
               _ (do (c/install! reg cfg2) ((:apply! node) cfg2))
               alt-disc (http-req port "GET" "/.well-known/ap2p" {:headers {"host" "alt.example.com" "x-real-ip" sentinel-ip}})
               _ ((:send! cb) (fx/json {"t" "signal" "to" peer-a "payload" {"after" "reload"}}))
               _ (fx/wait-for #(some (fn [m] (str/includes? m "\"after\":\"reload\"")) @(:messages ca)) 2000)
               ;; Live libp2p circuit-relay-v2 upgrade at vhost root `/`
               relay-peer-id (get-in cfg2 [:signal :apps "demo" :relay :peer-id])
               client-peer (libp2p/test-peer!)
               dialed ((:dial! client-peer) (str "/ip4/127.0.0.1/tcp/" port "/ws/p2p/" relay-peer-id))
               _ ((:stop! client-peer))
               _ ((:close! ca))
               _ ((:close! cb))
               _ (stop!)]
         (is (= 200 (:status h-local)))
         (is (contains? (b/json-parse (:body h-local)) "signal") "direct loopback /healthz returns details")
         (is (= 200 (:status h-pub)))
         (is (= {"ok" true} (b/json-parse (:body h-pub))) "public /healthz returns only ok:true")
         (is (some? (b/stat sibling-dir)) "unmanaged sibling dir preserved after apply!")
         (is (= 200 (:status disc)))
         (is (= relay-peer-id (get-in (b/json-parse (:body disc)) ["relay" "peer_id"])))
         (is (= 200 (:status turn)))
         (is (string? (get (b/json-parse (:body turn)) "credential")))
         (is (= 200 (:status mb-cred)))
         (is (= 201 (:status mb-post1)))
         (is (= 200 (:status mb-post2)))
         (is (true? (get (b/json-parse (:body mb-post2)) "deduped")))
         (is (= 200 (:status mb-get)))
         (is (= 1 (count (get (b/json-parse (:body mb-get)) "messages"))))
         (is (= 200 (:status alt-disc)))
         (is (some #(str/includes? % "\"after\":\"reload\"") @(:messages ca)) "open /ws survived hot-reload")
         (is (str/includes? dialed relay-peer-id) "libp2p dialed relay at vhost root /")
         (is (not-any? #(str/includes? % sentinel-ip) @logs) "client IP must never appear in logs"))
       done))))
