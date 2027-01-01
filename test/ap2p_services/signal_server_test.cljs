(ns ap2p-services.signal-server-test
  "The signal server's HTTP surface through `route` (credential mints,
  discovery, PeerJS ids, health, the WebSocket paths without a handshake)
  and over a real loopback socket (the handshake gates, the room fan-out,
  the per-address cap shared across endpoints)."
  (:require [cljs.test :refer [deftest is testing async]]
            [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.fixtures :as fx]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-hub :as hub]
            [ap2p-services.signal-server :as server]))

(defn config [& [{:keys [mailbox secret origins limits relay node]}]]
  {"turn" {"secret" (if (some? secret) secret "node-secret") "realm" "example.com" "ttl" 600 "urls" ["stun:p2p.example.com:3478" "turn:p2p.example.com:3478?transport=udp"]}
   "mailbox_secret" (if (some? secret) secret "node-secret")
   "limits" (or node {})
   "apps" {"app-1" (cond-> {"hosts" ["chat.example.com"] "origins" (or origins []) "limits" (or limits {})}
                     mailbox (assoc "mailbox" mailbox)
                     relay (assoc "relay" {"peer_id" relay}))
           "app-2" {"hosts" ["two.example.com"] "origins" [] "mailbox" {"open_mint" true "mint_ip_per_min" 1 "mint_app_per_min" 2}}}})

(defn setup [& [opts]]
  (let [clk (fx/clock)
        reg (fx/registry-of apps/parse (config opts))]
    {:clk clk :reg reg
     :state (server/make-state reg {:now-ms (:now clk) :log (fn [& _]) :random-hex (fn [n] (apply str (repeat n "ab"))) :uuid (let [n (atom 0)] (fn [] (str "id-" (swap! n inc))))})}))

(defn req [method path & [{:keys [host headers query] :or {host "chat.example.com"}}]]
  {:method method :path path :raw-path path :host host :headers (merge {"host" host} headers) :query (or query {}) :remote-ip "127.0.0.1"})

(defn body [resp] (b/json-parse (:body resp)))

(deftest unknown-host-and-unknown-path
  (let [{:keys [state]} (setup)]
    (is (= [404 "unknown app\n"] ((juxt :status :body) (server/route state (req "GET" "/turn-credentials" {:host "nope.example.com"})))))
    (is (= [404 "404 page not found\n"] ((juxt :status :body) (server/route state (req "GET" "/nope")))))
    (is (= "text/plain; charset=utf-8" (get-in (server/route state (req "GET" "/nope")) [:headers "Content-Type"])))))

(deftest websocket-paths-without-a-handshake
  (let [{:keys [state]} (setup {:limits {"max_conns_per_ip" 1}})
        r (server/route state (req "GET" "/ws"))]
    (is (= [400 "Bad Request\n"] ((juxt :status :body) r)))
    (is (= "13" (get-in r [:headers "Sec-Websocket-Version"])))
    (is (= 400 (:status (server/route state (req "GET" "/ws")))) "the slot was released after the refusal")
    (is (= 404 (:status (server/route state (req "GET" "/tracker" {:host "x.ro"})))))))

(deftest handshake-refusals-follow-the-checks-in-order
  (let [app {:origins ["https://ok.example"]}
        good {"connection" "keep-alive, Upgrade" "upgrade" "websocket" "sec-websocket-version" "13"
              "sec-websocket-key" "dGhlIHNhbXBsZSBub25jZQ==" "origin" "https://ok.example"}
        r (fn [method headers] (:status (server/upgrade-refusal app {:method method :headers headers})))]
    (is (nil? (server/upgrade-refusal app {:method "GET" :headers good})))
    (is (= 400 (r "GET" (dissoc good "connection"))))
    (is (= 400 (r "GET" (assoc good "upgrade" "h2c"))))
    (is (= 405 (r "POST" good)))
    (is (= 400 (r "GET" (assoc good "sec-websocket-version" "8"))))
    (is (= 403 (r "GET" (assoc good "origin" "https://evil.example"))))
    (is (= 403 (r "GET" (dissoc good "origin"))) "with an allowlist a missing Origin is refused")
    (is (= 400 (r "GET" (assoc good "sec-websocket-key" "short"))))))

(deftest turn-credentials-are-coturn-rest-credentials
  (let [{:keys [state clk]} (setup)
        r (server/route state (req "GET" "/turn-credentials" {:headers {"origin" "https://any.example"}}))
        {:strs [username credential ttl urls]} (body r)]
    (is (= 200 (:status r)))
    (is (= "https://any.example" (get-in r [:headers "Access-Control-Allow-Origin"])) "the caller's origin is reflected")
    (is (= "Origin" (get-in r [:headers "Vary"])))
    (is (= (str (+ (/ ((:now clk)) 1000) 600) ":app-1:abababab") username) "<expiry>:<app id>:<nonce>")
    (is (= credential (b/hmac-sha1-base64 "node-secret" username)))
    (is (= 600 ttl))
    (is (= ["stun:p2p.example.com:3478" "turn:p2p.example.com:3478?transport=udp"] urls))
    (is (str/starts-with? (:body r) "{\"credential\":") "keys in byte order")
    (is (= "*" (get-in (server/route state (req "GET" "/turn-credentials")) [:headers "Access-Control-Allow-Origin"])) "no Origin: *")))

(deftest turn-credentials-gates
  (testing "origin allowlist"
    (let [{:keys [state]} (setup {:origins ["*.example.com"]})]
      (is (= [403 "origin not allowed\n"] ((juxt :status :body) (server/route state (req "GET" "/turn-credentials" {:headers {"origin" "https://evil.example"}})))))
      (is (= 403 (:status (server/route state (req "GET" "/turn-credentials")))) "a missing Origin fails a set allowlist")
      (is (= 200 (:status (server/route state (req "OPTIONS" "/turn-credentials" {:headers {"origin" "https://a.example.com"}})))))))
  (testing "per-address limit 10/min"
    (let [{:keys [state clk]} (setup)
          hit #(:status (server/route state (req "GET" "/turn-credentials" {:headers {"x-real-ip" %}})))]
      (is (= (repeat 10 200) (repeatedly 10 #(hit "1.1.1.1"))))
      (is (= 429 (hit "1.1.1.1")))
      (is (= 200 (hit "2.2.2.2")))
      ((:advance! clk) 60001)
      (is (= 200 (hit "1.1.1.1")))))
  (testing "no secret"
    (let [{:keys [state]} (setup {:secret ""})]
      (is (= [503 "turn not configured\n"] ((juxt :status :body) (server/route state (req "GET" "/turn-credentials"))))))))

(deftest mailbox-credentials-mint
  (let [{:keys [state clk]} (setup {:mailbox {"open_mint" true}})
        r (server/route state (req "GET" "/mailbox-credentials" {:query {"room" "a:b/orbitdb" "ttl" "120"} :headers {"origin" "https://x.example"}}))
        {:strs [token ttl expires_at endpoint room]} (body r)
        exp (+ (/ ((:now clk)) 1000) 120)]
    (is (= 200 (:status r)))
    (is (= 120 ttl))
    (is (= exp expires_at))
    (is (= "https://chat.example.com/mailbox/v1" endpoint))
    (is (= "a:b/orbitdb" room))
    (is (= token (server/mailbox-token "node-secret" exp "app-1" "abababab" "a:b/orbitdb")))
    (is (str/starts-with? token (str exp ":app-1:abababab:" (b/base64url-raw "a:b/orbitdb") ".")))
    (let [app-scoped (body (server/route state (req "GET" "/mailbox-credentials")))]
      (is (not (contains? app-scoped "room")))
      (is (= 3600 (get app-scoped "ttl")) "default ttl")
      (is (re-find #":abababab:\." (get app-scoped "token")) "an empty room segment"))))

(deftest mailbox-credentials-ttl-and-refusals
  (let [{:keys [state]} (setup {:mailbox {"open_mint" true "mint_ip_per_min" 100}})
        mint (fn [q] (server/route state (req "GET" "/mailbox-credentials" {:query q})))]
    (is (= 86400 (get (body (mint {"ttl" "999999"})) "ttl")) "capped at 24h")
    (doseq [bad ["0" "-5" "abc" "1.5"]]
      (is (= [400 "bad ttl\n"] ((juxt :status :body) (mint {"ttl" bad}))) bad)))
  (testing "closed or absent"
    (let [{:keys [state]} (setup {:mailbox {"open_mint" false}})]
      (is (= [404 "mailbox minting is not open for this app\n"] ((juxt :status :body) (server/route state (req "GET" "/mailbox-credentials"))))))
    (let [{:keys [state]} (setup)]
      (is (= 404 (:status (server/route state (req "GET" "/mailbox-credentials")))))))
  (testing "no secret"
    (let [{:keys [state]} (setup {:mailbox {"open_mint" true} :secret ""})]
      (is (= [503 "mailbox not configured\n"] ((juxt :status :body) (server/route state (req "GET" "/mailbox-credentials"))))))))

(deftest mailbox-mint-budgets-are-per-app
  (let [{:keys [state]} (setup {:mailbox {"open_mint" true "mint_ip_per_min" 2 "mint_app_per_min" 3}})
        mint (fn [host ip] (:status (server/route state (req "GET" "/mailbox-credentials" {:host host :headers {"x-real-ip" ip}}))))]
    (is (= [200 200 429] [(mint "chat.example.com" "1.1.1.1") (mint "chat.example.com" "1.1.1.1") (mint "chat.example.com" "1.1.1.1")]) "per address")
    (is (= 200 (mint "chat.example.com" "2.2.2.2")))
    (is (= 429 (mint "chat.example.com" "3.3.3.3")) "per app")
    (is (= 200 (mint "two.example.com" "1.1.1.1")) "another app's budget is its own (keyed app+address)")
    (is (= 429 (mint "two.example.com" "1.1.1.1")) "that app's own per-address budget of 1")))

(deftest discovery-descriptor
  (let [{:keys [state]} (setup)
        r (server/route state (req "GET" "/.well-known/ap2p" {:host "chat.example.com:8443"}))
        d (body r)]
    (is (= 200 (:status r)))
    (is (= "*" (get-in r [:headers "Access-Control-Allow-Origin"])))
    (is (= ["protocol" "version" "spec" "endpoints" "compat" "limits"] (vec (keys (js->clj (.parse js/JSON (:body r)))))))
    (is (= {"protocol" "ap2p-signal" "version" "1" "spec" "https://chat.example.com:8443/.well-known/ap2p/protocol.md"
            "endpoints" {"ws" "wss://chat.example.com:8443/ws" "turn_credentials" "https://chat.example.com:8443/turn-credentials"}
            "compat" {"y_webrtc" "wss://chat.example.com:8443/y-webrtc" "webtorrent_tracker" "wss://chat.example.com:8443/tracker"
                      "peerjs" {"ws" "wss://chat.example.com:8443/peerjs" "id" "https://chat.example.com:8443/peerjs/id" "key" "peerjs" "path" "/"}}
            "limits" {"max_rooms" 500 "max_room_peers" 16 "max_conns_per_ip" 20 "max_bytes_per_sec" 1048576
                      "messages_per_sec" 6000 "message_burst" 12000 "max_frame_bytes" 65536
                      "app_messages_per_sec" 30000 "node_messages_per_sec" 36000}}
           d))))

(deftest discovery-reports-the-effective-message-limits
  (let [limits (fn [app-limits node-limits]
                 (let [reg (fx/registry-of apps/parse (assoc (config {:limits app-limits}) "limits" node-limits))
                       state (server/make-state reg {:log (fn [& _])})]
                   (-> (body (server/route state (req "GET" "/.well-known/ap2p")))
                       (get "limits")
                       (select-keys ["messages_per_sec" "message_burst"]))))]
    (is (= {"messages_per_sec" 6000 "message_burst" 12000} (limits {} {})) "no override: the defaults")
    (is (= {"messages_per_sec" 20000 "message_burst" 40000} (limits {"messages_per_sec" 20000} {})) "an override under the cap is the limit")
    (is (= {"messages_per_sec" 100000 "message_burst" 100000} (limits {"messages_per_sec" 150000 "message_burst" 300000} {})) "the built-in cap")
    (is (= {"messages_per_sec" 6000 "message_burst" 12000} (limits {"messages_per_sec" 20000} {"messages_per_sec" 6000})) "an override above the node's cap is cut to it")
    (is (= {"messages_per_sec" 100 "message_burst" 200} (limits {"messages_per_sec" 100} {"messages_per_sec" 6000})) "an override below the node's cap")))

(deftest discovery-relay-and-mailbox-blocks
  (let [{:keys [state]} (setup {:relay "12D3KooWRNu9R82AP62eXkL4qwc7FPoGeP7v6vKRGJAD2QFTGXmq" :mailbox {"open_mint" false "max_mb" 9}})
        d (body (server/route state (req "GET" "/.well-known/ap2p" {:host "chat.example.com:80"})))]
    (is (= {"peer_id" "12D3KooWRNu9R82AP62eXkL4qwc7FPoGeP7v6vKRGJAD2QFTGXmq"
            "multiaddrs" ["/dns4/chat.example.com/tcp/443/tls/ws/p2p/12D3KooWRNu9R82AP62eXkL4qwc7FPoGeP7v6vKRGJAD2QFTGXmq"]
            "pubsub_discovery_topic" "_peer-discovery._p2p._pubsub"}
           (get d "relay")) "the port is stripped from the multiaddr host")
    (is (= {"endpoint" "https://chat.example.com:80/mailbox/v1" "ttl_hours" 24 "max_mb" 9 "max_message_kb" 64 "open_mint" false}
           (get d "mailbox")) "no mint endpoint or budgets while minting is closed"))
  (let [{:keys [state]} (setup)
        d (body (server/route state (req "GET" "/.well-known/ap2p" {:host "two.example.com"})))]
    (is (= {"endpoint" "https://two.example.com/mailbox/v1" "ttl_hours" 24 "max_mb" 256 "max_message_kb" 64 "open_mint" true
            "mint_endpoint" "https://two.example.com/mailbox-credentials" "mint_ip_per_min" 1 "mint_app_per_min" 2}
           (get d "mailbox")))
    (is (not (contains? d "relay")))))

(deftest discovery-spec-paths-and-limit
  (let [{:keys [state]} (setup)]
    (let [r (server/route state (req "GET" "/.well-known/ap2p/protocol.md"))]
      (is (= 200 (:status r)))
      (is (= "text/markdown; charset=utf-8" (get-in r [:headers "Content-Type"])))
      (is (str/starts-with? (:body r) "# Signaling protocol")))
    (is (= 404 (:status (server/route state (req "GET" "/.well-known/ap2p/other")))))
    (is (= 404 (:status (server/route state (req "GET" "/.well-known/ap2p" {:host "nope.ro"})))))
    (dotimes [_ 60] (server/route state (req "GET" "/.well-known/ap2p" {:headers {"x-real-ip" "9.9.9.9"}})))
    (is (= 429 (:status (server/route state (req "GET" "/.well-known/ap2p" {:headers {"x-real-ip" "9.9.9.9"}})))) "60 per minute per address")))

(deftest peerjs-id-allocation
  (let [{:keys [state]} (setup {:origins ["https://ok.example"]})
        r (server/route state (req "GET" "/peerjs/id" {:headers {"origin" "https://ok.example"}}))]
    (is (= [200 "id-1" "text/html"] [(:status r) (:body r) (get-in r [:headers "Content-Type"])]))
    (is (= 403 (:status (server/route state (req "GET" "/peerjs/id" {:headers {"origin" "https://bad.example"}})))))))

(deftest healthz-text-and-json
  (let [{:keys [state]} (setup)]
    (is (= "ok rooms=0 peers=0 yw_topics=0 yw_subs=0 wt_swarms=0 wt_peers=0 pj_clients=0\n" (:body (server/route state (req "GET" "/healthz")))))
    (is (= {"apps" {} "compat" {"peerjs" {"clients" 0} "tracker" {"peers" 0 "swarms" 0} "y_webrtc" {"subscribers" 0 "topics" 0}} "ok" true "peers" 0 "rooms" 0}
           (body (server/route state (req "GET" "/healthz" {:query {"json" "1"}})))))))

;; ---------------------------------------------------------------------------
;; Over a loopback socket
;; ---------------------------------------------------------------------------

(defn- last-msg [c] (some-> (peek @(:messages c)) b/json-parse))

(defn- status-of [pr] (p/catch (p/then pr (fn [c] ((:close! c)) :opened)) (fn [e] (:status (ex-data e)))))

(deftest loopback-join-signal-and-gates
  (async done
    (let [{:keys [state]} (setup {:origins ["https://ok.example"] :limits {"max_conns_per_ip" 2}})
          pa (apply str (repeat 32 "a"))
          pb (apply str (repeat 32 "b"))
          room (apply str (repeat 43 "R"))]
      (fx/done-after
       (p/let [{:keys [port stop!]} (server/start! state "127.0.0.1" 0)
               url (str "ws://127.0.0.1:" port)
               h {"Host" "chat.example.com" "Origin" "https://ok.example"}
               bad (status-of (b/ws-client (str url "/ws") (assoc h "Origin" "https://evil.example")))
               _ (is (= 403 bad) "the upgrade enforces the origin allowlist")
               unknown (status-of (b/ws-client (str url "/ws") (assoc h "Host" "nope.ro")))
               _ (is (= 404 unknown))
               _ (fx/wait-for #(empty? @(:per-ip state)))
               a (b/ws-client (str url "/ws") h)
               c (b/ws-client (str url "/y-webrtc") h)
               refused (status-of (b/ws-client (str url "/tracker") h))
               _ (is (= 429 refused) "the per-address cap is shared by /ws and the compat endpoints")
               _ ((:close! c))
               _ (fx/wait-for #(= 1 (get @(:per-ip state) "app-1/127.0.0.1")))
               b2 (b/ws-client (str url "/ws") h)
               _ ((:send! a) (fx/json {"t" "join" "room" room "peer" pa}))
               _ (fx/wait-for #(seq @(:messages a)))
               _ ((:send! b2) (fx/json {"t" "join" "room" room "peer" pb}))
               _ (fx/wait-for #(= 2 (count @(:messages a))))
               _ ((:send! b2) (str "{\"t\":\"signal\",\"to\":\"" pa "\",\"payload\":[1, 2]}"))
               _ (fx/wait-for #(= 3 (count @(:messages a))))
               _ (is (= (str "{\"t\":\"signal\",\"from\":\"" pb "\",\"payload\":[1,2]}") (peek @(:messages a))))
               _ ((:send! b2) (fx/json {"t" "ping" "pad" (apply str (repeat 70000 "x"))}))
               [code _] (:closed b2)
               _ (is (= 1009 code) "a frame over the cap closes the connection")
               _ (fx/wait-for #(= {"t" "peer-left" "peer" pb} (last-msg a)))]
         ((:close! a))
         (stop!))
       done))))

(deftest a-receiver-is-dropped-on-unwritten-bytes-not-on-pending-sends
  (let [sent (atom 0) terminated (atom false)
        ws #js {:bufferedAmount 0}
        _ (set! (.-send ws) (fn [_] (swap! sent inc)))
        _ (set! (.-terminate ws) (fn [] (reset! terminated true)))
        conn (b/ws-conn ws {:max-buffered-bytes 1000})]
    (dotimes [_ 5000] ((:send! conn) "x"))
    (is (= [5000 false] [@sent @terminated]) "sends of one pass are not counted against the bound")
    (set! (.-bufferedAmount ws) 1001)
    ((:send! conn) "x")
    (is (= [5000 true] [@sent @terminated]) "more than the bound unwritten: dropped as a slow consumer")
    (is (= (* 4 1024 1024) (hub/send-buffer-bytes 65536)))
    (is (= (* 64 1024 1024) (hub/send-buffer-bytes (* 1024 1024))) "64 frames at a raised frame cap")))

(deftest loopback-a-burst-of-1000-reaches-every-receiver
  (async done
    (let [{:keys [state]} (setup {:limits {"messages_per_sec" 100000 "message_burst" 100000}
                                  :node {"messages_per_sec" 100000 "message_burst" 100000 "app_messages_per_sec" 1000000}})
          pa (apply str (repeat 32 "a"))
          pb (apply str (repeat 32 "b"))
          room (apply str (repeat 43 "R"))
          n 1000]
      (fx/done-after
       (p/let [{:keys [port stop!]} (server/start! state "127.0.0.1" 0)
               url (str "ws://127.0.0.1:" port)
               h {"Host" "chat.example.com"}
               a (b/ws-client (str url "/ws") h)
               c (b/ws-client (str url "/ws") h)
               closed (atom [])
               _ (doseq [x [a c]] (p/then (:closed x) #(swap! closed conj %)))
               _ ((:send! a) (fx/json {"t" "join" "room" room "peer" pa}))
               _ (fx/wait-for #(seq @(:messages a)))
               _ ((:send! c) (fx/json {"t" "join" "room" room "peer" pb}))
               _ (fx/wait-for #(= 2 (count @(:messages a))))
               _ (dotimes [i n] ((:send! c) (str "{\"t\":\"signal\",\"to\":\"" pa "\",\"payload\":" i "}")))
               _ (fx/wait-for #(= (+ 2 n) (count @(:messages a))) 10000)
               _ (is (= (str "{\"t\":\"signal\",\"from\":\"" pb "\",\"payload\":" (dec n) "}") (peek @(:messages a))))
               s1 (b/ws-client (str url "/y-webrtc") h)
               s2 (b/ws-client (str url "/y-webrtc") h)
               pub (b/ws-client (str url "/y-webrtc") h)
               _ (doseq [x [s1 s2 pub]] (p/then (:closed x) #(swap! closed conj %)))
               _ ((:send! s1) (fx/json {"type" "subscribe" "topics" ["t"]}))
               _ ((:send! s2) (fx/json {"type" "subscribe" "topics" ["t"]}))
               _ ((:send! s1) (fx/json {"type" "ping"}))
               _ ((:send! s2) (fx/json {"type" "ping"}))
               _ (fx/wait-for #(and (seq @(:messages s1)) (seq @(:messages s2))))
               _ (dotimes [i n] ((:send! pub) (fx/json {"type" "publish" "topic" "t" "n" i})))
               _ (fx/wait-for #(every? (fn [x] (= (inc n) (count @(:messages x)))) [s1 s2]) 10000)
               _ (p/delay 50)]
         (is (= [] @closed) "no receiver was closed")
         (doseq [x [a c s1 s2 pub]] ((:close! x)))
         (stop!))
       done))))

(deftest loopback-upgrade-rate-and-app-connection-cap
  (async done
    (fx/done-after
     (p/let [{:keys [state clk]} (setup {:node {"upgrades_per_ip_per_sec" 2}})
             {:keys [port stop!]} (server/start! state "127.0.0.1" 0)
             url (str "ws://127.0.0.1:" port)
             h {"Host" "chat.example.com"}
             a (b/ws-client (str url "/ws") h)
             c (b/ws-client (str url "/ws") h)
             third (status-of (b/ws-client (str url "/ws") h))
             _ (is (= 429 third) "the third upgrade within a second from one address is refused")
             _ ((:advance! clk) 1100)
             fourth (status-of (b/ws-client (str url "/ws") h))
             _ (is (= :opened fourth) "the next second admits again")
             _ ((:close! a))
             _ ((:close! c))
             _ (stop!)
             {:keys [state]} (setup {:node {"max_conns_per_app" 1}})
             {:keys [port stop!]} (server/start! state "127.0.0.1" 0)
             url (str "ws://127.0.0.1:" port)
             one (b/ws-client (str url "/ws") h)
             two (status-of (b/ws-client (str url "/ws") (assoc h "X-Real-IP" "192.0.2.9")))
             _ (is (= 429 two) "the app's connection cap on the node holds across addresses")
             _ ((:close! one))
             _ (fx/wait-for #(empty? @(:app-conns state)))
             again (status-of (b/ws-client (str url "/ws") (assoc h "X-Real-IP" "192.0.2.9")))]
       (is (= :opened again))
       (stop!))
     done)))

(defn- raw-exchange
  "Sends TEXT on a fresh TCP connection to PORT (ending the write side when
   HALF-CLOSE?) and resolves to what came back once the server closes it
   (or after 500 ms)."
  [port text half-close?]
  (p/let [sock (b/tcp-connect! "127.0.0.1" port 2000)]
    (js/Promise.
     (fn [resolve]
       (let [out (atom "")]
         ((:on-data! sock) (fn [d] (swap! out str (.toString d))))
         ((:on-error! sock) (fn [_] nil))
         ((:on-close! sock) (fn [_] (resolve @out)))
         ((:write! sock) (b/->bytes text))
         (when half-close? ((:end! sock)))
         (js/setTimeout (fn [] ((:destroy! sock))) 500))))))

(deftest loopback-a-refused-or-aborted-handshake-leaves-no-slot
  (async done
    (fx/done-after
     (p/let [{:keys [state]} (setup {:node {"max_conns_per_app" 1}})
             {:keys [port stop!]} (server/start! state "127.0.0.1" 0)
             head (fn [ip extra] (str "GET /ws HTTP/1.1\r\nHost: chat.example.com\r\nConnection: Upgrade\r\n"
                                      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX-Real-IP: " ip "\r\n" extra "\r\n"))
             cases [["Upgrade: websocket\r\nSec-WebSocket-Version: 13, 8\r\n" false]
                    ["Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: a b\r\n" false]
                    ["Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: a, a\r\n" false]
                    ["Upgrade: websocket, x\r\nSec-WebSocket-Version: 13\r\n" false]
                    ["Upgrade: websocket\r\nSec-WebSocket-Version: 8\r\n" false]
                    ["Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n" true]]
             answers (p/loop [i 0 acc []]
                       (if (= i (count cases))
                         acc
                         (p/let [[extra half?] (nth cases i)
                                 r (raw-exchange port (head (str "192.0.2." (inc i)) extra) half?)
                                 _ (fx/wait-for #(and (empty? @(:app-conns state)) (empty? @(:per-ip state))))]
                           (p/recur (inc i) (conj acc (subs r 0 (min 12 (count r))))))))
             _ (is (= (repeat 5 "HTTP/1.1 400") (take 5 answers)) "a malformed handshake is refused before the upgrade")
             _ (is (= {} @(:app-conns state)) "every slot came back, the half-closed handshake's too")
             _ (is (= {} @(:per-ip state)))
             ok (status-of (b/ws-client (str "ws://127.0.0.1:" port "/ws") {"Host" "chat.example.com" "X-Real-IP" "192.0.2.99"}))]
       (is (= :opened ok) "a valid client is admitted under the app's cap of one")
       (stop!))
     done)))

(deftest an-upgrade-ws-never-completes-releases-on-the-socket-close
  (let [events (js/require "events")
        aborted (atom 0) opened (atom 0)
        run (fn [complete?]
              (let [^js socket (new (.-EventEmitter events))
                    wss #js {:handleUpgrade (fn [_ _ _ cb] (when complete? (cb (doto (new (.-EventEmitter events)) (aset "bufferedAmount" 0)))))}]
                (b/ws-upgrade! wss #js {} socket nil {:on-open (fn [_] (swap! opened inc)) :on-abort (fn [] (swap! aborted inc))})
                (.emit socket "close" false)
                (.emit socket "close" false)))]
    (run false)
    (is (= [1 0] [@aborted @opened]) "refused or dropped by ws before the callback: released once")
    (run true)
    (is (= [1 1] [@aborted @opened]) "an opened connection is released by its own close, not as an abort")))
