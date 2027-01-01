(ns ap2p-services.relay-test
  "The relay: its config and peer ids, the front door over loopback TCP
  against a fake upstream, and the manager end to end with real libp2p
  hosts (a reservation and a circuit between two in-process peers through
  the front door, hot reloads, the active-host cap)."
  (:require [cljs.test :refer [deftest is testing async]]
            [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.fixtures :as fx]
            [ap2p-services.libp2p :as libp2p]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.relay-front :as front]
            [ap2p-services.relay-manager :as manager]))

(def vector-seed (apply str (repeat 32 "aa")))
(def vector-peer-id "12D3KooWRNu9R82AP62eXkL4qwc7FPoGeP7v6vKRGJAD2QFTGXmq")

(deftest peer-id-vector-and-bad-seeds
  (is (= vector-peer-id (rc/peer-id-from-seed vector-seed)))
  (is (= vector-peer-id (rc/peer-id-from-seed (str/upper-case vector-seed))))
  (doseq [bad ["" "zz" "abcd" (apply str (repeat 33 "aa")) nil]]
    (is (nil? (rc/peer-id-from-seed bad)) (pr-str bad))))

(deftest config-defaults-and-parse
  (let [cfg (rc/parse (fx/json {"node" {"hostname" "p2p.example.com" "idle_stop_min" 0 "max_active_hosts" 0}
                                "apps" {"a" {"port" 9100 "seed" vector-seed "hosts" ["A.example.com" "*.w.ro"] "origins" []
                                             "limits" {"max_reservations" 5 "circuit_data_mb" 0}}
                                        "gone" nil}}))]
    (is (= ["a"] (keys (:apps cfg))))
    (is (= 9100 (get-in cfg [:apps "a" :port])))
    (is (= 5 (rc/max-reservations (get-in cfg [:apps "a" :limits]))))
    (is (= (* 512 1048576) (rc/circuit-data-bytes {})))
    (is (= 3600000 (rc/circuit-duration-ms {})))
    (is (= 64 (rc/max-circuits {})))
    (is (= 20 (rc/max-conns-per-ip {})))
    (is (= (* 15 60000) (rc/idle-stop-ms {})))
    (is (= 128 (rc/max-active-hosts {} (* 4 1024 1024 1024))) "a quarter of 4 GiB over 8 MiB")
    (is (= 8 (rc/max-active-hosts {} (* 64 1024 1024))) "floored at 8")
    (is (= 3 (rc/max-active-hosts {:max-active-hosts 3} 0)))
    (is (= (* 4 262144) (rc/byte-burst {})))
    (is (= 65536 (rc/byte-burst {:max-bytes-per-sec 10})) "floored at 64 KiB")
    (is (= ["/dns4/a.example.com/tcp/443/tls/ws"] (rc/announce-addrs (get-in cfg [:apps "a" :hosts]))) "wildcards skipped")
    (is (thrown? js/Error (rc/parse (fx/json {"apps" {"a" {"port" "9100"}}}))))))

;; ---------------------------------------------------------------------------
;; The front door against a fake upstream
;; ---------------------------------------------------------------------------

(defn- echo-upstream
  "A loopback TCP server recording what it receives (:received atom of
   strings) and echoing it back."
  []
  (let [received (atom "")
        server (b/tcp-server (fn [sock] ((:on-data! sock) (fn [chunk] (swap! received str (b/bytes->string chunk)) ((:write! sock) chunk)))))]
    (p/let [port (b/listen! server "127.0.0.1" 0)]
      {:port port :received received :close! #(b/close-server! server)})))

(defn- raw-request
  "Sends TEXT to 127.0.0.1:PORT and resolves to everything answered
   within WAIT-MS (or until the server closes)."
  [port text wait-ms]
  (p/let [sock (b/tcp-connect! "127.0.0.1" port 2000)]
    (p/create (fn [resolve _]
                (let [got (atom "")]
                  ((:on-data! sock) (fn [chunk] (swap! got str (b/bytes->string chunk))))
                  ((:on-close! sock) (fn [_] (resolve @got)))
                  ((:write! sock) (b/->bytes text))
                  (b/after! wait-ms (fn [] ((:destroy! sock)) (resolve @got))))))))

(def upgrade-head
  (str "GET / HTTP/1.1\r\nHost: chat.example.com\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
       "Origin: https://ok.example\r\nX-Real-IP: 9.9.9.9\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"))

(deftest front-door-gates-and-splices
  (async done
    (let [tracked (atom [])
          over-cap (atom false)
          cfg (atom {:id "a" :origins ["https://ok.example"] :limits {:max-conns-per-ip 1}})]
      (fx/done-after
       (p/let [up (echo-upstream)
               fd (front/make-front {:cfg-fn (fn [] @cfg)
                                     :dial (fn [] (if @over-cap
                                                    (p/rejected (ex-info "cap" {:ap2p-services/over-cap true}))
                                                    (b/tcp-connect! "127.0.0.1" (:port up) 2000)))
                                     :track (fn [d] (swap! tracked conj d))
                                     :log (fn [& _])})
               {:keys [port close!]} (front/bind! fd 0)
               not-upgrade (raw-request port "GET / HTTP/1.1\r\nHost: x\r\n\r\n" 500)
               _ (is (str/starts-with? not-upgrade "HTTP/1.1 404 Not Found"))
               bad-origin (raw-request port (str/replace upgrade-head "https://ok.example" "https://evil.example") 500)
               _ (is (str/starts-with? bad-origin "HTTP/1.1 403 Forbidden"))
               no-origin (raw-request port (str/replace upgrade-head "Origin: https://ok.example\r\n" "") 500)
               _ (is (str/starts-with? no-origin "HTTP/1.1 403 Forbidden") "a missing Origin fails a set allowlist")
               _ (reset! over-cap true)
               capped (raw-request port upgrade-head 500)
               _ (is (str/starts-with? capped "HTTP/1.1 503 Service Unavailable"))
               _ (reset! over-cap false)
               ;; a spliced connection: the head replayed verbatim, bytes echoed
               sock (b/tcp-connect! "127.0.0.1" port 2000)
               got (atom "")
               _ ((:on-data! sock) (fn [chunk] (swap! got str (b/bytes->string chunk))))
               _ ((:write! sock) (b/->bytes (str upgrade-head "extra-bytes")))
               _ (fx/wait-for #(str/includes? @got "extra-bytes"))
               _ (is (= (str upgrade-head "extra-bytes") @(:received up)) "the head and the bytes behind it, verbatim")
               _ (is (= [1] @tracked))
               second-conn (raw-request port upgrade-head 300)
               _ (is (str/starts-with? second-conn "HTTP/1.1 429 Too Many Requests") "one connection per address")
               _ ((:destroy! sock))
               _ (fx/wait-for #(= [1 -1] @tracked))
               third (raw-request port upgrade-head 300)]
         (is (not (str/starts-with? third "HTTP/1.1 429")) "the slot came back")
         (p/do (close!) ((:close! up))))
       done))))

(deftest splice-throttles-to-the-bucket
  (async done
    (fx/done-after
     (p/let [up (echo-upstream)
             fd (front/make-front {:cfg-fn (fn [] {:id "a" :origins [] :limits {:max-bytes-per-sec 20000}})
                                   :dial (fn [] (b/tcp-connect! "127.0.0.1" (:port up) 2000))
                                   :log (fn [& _])})
             {:keys [port close!]} (front/bind! fd 0)
             sock (b/tcp-connect! "127.0.0.1" port 2000)
             got (atom 0)
             _ ((:on-data! sock) (fn [chunk] (swap! got + (b/byte-length chunk))))
             payload (apply str (repeat 160000 "z"))
             start (b/now-ms)
             _ ((:write! sock) (b/->bytes (str (str/replace upgrade-head "Origin: https://ok.example\r\n" "") payload)))
             _ (fx/wait-for #(>= @got 160000) 10000)
             elapsed (- (b/now-ms) start)]
       ;; burst 80000 at 20000/s: 160 kB less the burst is 4 s at the rate
       ;; (each direction has its own bucket; the echo crosses both)
       (is (>= elapsed 3000) (str "throttled, took " elapsed " ms"))
       ((:destroy! sock))
       (p/do (close!) ((:close! up))))
     done)))

;; ---------------------------------------------------------------------------
;; The manager with real libp2p hosts
;; ---------------------------------------------------------------------------

(defn- free-port []
  (let [s (b/tcp-server (fn [_]))]
    (p/let [port (b/listen! s "127.0.0.1" 0) _ (b/close-server! s)] port)))

(defn- relay-config [apps node]
  {:node (merge {:hostname "p2p.example.com"} node)
   :apps (into {} (map (fn [[id m]] [id (merge {:id id :hosts ["chat.example.com"] :origins [] :limits {}} m)])) apps)})

(deftest relay-end-to-end-through-the-front-door
  (async done
    (let [m (manager/make-manager {:start-host libp2p/start-host! :log (fn [& _])})]
      (fx/done-after
       (p/let [port (free-port)
               _ (manager/apply-config! m (relay-config {"a" {:port port :seed vector-seed}} {}))
               _ (is (= {:apps 1 :hosts-running 0 :conns 0 :reservations 0 :per-app {"a" {:peer-id vector-peer-id :running false :conns 0}}} (manager/snapshot m))
                     "the host stays lazy")
               relay-addr (str "/ip4/127.0.0.1/tcp/" port "/ws/p2p/" vector-peer-id)
               listener (libp2p/test-peer!)
               dialer (libp2p/test-peer!)
               _ ((:dial! listener) relay-addr)
               _ ((:reserve! listener) relay-addr)
               _ (fx/wait-for #(some (fn [a] (str/includes? a "/p2p-circuit/")) ((:addrs listener))) 5000)
               _ (is (some #(= % (str "/dns4/chat.example.com/tcp/443/tls/ws/p2p/" vector-peer-id "/p2p-circuit/p2p/" (:peer-id listener))) ((:addrs listener)))
                     "the relay announces the app's public multiaddr")
               circuit (str relay-addr "/p2p-circuit/p2p/" (:peer-id listener))
               rtt ((:dial! dialer) circuit)
               _ (is (str/includes? rtt "/p2p-circuit/"))
               ms ((:ping! dialer) circuit)
               _ (is (number? ms) "a ping crosses the circuit")
               snap (manager/snapshot m)
               _ (is (= 1 (:hosts-running snap)))
               _ (is (= 1 (:reservations snap)))
               _ (is (= 2 (:conns snap)) "both peers' connections are spliced")
               health (manager/health-response m "0.1.0" {:method "GET" :path "/healthz"})
               _ (is (= {"apps" 1 "circuits" 0 "conns" 2 "hosts_running" 1 "ok" true
                         "per_app" {"a" {"peer_id" vector-peer-id "running" true "conns" 2}} "reservations" 1 "version" "0.1.0"}
                        (b/json-parse (:body health))))
               _ ((:stop! listener))
               _ ((:stop! dialer))
               _ (fx/wait-for #(zero? (:conns (manager/snapshot m))) 5000)
               _ (manager/reap-once! m (+ (b/now-ms) (* 16 60000)))]
         (is (= 0 (:hosts-running (manager/snapshot m))) "an idle host is stopped")
         (manager/close-all! m))
       done))))

(deftest hot-reload-restarts-only-what-changed-and-the-cap-answers-503
  (async done
    (let [starts (atom [])
          m (manager/make-manager {:start-host (fn [app-fn] (swap! starts conj (:seed (app-fn))) (libp2p/start-host! app-fn)) :log (fn [& _])})
          other-seed (apply str (repeat 32 "bb"))]
      (fx/done-after
       (p/let [pa (free-port)
               pb (free-port)
               cfg (relay-config {"a" {:port pa :seed vector-seed} "b" {:port pb :seed other-seed}} {:max-active-hosts 1})
               _ (manager/apply-config! m cfg)
               peer (libp2p/test-peer!)
               _ ((:dial! peer) (str "/ip4/127.0.0.1/tcp/" pa "/ws/p2p/" vector-peer-id))
               capped (raw-request pb upgrade-head 1000)
               _ (is (str/starts-with? capped "HTTP/1.1 503") "the second host would pass the node's cap")
               _ (manager/apply-config! m (assoc-in cfg [:apps "a" :hosts] ["chat.example.com" "new.example.com"]))
               _ (is (= [vector-seed] @starts) "a hostname change is applied live")
               _ (is (= 1 (:conns (manager/snapshot m))) "and keeps the live connection")
               _ (manager/apply-config! m (assoc-in cfg [:apps "a" :seed] other-seed))
               _ (is (= (rc/peer-id-from-seed other-seed) (get-in (manager/snapshot m) [:per-app "a" :peer-id])))
               _ (is (false? (get-in (manager/snapshot m) [:per-app "a" :running])) "a seed change stops the host")
               _ (manager/apply-config! m (update cfg :apps dissoc "b"))
               _ (is (= ["a"] (keys (:per-app (manager/snapshot m)))))
               refused (p/catch (b/tcp-connect! "127.0.0.1" pb 1000) (fn [_] :refused))]
         (is (= :refused refused) "a removed app's front door is closed")
         ((:stop! peer))
         (manager/close-all! m))
       done))))
