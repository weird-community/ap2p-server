(ns ap2p-services.pin-test
  (:require [cljs.test :refer [deftest is async]]
            [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.mailbox-auth :as mb-auth]
            [ap2p-services.mailbox-server :as mb-server]
            [ap2p-services.pin-auth :as pin-auth]
            [ap2p-services.pin-config :as pc]
            [ap2p-services.pin-server :as pin-server]
            [ap2p-services.pin-store :as pin-store]
            [ap2p-services.server-config :as sc]
            [ap2p-services.unified-server :as unified]))

(def ^:private fs (js/require "node:fs"))
(def ^:private os (js/require "node:os"))
(def ^:private path (js/require "node:path"))

(defn- tmp-dir [] (.mkdtempSync fs (.join path (.tmpdir os) "ap2p-pin-test-")))

(deftest pin-auth-domain-separation
  (let [mb-sec (sc/derive-mailbox-secret "super-long-test-master-secret-32-bytes!!")
        pin-sec (sc/derive-pin-secret "super-long-test-master-secret-32-bytes!!")
        now 1000
        mb-tok (let [m (str (+ now 3600) ":app1:abcd:")]
                 (str m "." (b/hmac-sha256-base64 mb-sec (str mb-auth/+token-domain+ m))))
        p-tok (pin-auth/mint-token pin-sec (+ now 3600) "app1" "abcd")
        rw-tok (pin-auth/mint-token pin-sec (+ now 3600) "app1" "abcd" "rw")
        rwd-tok (pin-auth/mint-token pin-sec (+ now 3600) "app1" "abcd" "rwd")]
    (is (not= mb-sec pin-sec))
    (is (nil? (pin-auth/verify-token p-tok pin-sec "app1" now true)))
    (is (nil? (pin-auth/verify-token rwd-tok pin-sec "app1" now true)))
    (is (nil? (pin-auth/verify-token rw-tok pin-sec "app1" now false)))
    (is (= :insufficient-scope (pin-auth/verify-token rw-tok pin-sec "app1" now true)))
    (is (= :bad-token (:error (pin-auth/parse-token (pin-auth/mint-token pin-sec (+ now 3600) "app1" "abcd" "admin") pin-sec))))
    (is (= :wrong-app (pin-auth/verify-token p-tok pin-sec "app2" now)))
    (is (= :expired (pin-auth/verify-token p-tok pin-sec "app1" (+ now 3600))))
    (is (some? (pin-auth/verify-token mb-tok pin-sec "app1" now)))
    (is (some? (mb-auth/parse-token p-tok mb-sec)))))

(deftest pin-sidekick-car-verify-auth-evict-and-suspend
  (async done
    (let [dir (tmp-dir)
          clock (atom 1000000000000)
          now-fn (fn [] @clock)
          cfg-json (.stringify js/JSON
                               #js {"secret" "super-long-test-master-secret-32-bytes!!"
                                    "apps" #js {"app1" #js {"hosts" #js ["app1.example.org"]
                                                            "origins" #js ["https://app1.example.org"]
                                                            "relay" #js {"enabled" false}
                                                            "pins" #js {"enabled" true
                                                                        "open_mint" true
                                                                        "limits" #js {"ttl_hours" 1
                                                                                      "max_mb" 1
                                                                                      "max_car_mb" 1}}}}})
          reg (c/registry {:path "" :parse #(sc/parse % {}) :empty sc/empty-config})
          _ (c/install! reg (sc/parse cfg-json {}))
          node (unified/make-node dir reg {:now-ms now-fn :log (fn [& _] nil)})
          mk-req (fn [method p headers body-buf]
                   (let [r {:method method :path p :raw-path p :host "app1.example.org" :remote-ip "127.0.0.1" :query {} :headers headers}]
                     (unified/route-http node "0.1.0" r (fn [_ & _] (p/resolved {:bytes (or body-buf (js/Buffer.alloc 0)) :over? false})))))
          owner-tok (pin-auth/mint-token (sc/derive-pin-secret "super-long-test-master-secret-32-bytes!!")
                                         (+ (js/Math.floor (/ @clock 1000)) 3600)
                                         "app1" "deadbeef" "rwd")
          b1 (js/Buffer.from "block-one-hello")
          c1 (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes b1))
          car (pin-store/pack-car c1 [{:cid c1 :data b1}])
          bad-car (js/Buffer.from car)
          _ (aset bad-car (dec (.-length bad-car)) (bit-xor (aget bad-car (dec (.-length bad-car))) 1))]
      (-> (p/let [disc-r (mk-req "GET" "/.well-known/ap2p" {} nil)
                  disc (js->clj (.parse js/JSON (:body disc-r)))
                  _ (is (= 200 (:status disc-r)))
                  _ (is (false? (get-in disc ["pins" "announce"])))
                  _ (is (= "https://app1.example.org/pins/v1" (get-in disc ["pins" "endpoint"])))

                  mint-r (mk-req "GET" "/pin-credentials" {"origin" "https://app1.example.org"} nil)
                  tok (get (js->clj (.parse js/JSON (:body mint-r))) "token")
                  _ (is (= 200 (:status mint-r)))
                  _ (is (string? tok))

                  ;; Unauthenticated reads & writes MUST be rejected.
                  unauth-get (mk-req "GET" (str "/pins/v1/car/" c1) {} nil)
                  unauth-post (mk-req "POST" "/pins/v1/car" {} car)
                  _ (is (= 401 (:status unauth-get)))
                  _ (is (= 401 (:status unauth-post)))

                  ;; Content-Length pre-check returns 413 with Connection: close.
                  big-cl (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok) "content-length" "99999999"} nil)
                  _ (is (= 413 (:status big-cl)))
                  _ (is (= "close" (get-in big-cl [:headers "Connection"])))

                  ;; Empty block, duplicate CID, and missing root CAR MUST be rejected.
                  empty-blk (js/Buffer.alloc 0)
                  empty-cid (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes empty-blk))
                  empty-car (pin-store/pack-car empty-cid [{:cid empty-cid :data empty-blk}])
                  empty-car-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} empty-car)
                  _ (is (= 400 (:status empty-car-r)))
                  dup-car (pin-store/pack-car c1 [{:cid c1 :data b1} {:cid c1 :data b1}])
                  dup-car-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} dup-car)
                  _ (is (= 400 (:status dup-car-r)))
                  b2 (js/Buffer.from "block-two-other")
                  c2 (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes b2))
                  missing-root-car (pin-store/pack-car c1 [{:cid c2 :data b2}])
                  missing-root-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} missing-root-car)
                  _ (is (= 400 (:status missing-root-r)))
                  empty-blk-r (mk-req "PUT" (str "/pins/v1/blocks/" empty-cid) {"authorization" (str "Bearer " tok)} empty-blk)
                  _ (is (= 400 (:status empty-blk-r)))

                  ;; /pin-credentials carries no-store and nosniff.
                  _ (is (= "private, no-store" (get-in mint-r [:headers "Cache-Control"])))
                  _ (is (= "nosniff" (get-in mint-r [:headers "X-Content-Type-Options"])))

                  ;; Tampered CAR MUST be rejected (storing nothing).
                  bad-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} bad-car)
                  _ (is (= 400 (:status bad-r)))
                  miss-r (mk-req "GET" (str "/pins/v1/car/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (= 404 (:status miss-r)))

                  ;; Open-minted token is rw-scoped (cannot DELETE or overwrite with different blocks).
                  _ (is (= "rw" (:scope (pin-auth/parse-token tok (sc/derive-pin-secret "super-long-test-master-secret-32-bytes!!")))))

                  ;; Valid CAR upload + download + nosniff/no-store headers + overhead accounting.
                  ok-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} car)
                  _ (is (= 201 (:status ok-r)))
                  _ (is (> (pin-store/size (pin-server/store-of (:pin-manager node) "app1")) (.-length b1)))
                  get-r (mk-req "GET" (str "/pins/v1/car/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (= 200 (:status get-r)))
                  _ (is (= "nosniff" (get-in get-r [:headers "X-Content-Type-Options"])))
                  _ (is (= "private, no-store" (get-in get-r [:headers "Cache-Control"])))
                  _ (is (true? (.equals car (:body get-r))))
                  ;; Read holds inflight reservation until :on-close runs (and releases idempotently).
                  _ (is (= 1 (:total @(:inflight (:pin-manager node)))))
                  _ ((:on-close get-r))
                  _ ((:on-close get-r))
                  _ (is (= 0 (:total @(:inflight (:pin-manager node)))))

                  ;; rw token cannot overwrite/replace existing pin with a different block set.
                  ^js full-car (pin-store/pack-car c1 [{:cid c1 :data b1} {:cid c2 :data b2}])
                  rw-overwrite-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} full-car)
                  _ (is (= 409 (:status rw-overwrite-r)))
                  _ (is (= "pin_exists" (get (js->clj (.parse js/JSON (:body rw-overwrite-r))) "error")))

                  ;; Re-uploading identical block set with rw token still dedupes (200).
                  rw-dedup-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} car)
                  _ (is (= 200 (:status rw-dedup-r)))
                  _ (is (true? (get (js->clj (.parse js/JSON (:body rw-dedup-r))) "deduped")))

                  ;; rwd owner token repairs/replaces missing blocks instead of silent no-op.
                  repair-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " owner-tok)} full-car)
                  _ (is (= 201 (:status repair-r)))
                  repaired-get (mk-req "GET" (str "/pins/v1/car/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (true? (.equals full-car (:body repaired-get))))
                  _ ((:on-close repaired-get))

                  ;; Different block set of same length must NOT dedupe.
                  _ (swap! clock + 65000)
                  b3 (js/Buffer.from "block-three-alt")
                  c3 (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes b3))
                  alt-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " owner-tok)}
                                (pin-store/pack-car c1 [{:cid c1 :data b1} {:cid c3 :data b3}]))
                  _ (is (= 201 (:status alt-r)))
                  _ (is (false? (get (js->clj (.parse js/JSON (:body alt-r))) "deduped")))

                  ;; Re-uploading same block set in different order must NOT dedupe.
                  rw-order-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)}
                                     (pin-store/pack-car c1 [{:cid c3 :data b3} {:cid c1 :data b1}]))
                  _ (is (= 409 (:status rw-order-r)))

                  ;; Multi-root CAR header rejected.
                  multi-hdr (js/Buffer.from (clj->js (concat [0xa2 0x65 0x72 0x6f 0x6f 0x74 0x73 0x82
                                                              0xd8 42 0x58 37 0x00]
                                                             (array-seq (pin-store/cidv1-from-base32 c1))
                                                             [0xd8 42 0x58 37 0x00]
                                                             (array-seq (pin-store/cidv1-from-base32 c2))
                                                             [0x67 0x76 0x65 0x72 0x73 0x69 0x6f 0x6e 0x01])))
                  multi-car (js/Buffer.concat #js [(js/Buffer.from #js [(.-length multi-hdr)]) multi-hdr])
                  multi-r (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " owner-tok)} multi-car)
                  _ (is (= 400 (:status multi-r)))

                  ;; Head + block + inspect + healthz metrics + rw delete denied + owner delete ok.
                  head-r (mk-req "HEAD" (str "/pins/v1/blocks/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (= 200 (:status head-r)))
                  info-r (mk-req "GET" (str "/pins/v1/pins/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (= 200 (:status info-r)))
                  _ (is (= c1 (get (js->clj (.parse js/JSON (:body info-r))) "cid")))
                  hz-r (pin-server/route (:pin-manager node) "0.1.0"
                                         {:method "GET" :path "/healthz" :raw-path "/healthz"
                                          :host "app1.example.org" :remote-ip "127.0.0.1" :query {} :headers {}}
                                         (fn [_ & _] (p/resolved {:bytes (js/Buffer.alloc 0) :over? false})))
                  hz (js->clj (.parse js/JSON (:body hz-r)))
                  _ (is (true? (get hz "ok")))
                  _ (is (pos? (get-in hz ["metrics" "uploads_car"])))
                  _ (is (pos? (get-in hz ["metrics" "downloads_car"])))
                  del-rw-r (mk-req "DELETE" (str "/pins/v1/pins/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (= 403 (:status del-rw-r)))
                  _ (is (= "token_out_of_scope" (get (js->clj (.parse js/JSON (:body del-rw-r))) "error")))
                  del-r (mk-req "DELETE" (str "/pins/v1/pins/" c1) {"authorization" (str "Bearer " owner-tok)} nil)
                  _ (is (= 200 (:status del-r)))
                  gone-r (mk-req "HEAD" (str "/pins/v1/blocks/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (= 404 (:status gone-r)))

                  ;; Client abort during upload is charged and releases its in-flight slot.
                  abort-r (pin-server/route (:pin-manager node) "0.1.0"
                                            {:method "POST" :path "/pins/v1/car" :raw-path "/pins/v1/car"
                                             :host "app1.example.org" :remote-ip "127.0.0.1" :query {}
                                             :headers {"authorization" (str "Bearer " tok) "content-length" "512"}}
                                            (fn [_ & _] (p/rejected (js/Error. "socket reset"))))
                  _ (is (= 400 (:status abort-r)))
                  _ (is (zero? (:total @(:inflight (:pin-manager node)))))

                  ;; Timeout during upload returns 408, charges reserve when < 64 KiB received (or received when >= 64 KiB), and releases slot.
                  to-r (pin-server/route (:pin-manager node) "0.1.0"
                                         {:method "POST" :path "/pins/v1/car" :raw-path "/pins/v1/car"
                                          :host "app1.example.org" :remote-ip "127.0.0.9" :query {}
                                          :headers {"authorization" (str "Bearer " tok) "content-length" "512"}}
                                         (fn [_ & _] (p/resolved {:bytes (js/Buffer.alloc 0) :received 0 :over? false :timeout? true})))
                  _ (is (= 408 (:status to-r)))
                  _ (is (= "body_timeout" (get (js->clj (.parse js/JSON (:body to-r))) "error")))
                  _ (is (= "close" (get-in to-r [:headers "Connection"])))
                  _ (is (zero? (:total @(:inflight (:pin-manager node)))))
                  _ (is (= 512 (:curr (get @(:events (get-in (:pin-manager node) [:byte-limiters :upload-ip-bytes])) "app1|127.0.0.9"))))
                  to-partial-r (pin-server/route (:pin-manager node) "0.1.0"
                                                 {:method "POST" :path "/pins/v1/car" :raw-path "/pins/v1/car"
                                                  :host "app1.example.org" :remote-ip "127.0.0.10" :query {}
                                                  :headers {"authorization" (str "Bearer " tok) "content-length" "1048576"}}
                                                 (fn [_ & _] (p/resolved {:bytes (js/Buffer.alloc 0) :received 131072 :over? false :timeout? true})))
                  _ (is (= 408 (:status to-partial-r)))
                  _ (is (= 131072 (:curr (get @(:events (get-in (:pin-manager node) [:byte-limiters :upload-ip-bytes])) "app1|127.0.0.10"))))

                  ;; Suspend preserves while refusing 402 (including /pin-credentials); disable purges data.
                  _ (mk-req "POST" "/pins/v1/car" {"authorization" (str "Bearer " tok)} car)
                  sus-cfg (.stringify js/JSON
                                      #js {"secret" "super-long-test-master-secret-32-bytes!!"
                                           "apps" #js {"app1" #js {"hosts" #js ["app1.example.org"]
                                                                   "origins" #js ["https://app1.example.org"]
                                                                   "suspended" true
                                                                   "relay" #js {"enabled" false}
                                                                   "pins" #js {"enabled" true "open_mint" true}}}})
                  _ ((:apply! node) (sc/parse sus-cfg {}))
                  sus-r (mk-req "GET" (str "/pins/v1/car/" c1) {"authorization" (str "Bearer " tok)} nil)
                  _ (is (= 402 (:status sus-r)))
                  sus-mint (mk-req "GET" "/pin-credentials" {"origin" "https://app1.example.org"} nil)
                  _ (is (= 402 (:status sus-mint)))
                  _ (is (pos? (pin-store/size (pin-server/store-of (:pin-manager node) "app1"))))

                  ;; Disabling pins does NOT touch co-existing mailbox sqlite db.
                  both-cfg (.stringify js/JSON
                                       #js {"secret" "super-long-test-master-secret-32-bytes!!"
                                            "apps" #js {"app1" #js {"hosts" #js ["app1.example.org"]
                                                                    "origins" #js ["https://app1.example.org"]
                                                                    "relay" #js {"enabled" false}
                                                                    "mailbox" #js {"enabled" true "open_mint" true}
                                                                    "pins" #js {"enabled" true "open_mint" true}}}})
                  _ ((:apply! node) (sc/parse both-cfg {}))
                  mb-db-path (.join path dir "app1" "mailbox.sqlite")
                  _ (is (some? (b/stat mb-db-path)))

                  off-cfg (.stringify js/JSON
                                      #js {"secret" "super-long-test-master-secret-32-bytes!!"
                                           "apps" #js {"app1" #js {"hosts" #js ["app1.example.org"]
                                                                   "origins" #js ["https://app1.example.org"]
                                                                   "relay" #js {"enabled" false}
                                                                   "mailbox" #js {"enabled" true "open_mint" true}
                                                                   "pins" #js {"enabled" false}}}})
                  _ ((:apply! node) (sc/parse off-cfg {}))
                  _ (is (empty? @(:stores (:pin-manager node))))
                  _ (is (some? (b/stat mb-db-path)))])
          (p/finally (fn [_ _]
                       (pin-server/close-all! (:pin-manager node))
                       (mb-server/close-all! (:mb-manager node))
                       (b/rm-rf! dir)
                       (done)))))))

(deftest pin-server-store-error-propagates-and-car-cap-clamps
  (async done
    (let [dir (tmp-dir)
          clock (atom 1000000000000)
          now-fn (fn [] @clock)
          cfg-json (.stringify js/JSON
                               #js {"secret" "super-long-test-master-secret-32-bytes!!"
                                    "apps" #js {"app64" #js {"hosts" #js ["app64.example.org"]
                                                             "origins" #js ["https://app64.example.org"]
                                                             "relay" #js {"enabled" false}
                                                             "pins" #js {"enabled" true
                                                                         "open_mint" true
                                                                         "limits" #js {"ttl_hours" 1
                                                                                       "max_mb" 512
                                                                                       "max_car_mb" 128}}}}})
          parsed (sc/parse cfg-json {})
          _ (is (= (* 64 1048576) (pc/max-car-bytes (get-in parsed [:pins :apps "app64" :limits]))))
          reg (c/registry {:path "" :parse #(sc/parse % {}) :empty sc/empty-config})
          _ (c/install! reg parsed)
          node (unified/make-node dir reg {:now-ms now-fn :log (fn [& _] nil)})
          b1 (js/Buffer.from "store-error-block")
          c1 (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes b1))
          car (pin-store/pack-car c1 [{:cid c1 :data b1}])
          orig-store-car pin-store/store-car!
          orig-store-blk pin-store/store-block!]
      (-> (p/let [mint-r (unified/route-http node "0.1.0"
                                             {:method "GET" :path "/pin-credentials" :raw-path "/pin-credentials"
                                              :host "app64.example.org" :remote-ip "127.0.0.1" :query {}
                                              :headers {"origin" "https://app64.example.org"}}
                                             (fn [_ & _] (p/resolved {:bytes (js/Buffer.alloc 0) :over? false})))
                  tok (get (js->clj (.parse js/JSON (:body mint-r))) "token")
                  _ (is (= 200 (:status mint-r)))

                  ;; 64 MiB Content-Length must pass inflight admission when pin_max_car_mb is clamped to 64.
                  admit-r (pin-server/route (:pin-manager node) "0.1.0"
                                            {:method "POST" :path "/pins/v1/car" :raw-path "/pins/v1/car"
                                             :host "app64.example.org" :remote-ip "127.0.0.2" :query {}
                                             :headers {"authorization" (str "Bearer " tok)
                                                       "content-length" (str (* 64 1048576))}}
                                            (fn [_ & _] (p/resolved {:bytes (js/Buffer.alloc 0) :over? false})))
                  _ (is (= 400 (:status admit-r)))
                  _ (is (str/includes? (:body admit-r) "empty_body"))
                  _ (is (zero? (:total @(:inflight (:pin-manager node)))))

                  ;; A single 64 MiB CAR in flight must NOT starve concurrent block PUTs on the same app.
                  [car-release entered-p car-p]
                  (let [rel (atom nil)
                        ent (atom nil)
                        ep (js/Promise. (fn [res] (reset! ent res)))
                        cp (pin-server/route (:pin-manager node) "0.1.0"
                                             {:method "POST" :path "/pins/v1/car" :raw-path "/pins/v1/car"
                                              :host "app64.example.org" :remote-ip "127.0.0.5" :query {}
                                              :headers {"authorization" (str "Bearer " tok)
                                                        "content-length" (str (* 64 1048576))}}
                                             (fn [_ & _]
                                               (@ent true)
                                               (js/Promise. (fn [res] (reset! rel #(res {:bytes (js/Buffer.alloc 0) :over? false}))))))]
                    [rel ep cp])
                  _ entered-p
                  blk-ok (pin-server/route (:pin-manager node) "0.1.0"
                                           {:method "PUT" :path (str "/pins/v1/blocks/" c1) :raw-path (str "/pins/v1/blocks/" c1)
                                            :host "app64.example.org" :remote-ip "127.0.0.6" :query {}
                                            :headers {"authorization" (str "Bearer " tok)
                                                      "content-length" (str (.-length b1))}}
                                           (fn [_ & _] (p/resolved {:bytes b1 :over? false})))
                  _ (is (= 201 (:status blk-ok)))
                  _ (@car-release)
                  _ car-p
                  _ (is (zero? (:total @(:inflight (:pin-manager node)))))

                  ;; Unexpected store-car! rejection must NOT be turned into 400 upload_aborted.
                  _ (set! pin-store/store-car!
                          (fn
                            ([_ _ _ _] (p/rejected (js/Error. "sqlite_io_failure")))
                            ([_ _ _ _ _] (p/rejected (js/Error. "sqlite_io_failure")))))
                  car-err (atom nil)
                  _ (-> (pin-server/route (:pin-manager node) "0.1.0"
                                          {:method "POST" :path "/pins/v1/car" :raw-path "/pins/v1/car"
                                           :host "app64.example.org" :remote-ip "127.0.0.3" :query {}
                                           :headers {"authorization" (str "Bearer " tok)}}
                                          (fn [_ & _] (p/resolved {:bytes car :over? false})))
                        (p/catch (fn [e] (reset! car-err (ex-message e)))))
                  _ (set! pin-store/store-car! orig-store-car)
                  _ (is (= "sqlite_io_failure" @car-err))
                  _ (is (zero? (:total @(:inflight (:pin-manager node)))))

                  ;; Unexpected store-block! rejection must NOT be turned into 400 upload_aborted.
                  _ (set! pin-store/store-block! (fn [& _] (p/rejected (js/Error. "sqlite_disk_full"))))
                  blk-err (atom nil)
                  _ (-> (pin-server/route (:pin-manager node) "0.1.0"
                                          {:method "PUT" :path (str "/pins/v1/blocks/" c1) :raw-path (str "/pins/v1/blocks/" c1)
                                           :host "app64.example.org" :remote-ip "127.0.0.4" :query {}
                                           :headers {"authorization" (str "Bearer " tok)}}
                                          (fn [_ & _] (p/resolved {:bytes b1 :over? false})))
                        (p/catch (fn [e] (reset! blk-err (ex-message e)))))
                  _ (set! pin-store/store-block! orig-store-blk)
                  _ (is (= "sqlite_disk_full" @blk-err))
                  _ (is (zero? (:total @(:inflight (:pin-manager node)))))])
          (p/finally (fn [_ _]
                       (set! pin-store/store-car! orig-store-car)
                       (set! pin-store/store-block! orig-store-blk)
                       (pin-server/close-all! (:pin-manager node))
                       (mb-server/close-all! (:mb-manager node))
                       (b/rm-rf! dir)
                       (done)))))))

(deftest allow-bytes-does-not-poison-window-on-reject
  (let [clk (atom 1000)
        lim (#'pin-server/byte-window-limiter 60000 #(deref clk))]
    (is (true? (#'pin-server/bytes-available? lim "k" 60 100)))
    (#'pin-server/record-bytes! lim "k" 60)
    (is (false? (#'pin-server/bytes-available? lim "k" 80 100)))
    (is (true? (#'pin-server/bytes-available? lim "k" 40 100)))
    (#'pin-server/record-bytes! lim "k" 40)
    (is (false? (#'pin-server/bytes-available? lim "k" 1 100)))))

(deftest manifest-commit-cross-mode-and-exact-car-size
  (async done
    (let [dir (tmp-dir)
          clock (atom 1700000000000)
          now-fn (fn [] @clock)
          secret "super-long-test-master-secret-32-bytes!!"
          pin-sec (sc/derive-pin-secret secret)
          cfg-json (.stringify js/JSON
                               #js {"secret" secret
                                    "apps" #js {"app-1" #js {"hosts" #js ["127.0.0.1"]
                                                             "origins" #js []
                                                             "relay" #js {"enabled" false}
                                                             "pins" #js {"enabled" true
                                                                         "open_mint" true
                                                                         "limits" #js {"ttl_hours" 1
                                                                                       "max_mb" 4
                                                                                       "max_car_mb" 1}}}}})
          reg (c/registry {:path "" :parse #(sc/parse % {}) :empty sc/empty-config})
          _ (c/install! reg (sc/parse cfg-json {}))
          node (unified/make-node dir reg {:now-ms now-fn :log (fn [& _])})
          mgr (:pin-manager node)
          tok-rw (pin-auth/mint-token pin-sec (+ (js/Math.floor (/ @clock 1000)) 3600) "app-1" "aa" "rw")
          mk-req (fn [method p tok body-buf]
                   (pin-server/route mgr "0.1.0"
                                     {:method method :path p :raw-path p :host "127.0.0.1"
                                      :remote-ip "127.0.0.1" :query {}
                                      :headers (cond-> {"host" "127.0.0.1"}
                                                 tok (assoc "authorization" (str "Bearer " tok)))}
                                     (fn [_ & _] (p/resolved {:bytes (or body-buf (js/Buffer.alloc 0)) :over? false}))))
          b0 (js/Buffer.alloc 128 0x11)
          c0 (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes b0))
          mroot (.toString (js/Buffer.alloc 32 0x22) "base64url")
          m-bytes (js/Buffer.from (.stringify js/JSON #js {"v" 1 "chunk_size" 4096 "size" 112 "merkle_root" mroot "chunks" #js [c0]}) "utf8")
          m-cid (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes m-bytes))
          expected-car (pin-store/pack-car m-cid [{:cid m-cid :data m-bytes} {:cid c0 :data b0}])]
      (-> (p/let [miss-r (mk-req "POST" (str "/pins/v1/pins/" m-cid) tok-rw m-bytes)
                  _ (is (= 400 (:status miss-r)))
                  _ (is (= "missing_blocks" (get (b/json-parse (:body miss-r)) "error")))
                  put0 (mk-req "PUT" (str "/pins/v1/blocks/" c0) tok-rw b0)
                  _ (is (= 201 (:status put0)))
                  com1 (mk-req "POST" (str "/pins/v1/pins/" m-cid) tok-rw m-bytes)
                  _ (is (= 201 (:status com1)))
                  com2 (mk-req "POST" (str "/pins/v1/pins/" m-cid) tok-rw m-bytes)
                  _ (is (= 200 (:status com2)))
                  _ (is (true? (get (b/json-parse (:body com2)) "deduped")))
                  car-r (mk-req "GET" (str "/pins/v1/car/" m-cid) tok-rw nil)
                  _ (is (= 200 (:status car-r)))
                  _ (is (= (.-length expected-car) (.-length (:body car-r))))
                  _ (is (= 79000 (pin-server/slow-body-timeout-ms 65536)))])
          (p/finally (fn [_ _]
                       (pin-server/close-all! mgr)
                       (mb-server/close-all! (:mb-manager node))
                       (b/rm-rf! dir)
                       (done)))))))

(deftest pin-server-loopback-roundtrip
  (async done
    (let [dir (tmp-dir)
          cfg-json (.stringify js/JSON
                               #js {"secret" "super-long-test-master-secret-32-bytes!!"
                                    "apps" #js {"app-1" #js {"hosts" #js ["127.0.0.1"]
                                                             "origins" #js []
                                                             "relay" #js {"enabled" false}
                                                             "pins" #js {"enabled" true
                                                                         "open_mint" true
                                                                         "limits" #js {"ttl_hours" 1
                                                                                       "max_mb" 4
                                                                                       "max_car_mb" 1}}}}})
          reg (c/registry {:path "" :parse #(sc/parse % {}) :empty sc/empty-config})
          _ (c/install! reg (sc/parse cfg-json {}))
          node (unified/make-node dir reg {:log (fn [& _])})
          pin-sec (sc/derive-pin-secret "super-long-test-master-secret-32-bytes!!")
          tok (pin-auth/mint-token pin-sec (+ (js/Math.floor (/ (b/now-ms) 1000)) 3600) "app-1" "01020304" "rwd")
          b1 (js/Buffer.from "loopback-block")
          c1 (pin-store/cidv1-to-base32 (pin-store/cidv1-raw-bytes b1))
          car (pin-store/pack-car c1 [{:cid c1 :data b1}])]
      (-> (p/let [{:keys [port stop!]} (pin-server/start! (:pin-manager node) "0.1.0" "127.0.0.1" 0)
                  post-r (b/http-post! (str "http://127.0.0.1:" port "/pins/v1/car")
                                       {"Host" "127.0.0.1" "Authorization" (str "Bearer " tok) "Content-Type" "application/vnd.ipld.car"}
                                       car)
                  _ (is (= 201 (:status post-r)))
                  _ (stop!)
                  node2 (unified/make-node dir reg {:log (fn [& _])})
                  {:keys [port stop!]} (unified/start! node2 "0.1.0" "127.0.0.1" 0)
                  u-post-r (b/http-post! (str "http://127.0.0.1:" port "/pins/v1/car")
                                         {"Host" "127.0.0.1" "Authorization" (str "Bearer " tok) "Content-Type" "application/vnd.ipld.car"}
                                         car)
                  _ (is (= 200 (:status u-post-r)))
                  _ (stop!)
                  _ (pin-server/close-all! (:pin-manager node2))
                  _ (mb-server/close-all! (:mb-manager node2))])
          (p/finally (fn [_ _]
                       (pin-server/close-all! (:pin-manager node))
                       (mb-server/close-all! (:mb-manager node))
                       (b/rm-rf! dir)
                       (done)))))))

(deftest read-body-idle-timeout-and-respond-stalled-close
  (async done
    (let [events (js/require "node:events")
          keep (js/setTimeout (fn [] nil) 1000)
          ^js emitter (events.EventEmitter.)
          _ (set! (.-pause emitter) (fn [] nil))
          p1 (b/read-body emitter 1048576 5000 60)
          closed? (atom false)
          destroyed? (atom false)
          sock #js {:destroyed false}
          _ (set! (.-destroy sock) (fn [] (reset! destroyed? true) (set! (.-destroyed sock) true)))
          ^js res (events.EventEmitter.)
          _ (set! (.-socket res) sock)
          _ (set! (.-destroyed res) false)
          _ (set! (.-writableEnded res) false)
          _ (set! (.-setHeader res) (fn [_ _] nil))
          _ (set! (.-setTimeout res) (fn [ms cb] (when (and (pos? ms) cb) (js/setTimeout cb ms))))
          _ (set! (.-destroy res) (fn [] (set! (.-destroyed res) true) (.emit res "close")))
          _ (set! (.-end res) (fn [_] nil))
          _ (set! (.-req res) #js {:headers #js {"content-length" "10000"} :complete false})]
      (js/setTimeout (fn [] (.emit emitter "data" (js/Buffer.from "abcd"))) 15)
      (b/respond! res {:status 200 :headers {} :body "hello" :write-idle-ms 50 :write-timeout-ms 5000
                       :on-close #(reset! closed? true)})
      (-> (p/let [r1 p1
                  _ (is (true? (:timeout? r1)))
                  _ (is (= 4 (:received r1)))
                  _ (js/Promise. (fn [resolve] (js/setTimeout resolve 120)))
                  _ (is (true? @destroyed?))
                  _ (is (true? @closed?))
                  _ (is (= 30000 (pin-server/body-timeout-ms 0)))
                  _ (is (= 31000 (pin-server/body-timeout-ms (inc (* 30 65536)))))])
          (p/finally (fn [_ _] (js/clearTimeout keep) (done)))))))

(deftest unread-body-request-closes-socket
  (async done
    (let [net (js/require "node:net")
          dir (tmp-dir)
          cfg-json (.stringify js/JSON
                               #js {"secret" "super-long-test-master-secret-32-bytes!!"
                                    "apps" #js {"app-1" #js {"hosts" #js ["127.0.0.1"]
                                                             "origins" #js []
                                                             "relay" #js {"enabled" false}
                                                             "pins" #js {"enabled" true "open_mint" true}}}})
          reg (c/registry {:path "" :parse #(sc/parse % {}) :empty sc/empty-config})
          _ (c/install! reg (sc/parse cfg-json {}))
          node (unified/make-node dir reg {:log (fn [& _])})
          received (atom "")
          closed? (atom false)]
      (-> (p/let [{:keys [port stop!]} (unified/start! node "0.1.0" "127.0.0.1" 0)
                  _ (js/Promise.
                     (fn [resolve]
                       (let [^js sock (.connect net port "127.0.0.1")]
                         (.once sock "connect"
                                (fn [] (.write sock "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10000\r\n\r\n")))
                         (.on sock "data" (fn [^js d] (swap! received str (.toString d "utf8"))))
                         (.once sock "close" (fn [] (reset! closed? true) (resolve true)))
                         (js/setTimeout (fn [] (.destroy sock) (resolve false)) 1500))))
                  _ (is (str/includes? @received "200 OK"))
                  _ (is (re-find #"(?i)connection:\s*close" @received))
                  _ (is (true? @closed?))
                  _ (stop!)])
          (p/finally (fn [_ _]
                       (pin-server/close-all! (:pin-manager node))
                       (mb-server/close-all! (:mb-manager node))
                       (b/rm-rf! dir)
                       (done)))))))
