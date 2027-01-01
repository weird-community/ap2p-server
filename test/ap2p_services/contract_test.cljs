(ns ap2p-services.contract-test
  "The node agent's rendered files, as the agent's own suite pins them
  (test/fixtures/contract/), parse field by field into what each program
  enforces: the registries load the files from disk exactly as in
  production."
  (:require [cljs.test :refer [deftest is]]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.mailbox-config :as mc]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-hub :as hub]
            [ap2p-services.signal-server :as server]))

(defn- loaded [file parse empty]
  (let [reg (c/registry {:path (b/path-join "test" "fixtures" "contract" file) :parse parse :empty empty :log (fn [& _])})]
    (c/load! reg)
    reg))

(deftest signal-apps-json-field-by-field
  (let [reg (loaded "signal-apps.json" apps/parse apps/empty-config)
        cfg (c/current reg)
        full (get-in cfg [:apps "app-full"])
        bare (get-in cfg [:apps "app-bare"])
        node (:limits cfg)]
    (is (= {:secret "0123456789abcdef0123456789abcdef" :realm "example.com" :ttl 3600
            :urls ["stun:p2p.example.com:3478" "turn:p2p.example.com:3478?transport=udp" "turn:p2p.example.com:3478?transport=tcp"]}
           (:turn cfg)))
    (is (= {:messages-per-sec 120 :message-burst 500 :max-frame-bytes 131072 :app-messages-per-sec 9000 :node-messages-per-sec 20000 :max-conns-per-app 5000
            :upgrades-per-ip-per-sec 10 :max-refused-frames 50 :min-frame-charge-bytes 16 :peerjs-queue-messages 32
            :peerjs-queues-per-app 64}
           node))
    (is (= ["*.wild.customer.example" "chat.customer.example" "chat.example.com"] (:hosts full)))
    (is (= ["https://chat.example.com" "*.example.com"] (:origins full)))
    (is (= {:max-rooms 500 :max-room-peers 16 :max-conns-per-ip 20 :max-bytes-per-sec 262144 :messages-per-sec 60 :message-burst 90} (:limits full)))
    (is (= {:peer-id "12D3KooWRNu9R82AP62eXkL4qwc7FPoGeP7v6vKRGJAD2QFTGXmq"} (:relay full)))
    (is (= {:ttl-hours 72 :max-mb 512 :max-message-kb 128 :mint-ip-per-min 30 :mint-app-per-min 900 :open-mint false} (:mailbox full)))
    (is (nil? (:relay bare)))
    (is (nil? (:mailbox bare)))
    (is (= [60 90 131072] [(apps/messages-per-sec full node) (apps/message-burst full node) (apps/node-max-frame-bytes node)]))
    (is (= [120 500 500 16] [(apps/messages-per-sec bare node) (apps/message-burst bare node) (apps/max-rooms bare) (apps/max-room-peers bare)]) "zeros take the defaults")
    (let [state (server/make-state reg {:log (fn [& _])})]
      (is (= "app-full" (:id (hub/app-by-host state "x.wild.customer.example"))))
      (is (= "app-full" (:id (hub/app-by-host state "CHAT.customer.example"))))
      (is (= "app-bare" (:id (hub/app-by-host state "bare.example.com")))))))

(deftest relay-apps-json-field-by-field
  (let [cfg (c/current (loaded "relay-apps.json" rc/parse rc/empty-config))
        app (get-in cfg [:apps "app-full"])]
    (is (= {:hostname "p2p.example.com" :idle-stop-min 30 :max-active-hosts 50} (:node cfg)))
    (is (= ["app-full"] (keys (:apps cfg))) "only enabled relays are rendered")
    (is (= 9100 (:port app)))
    (is (= "12D3KooWRNu9R82AP62eXkL4qwc7FPoGeP7v6vKRGJAD2QFTGXmq" (rc/peer-id-from-seed (:seed app))) "the agent's advertised peer id is the relay's")
    (is (= ["https://chat.example.com" "*.example.com"] (:origins app)))
    (is (= ["/dns4/chat.customer.example/tcp/443/tls/ws" "/dns4/chat.example.com/tcp/443/tls/ws"] (rc/announce-addrs (:hosts app))))
    (is (= {:max-reservations 128 :max-circuits 64 :circuit-duration-sec 3600 :circuit-data-mb 512 :max-bytes-per-sec 262144 :max-conns-per-ip 20} (:limits app)))
    (is (= [1800000 50] [(rc/idle-stop-ms (:node cfg)) (rc/max-active-hosts (:node cfg))]))))

(deftest mailbox-apps-json-field-by-field
  (let [cfg (c/current (loaded "mailbox-apps.json" mc/parse mc/empty-config))
        app (get-in cfg [:apps "app-full"])
        held (get-in cfg [:apps "app-held"])]
    (is (= {:secret "0123456789abcdef0123456789abcdef" :max-disk-bytes 1073741824} (:node cfg)))
    (is (= ["app-full" "app-held"] (keys (:apps cfg))) "only enabled mailboxes are rendered, a suspended one included")
    (is (false? (:suspended app)))
    (is (true? (:suspended held)) "a suspended app is kept, marked")
    (is (= {:ttl-hours 0 :max-mb 0 :max-message-kb 0} (:limits held)))
    (is (= ["https://chat.example.com" "*.example.com"] (:origins app)))
    (is (false? (:open-mint app)))
    (is (= {:ttl-hours 72 :max-mb 512 :max-message-kb 128} (:limits app)))
    (is (= [(* 72 3600000) (* 512 1048576) (* 128 1024)] [(mc/ttl-ms (:limits app)) (mc/max-bytes (:limits app)) (mc/max-message-bytes (:limits app))]))
    (is (= "app-full" (:id (c/app-by-host (:index cfg) "a.wild.customer.example"))))))
