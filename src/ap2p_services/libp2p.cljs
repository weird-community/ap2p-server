(ns ap2p-services.libp2p
  "The libp2p interop: one app's relay host, a js-libp2p node listening
  for WebSocket on loopback (the reverse proxy terminates TLS and the
  front door splices to it) with Noise, Yamux, identify, ping, the
  circuit-relay-v2 server and a gossipsub membership in the peer-discovery
  topic (joined and drained so peer records propagate through the relay;
  it never publishes). The host has no relay client transport: it serves
  circuits and never dials through one. Every libp2p call of the programs
  lives here."
  (:require [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.relay-config :as rc]))

(def ^:private libp2p (js/require "libp2p"))
(def ^:private websockets (js/require "@libp2p/websockets"))
(def ^:private noise (js/require "@libp2p/noise"))
(def ^:private yamux (js/require "@libp2p/yamux"))
(def ^:private relay (js/require "@libp2p/circuit-relay-v2"))
(def ^:private identify (js/require "@libp2p/identify"))
(def ^:private ping (js/require "@libp2p/ping"))
(def ^:private gossipsub (js/require "@libp2p/gossipsub"))
(def ^:private keys-module (js/require "@libp2p/crypto/keys"))
(def ^:private multiaddr-module (js/require "@multiformats/multiaddr"))

(def discovery-topic "The pubsub peer-discovery topic." "_peer-discovery._p2p._pubsub")

(defn- ws-port [^js node]
  (some (fn [^js a]
          (let [[_ port] (re-find #"/tcp/([0-9]+)/" (str (.toString a) "/"))]
            (when port (js/parseInt port 10))))
        (array-seq (.getAddrs ^js (.-transportManager ^js (.-components node))))))

(defn start-host!
  "Starts the relay host of the app config APP-FN (a function returning
   the app's current config: its :hosts are read live for the announced
   addresses, so a hostname change needs no restart; its :seed and
   :limits are read once). Resolves to {:peer-id s :ws-port n :stop! (fn
   [] -> promise) :reservations (fn [] -> n)}; rejects on a bad seed."
  [app-fn]
  (let [{:keys [seed limits] :as app} (app-fn)
        seed-bytes (b/hex->bytes seed)]
    (if-not (and seed-bytes (= 32 (b/byte-length seed-bytes)))
      (p/rejected (ex-info (str "app " (:id app) ": seed is not 32 bytes of hex") {:type :ap2p-services/config-error}))
      (p/let [^js key (.generateKeyPairFromSeed keys-module "Ed25519" seed-bytes)
              conns (+ (* 2 (rc/max-reservations limits)) (* 2 (rc/max-circuits limits)) 64)
              ^js node (.createLibp2p libp2p
                                      #js {:privateKey key
                                           :addresses #js {:listen #js ["/ip4/127.0.0.1/tcp/0/ws"]
                                                           :announceFilter (fn [_]
                                                                             (into-array (map #(.multiaddr multiaddr-module %)
                                                                                              (rc/announce-addrs (:hosts (app-fn))))))}
                                           :transports #js [(.webSockets websockets)]
                                           :connectionEncrypters #js [(.noise noise)]
                                           :streamMuxers #js [(.yamux yamux)]
                                           :connectionManager #js {:maxConnections conns
                                                                   :inboundConnectionThreshold 1000000
                                                                   :maxIncomingPendingConnections 1024}
                                           :services #js {:identify (.identify identify)
                                                          :ping (.ping ping)
                                                          :relay (.circuitRelayServer relay
                                                                                      #js {:reservations #js {:maxReservations (rc/max-reservations limits)
                                                                                                              :applyDefaultLimit true
                                                                                                              :defaultDurationLimit (rc/circuit-duration-ms limits)
                                                                                                              :defaultDataLimit (js/BigInt (rc/circuit-data-bytes limits))}
                                                                                           :maxInboundHopStreams (+ (rc/max-circuits limits) (rc/max-reservations limits))
                                                                                           :maxOutboundStopStreams (rc/max-circuits limits)})
                                                          :pubsub (.gossipsub gossipsub #js {:allowPublishToZeroTopicPeers true})}})]
        (.subscribe ^js (.-pubsub ^js (.-services node)) discovery-topic)
        {:peer-id (.toString ^js (.-peerId node))
         :ws-port (ws-port node)
         :reservations (fn [] (.-size ^js (.-reservations ^js (.-relay ^js (.-services node)))))
         :stop! (fn [] (p/catch (.stop node) (fn [_] nil)))}))))

(defn test-peer!
  "A client libp2p node for tests and smokes: WebSocket and circuit-relay
   transports, Noise, Yamux, identify, ping. Resolves to {:peer-id :dial!
   (fn [addr] -> promise of the remote addr) :reserve! (fn [relay-addr]
   -> promise) :ping! (fn [peer-id-string] -> promise of ms) :addrs (fn []
   -> [strings]) :stop! (fn [] -> promise)}."
  []
  (p/let [^js node (.createLibp2p libp2p
                                  #js {:transports #js [(.webSockets websockets) (.circuitRelayTransport relay)]
                                       :connectionEncrypters #js [(.noise noise)]
                                       :streamMuxers #js [(.yamux yamux)]
                                       :connectionGater #js {:denyDialMultiaddr (fn [_] false)}
                                       :services #js {:identify (.identify identify) :ping (.ping ping)}})]
    {:peer-id (.toString ^js (.-peerId node))
     :dial! (fn [addr] (p/let [^js conn (.dial node (.multiaddr multiaddr-module addr))] (.toString ^js (.-remoteAddr conn))))
     :reserve! (fn [relay-addr] (.listen ^js (.-transportManager ^js (.-components node)) #js [(.multiaddr multiaddr-module (str relay-addr "/p2p-circuit"))]))
     :ping! (fn [peer-addr] (.ping ^js (.-ping ^js (.-services node)) (.multiaddr multiaddr-module peer-addr) #js {:runOnLimitedConnection true}))
     :addrs (fn [] (mapv str (array-seq (.getMultiaddrs node))))
     :stop! (fn [] (p/catch (.stop node) (fn [_] nil)))}))
