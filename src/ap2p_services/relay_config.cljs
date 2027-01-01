(ns ap2p-services.relay-config
  "The relay's config (`relay-apps.json`, rendered by the node agent):
  node-wide settings (hostname, idle stop, the active-host cap) and the
  apps with an enabled relay, each with its front-door loopback port, its
  identity seed, its hostnames, its origin allowlist and its limits. Zero
  values mean the defaults below. Plus the peer id of a seed. Pure."
  (:require [clojure.string :as str]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]))

(def +default-max-reservations+ "Concurrent relay reservations per app." 128)
(def +default-max-circuits+ "Concurrent relayed connections per app." 64)
(def +default-circuit-duration-sec+ "The lifetime of one circuit, seconds." 3600)
(def +default-circuit-data-mb+ "The data one circuit may carry per direction, MiB." 512)
(def +default-max-bytes-per-sec+ "Spliced bytes per second per connection direction." (* 256 1024))
(def +default-max-conns-per-ip+ "Spliced connections per client address at the front door." 20)
(def +default-idle-stop-min+ "Minutes without connections before an app's host stops." 15)
(def +per-host-budget+ "The memory budget assumed per running host, for the derived cap." (* 8 1024 1024))
(def +min-active-hosts+ "The floor of the derived active-host cap." 8)

(defn parse
  "The config of the file TEXT: {:node {:hostname :idle-stop-min
   :max-active-hosts} :apps {id {:id :port :seed :hosts :origins :limits
   {:max-reservations :max-circuits :circuit-duration-sec :circuit-data-mb
   :max-bytes-per-sec :max-conns-per-ip}}}}. Throws
   :ap2p-services/config-error on a malformed file or a mistyped field."
  [text]
  (let [f (c/decode-file text)
        node (or (c/dec-obj (get f "node") [:node]) {})
        apps (->> (or (c/dec-obj (get f "apps") [:apps]) {})
                  (keep (fn [[id m]]
                          (when (some? m)
                            (c/check-app-id! id [:apps id])
                            (let [m (c/dec-obj m [:apps id])
                                  l (or (c/dec-obj (get m "limits") [:apps id :limits]) {})
                                  i (fn [k] (c/dec-int (get l k) [:apps id :limits (keyword k)]))]
                              [id {:id id
                                   :port (c/dec-int (get m "port") [:apps id :port])
                                   :seed (c/dec-str (get m "seed") [:apps id :seed])
                                   :hosts (c/dec-strs (get m "hosts") [:apps id :hosts])
                                   :origins (c/dec-strs (get m "origins") [:apps id :origins])
                                   :limits {:max-reservations (i "max_reservations")
                                            :max-circuits (i "max_circuits")
                                            :circuit-duration-sec (i "circuit_duration_sec")
                                            :circuit-data-mb (i "circuit_data_mb")
                                            :max-bytes-per-sec (i "max_bytes_per_sec")
                                            :max-conns-per-ip (i "max_conns_per_ip")}}]))))
                  (into {}))]
    {:node {:hostname (c/dec-str (get node "hostname") [:node :hostname])
            :idle-stop-min (c/dec-int (get node "idle_stop_min") [:node :idle_stop_min])
            :max-active-hosts (c/dec-int (get node "max_active_hosts") [:node :max_active_hosts])}
     :apps apps}))

(def empty-config "The config before the file first loads." {:node {} :apps {}})

(defn- or-default [v d] (if (and (number? v) (pos? v)) v d))

(defn max-reservations "The reservation cap of LIMITS." [l] (or-default (:max-reservations l) +default-max-reservations+))
(defn max-circuits "The circuit cap of LIMITS." [l] (or-default (:max-circuits l) +default-max-circuits+))
(defn circuit-duration-ms "The circuit lifetime of LIMITS, ms." [l] (* 1000 (or-default (:circuit-duration-sec l) +default-circuit-duration-sec+)))
(defn circuit-data-bytes "The per-circuit data cap of LIMITS, bytes." [l] (* 1048576 (or-default (:circuit-data-mb l) +default-circuit-data-mb+)))
(defn max-bytes-per-sec "The spliced byte rate of LIMITS." [l] (or-default (:max-bytes-per-sec l) +default-max-bytes-per-sec+))
(defn max-conns-per-ip "The per-address cap of LIMITS." [l] (or-default (:max-conns-per-ip l) +default-max-conns-per-ip+))

(defn byte-burst
  "The splice bucket's burst of LIMITS: four times the rate, floored at
   64 KiB."
  [l]
  (max (* 4 (max-bytes-per-sec l)) (* 64 1024)))

(defn idle-stop-ms "The idle threshold of NODE, ms." [node] (* 60000 (or-default (:idle-stop-min node) +default-idle-stop-min+)))

(defn max-active-hosts
  "The active-host cap of NODE: the configured one, else a quarter of
   TOTAL-MEMORY (bytes) over the per-host budget, floored at 8."
  ([node] (max-active-hosts node (b/total-memory)))
  ([node total-memory]
   (or-default (:max-active-hosts node)
               (max +min-active-hosts+ (js/Math.floor (/ (/ total-memory 4) +per-host-budget+))))))

(defn announce-addrs
  "The public multiaddrs of HOSTS: `/dns4/<host>/tcp/443/tls/ws` per
   hostname, trimmed and lowercased, wildcards and blanks skipped."
  [hosts]
  (->> hosts
       (map #(str/lower-case (str/trim (str %))))
       (remove #(or (str/blank? %) (str/starts-with? % "*.")))
       (mapv #(str "/dns4/" % "/tcp/443/tls/ws"))))

(def ^:private base58-alphabet "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

(defn base58btc
  "The base58btc text of the bytes VALUES (a sequence of integers)."
  [values]
  (let [leading (count (take-while zero? values))
        digits (loop [digits [] input (vec (drop leading values))]
                 (if (empty? input)
                   digits
                   (let [[quotient remainder] (reduce (fn [[qv carry] byte]
                                                        (let [acc (+ (* carry 256) byte)]
                                                          [(conj qv (quot acc 58)) (rem acc 58)]))
                                                      [[] 0] input)]
                     (recur (conj digits remainder) (vec (drop-while zero? quotient))))))]
    (str (apply str (repeat leading "1")) (apply str (map #(nth base58-alphabet %) (reverse digits))))))

(defn peer-id-from-seed
  "The libp2p peer id (`12D3KooW…`) of the Ed25519 key with the 32-byte
   seed SEED-HEX (64 hex characters), or nil when the seed is malformed:
   the identity multihash of the libp2p public-key protobuf, base58btc."
  [seed-hex]
  (let [seed (b/hex->bytes seed-hex)]
    (when (and seed (= 32 (b/byte-length seed)))
      (base58btc (concat [0x00 0x24 0x08 0x01 0x12 0x20] (array-seq (js/Array.from (b/ed25519-public-from-seed seed))))))))
