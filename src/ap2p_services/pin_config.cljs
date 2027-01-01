(ns ap2p-services.pin-config
  "App-scoped pinning sidekick configuration: node secret, node-global disk
  ceiling, and enabled apps with retention, byte cap, and max CAR size.
  Zero limits mean the defaults below. Pure."
  (:require [ap2p-services.common :as c]))

(def +default-ttl-hours+ "Pin retention, hours (7 days)." 168)
(def +default-max-mb+ "Per-app pin store byte cap, MiB." 512)
(def +default-max-car-mb+ "Maximum single CAR upload size, MiB." 32)
(def +max-car-mb-cap+ "Hard ceiling on configured pin_max_car_mb, MiB." 64)
(def +default-upload-ip-per-min+ "Per-IP pin upload rate limit, per minute." 30)
(def +default-upload-app-per-min+ "Per-app pin upload rate limit, per minute." 120)
(def +default-read-ip-per-min+ "Per-IP pin read rate limit, per minute." 120)
(def +default-block-ip-per-min+ "Per-IP single-block upload rate limit, per minute." 1200)
(def +default-block-app-per-min+ "Per-app single-block upload rate limit, per minute." 6000)
(def +default-block-read-ip-per-min+ "Per-IP single-block read/probe rate limit, per minute." 6000)
(def +default-mint-ip-per-min+ "Per-IP pin credential mint rate limit, per minute." 10)
(def +default-mint-app-per-min+ "Per-app pin credential mint rate limit, per minute." 600)

(defn parse
  "Parses pin config JSON TEXT into {:node :apps :app-count :index}."
  [text]
  (let [f (c/decode-file text)
        node (or (c/dec-obj (get f "node") [:node]) {})
        raw-apps (or (c/dec-obj (get f "apps") [:apps]) {})
        apps (->> raw-apps
                  (keep (fn [[id m]]
                          (when (some? m)
                            (c/check-app-id! id [:apps id])
                            (let [m (c/dec-obj m [:apps id])
                                  l (or (c/dec-obj (get m "limits") [:apps id :limits]) {})]
                              [id {:id id
                                   :hosts (c/dec-strs (get m "hosts") [:apps id :hosts])
                                   :origins (c/dec-strs (get m "origins") [:apps id :origins])
                                   :open-mint (c/dec-bool (get m "open_mint") [:apps id :open_mint])
                                   :suspended (c/dec-bool (get m "suspended") [:apps id :suspended])
                                   :limits (cond-> {:ttl-hours (c/dec-int (get l "pin_ttl_hours") [:apps id :limits :pin_ttl_hours])
                                                    :max-mb (c/dec-int (get l "pin_max_mb") [:apps id :limits :pin_max_mb])
                                                    :max-car-mb (c/dec-int (get l "pin_max_car_mb") [:apps id :limits :pin_max_car_mb])}
                                             (contains? l "pin_upload_ip_per_min")
                                             (assoc :upload-ip-per-min (c/dec-int (get l "pin_upload_ip_per_min") [:apps id :limits :pin_upload_ip_per_min]))
                                             (contains? l "pin_upload_app_per_min")
                                             (assoc :upload-app-per-min (c/dec-int (get l "pin_upload_app_per_min") [:apps id :limits :pin_upload_app_per_min]))
                                             (contains? l "pin_read_ip_per_min")
                                             (assoc :read-ip-per-min (c/dec-int (get l "pin_read_ip_per_min") [:apps id :limits :pin_read_ip_per_min]))
                                             (contains? l "pin_block_ip_per_min")
                                             (assoc :block-ip-per-min (c/dec-int (get l "pin_block_ip_per_min") [:apps id :limits :pin_block_ip_per_min]))
                                             (contains? l "pin_block_app_per_min")
                                             (assoc :block-app-per-min (c/dec-int (get l "pin_block_app_per_min") [:apps id :limits :pin_block_app_per_min]))
                                             (contains? l "pin_block_read_ip_per_min")
                                             (assoc :block-read-ip-per-min (c/dec-int (get l "pin_block_read_ip_per_min") [:apps id :limits :pin_block_read_ip_per_min])))}]))))
                  (into {}))]
    {:node (cond-> {:secret (c/dec-str (get node "secret") [:node :secret])
                    :max-disk-bytes (c/dec-int (get node "max_disk_bytes") [:node :max_disk_bytes])}
             (contains? node "trusted_proxies")
             (assoc :trusted-proxies (c/dec-strs (get node "trusted_proxies") [:node :trusted_proxies])))
     :apps apps
     :app-count (count raw-apps)
     :index (c/host-index apps)}))

(def empty-config
  {:node {:secret "" :max-disk-bytes 0} :apps {} :app-count 0 :index (c/host-index {})})

(defn ttl-ms [limits] (* 3600000 (let [h (:ttl-hours limits 0)] (if (pos? h) h +default-ttl-hours+))))
(defn max-bytes [limits] (* 1048576 (let [m (:max-mb limits 0)] (if (pos? m) m +default-max-mb+))))
(defn max-car-bytes [limits] (* 1048576 (let [m (:max-car-mb limits 0)] (if (pos? m) (min +max-car-mb-cap+ m) +default-max-car-mb+))))
(defn upload-ip-per-min [limits] (let [n (:upload-ip-per-min limits 0)] (if (pos? n) n +default-upload-ip-per-min+)))
(defn upload-app-per-min [limits] (let [n (:upload-app-per-min limits 0)] (if (pos? n) n +default-upload-app-per-min+)))
(defn read-ip-per-min [limits] (let [n (:read-ip-per-min limits 0)] (if (pos? n) n +default-read-ip-per-min+)))
(defn block-ip-per-min [limits] (let [n (:block-ip-per-min limits 0)] (if (pos? n) n +default-block-ip-per-min+)))
(defn block-app-per-min [limits] (let [n (:block-app-per-min limits 0)] (if (pos? n) n +default-block-app-per-min+)))
(defn block-read-ip-per-min [limits] (let [n (:block-read-ip-per-min limits 0)] (if (pos? n) n +default-block-read-ip-per-min+)))
