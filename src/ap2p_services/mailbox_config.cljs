(ns ap2p-services.mailbox-config
  "The mailbox's config (`mailbox-apps.json`, rendered by the node agent):
  the node secret every token is signed with, the node-global disk ceiling,
  and the apps whose mailbox is on (an app missing from the file has no
  mailbox, and its stored data is dropped). An app marked `suspended`
  (its owner's credit ran out) keeps its stored data and its retention,
  and every call to it is refused until the mark is gone. Zero limits mean
  the defaults below. Pure."
  (:require [ap2p-services.common :as c]))

(def +default-ttl-hours+ "Retention, hours." 24)
(def +default-max-mb+ "The per-app ring buffer, MiB." 256)
(def +default-max-message-kb+ "The per-message cap, KiB." 64)
(def +default-deposit-ip-per-min+ "Per-IP deposit rate limit, per minute." 60)
(def +default-read-ip-per-min+ "Per-IP replay read rate limit, per minute." 120)

(defn parse
  "The config of the file TEXT: {:node {:secret :max-disk-bytes} :apps {id
   {:id :hosts :origins :open-mint :suspended :limits {:ttl-hours :max-mb
   :max-message-kb}}} :app-count n :index}. Throws
   :ap2p-services/config-error on a malformed file or a mistyped field."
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
                                   :limits (cond-> {:ttl-hours (c/dec-int (get l "mailbox_ttl_hours") [:apps id :limits :mailbox_ttl_hours])
                                                    :max-mb (c/dec-int (get l "mailbox_max_mb") [:apps id :limits :mailbox_max_mb])
                                                    :max-message-kb (c/dec-int (get l "mailbox_max_message_kb") [:apps id :limits :mailbox_max_message_kb])}
                                             (contains? l "mailbox_deposit_ip_per_min")
                                             (assoc :deposit-ip-per-min (c/dec-int (get l "mailbox_deposit_ip_per_min") [:apps id :limits :mailbox_deposit_ip_per_min]))
                                             (contains? l "mailbox_read_ip_per_min")
                                             (assoc :read-ip-per-min (c/dec-int (get l "mailbox_read_ip_per_min") [:apps id :limits :mailbox_read_ip_per_min])))}]))))
                  (into {}))]
    {:node (cond-> {:secret (c/dec-str (get node "secret") [:node :secret])
                    :max-disk-bytes (c/dec-int (get node "max_disk_bytes") [:node :max_disk_bytes])}
             (contains? node "trusted_proxies")
             (assoc :trusted-proxies (c/dec-strs (get node "trusted_proxies") [:node :trusted_proxies])))
     :apps apps
     :app-count (count raw-apps)
     :index (c/host-index apps)}))

(def empty-config
  "The config before the file first loads."
  {:node {:secret "" :max-disk-bytes 0} :apps {} :app-count 0 :index (c/host-index {})})

(defn ttl-ms "The retention of LIMITS in milliseconds." [limits] (* 3600000 (let [h (:ttl-hours limits 0)] (if (pos? h) h +default-ttl-hours+))))
(defn max-bytes "The ring buffer of LIMITS in bytes." [limits] (* 1048576 (let [m (:max-mb limits 0)] (if (pos? m) m +default-max-mb+))))
(defn max-message-bytes "The message cap of LIMITS in bytes." [limits] (* 1024 (let [k (:max-message-kb limits 0)] (if (pos? k) k +default-max-message-kb+))))
(defn deposit-ip-per-min "Per-IP deposit cap per minute of LIMITS." [limits]
  (let [n (:deposit-ip-per-min limits 0)] (if (pos? n) n +default-deposit-ip-per-min+)))
(defn read-ip-per-min "Per-IP replay cap per minute of LIMITS." [limits]
  (let [n (:read-ip-per-min limits 0)] (if (pos? n) n +default-read-ip-per-min+)))
