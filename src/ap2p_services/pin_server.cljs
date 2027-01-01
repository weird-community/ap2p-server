(ns ap2p-services.pin-server
  "App-scoped encrypted IPFS CIDv1/CARv1 pinning sidekick HTTP surface:
  - `POST /pins/v1/car`
  - `GET /pins/v1/car/<cid>`
  - `PUT|GET|HEAD /pins/v1/blocks/<cid>`
  - `GET|POST|DELETE /pins/v1/pins/<cid>`
  - `GET /healthz`

  Requires short-lived Bearer auth on BOTH uploads and downloads, never
  announces CIDs to any public DHT (`announce: false`), and serves every
  blob with `X-Content-Type-Options: nosniff` and `Cache-Control: private, no-store`."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.json-raw :as raw]
            [ap2p-services.pin-auth :as auth]
            [ap2p-services.pin-config :as pc]
            [ap2p-services.pin-store :as store]))

(def api-prefix "/pins/v1/")
(def car-prefix "/pins/v1/car/")
(def blocks-prefix "/pins/v1/blocks/")
(def pins-prefix "/pins/v1/pins/")

;; O(1) two-bucket sliding-window counter limiter (counts and bytes)
(defn- byte-window-limiter
  [window-ms now-ms]
  {:window-ms window-ms :now now-ms :events (atom {})})

(defn- counter-limiter
  [default-limit window-ms now-ms]
  {:n default-limit :window-ms window-ms :now now-ms :hits (atom {})})

(defn- window-used [m k win-idx elapsed-frac]
  (if-let [{:keys [win prev curr]} (get m k)]
    (cond
      (= win win-idx) (+ curr (* prev (- 1.0 elapsed-frac)))
      (= win (dec win-idx)) (* curr (- 1.0 elapsed-frac))
      :else 0)
    0))

(defn- window-record [m k win-idx delta]
  (let [{:keys [win prev curr]} (get m k)
        entry (cond
                (= win win-idx) {:win win-idx :prev prev :curr (+ curr delta)}
                (= win (dec win-idx)) {:win win-idx :prev curr :curr delta}
                :else {:win win-idx :prev 0 :curr delta})]
    (assoc m k entry)))

(defn- counter-allow!
  ([limiter k] (counter-allow! limiter k (:n limiter)))
  ([{:keys [window-ms now hits]} k n]
   (let [t (now)
         win-idx (js/Math.floor (/ t window-ms))
         elapsed-frac (/ (- t (* win-idx window-ms)) window-ms)
         allowed? (atom false)]
     (swap! hits (fn [m]
                   (let [used (window-used m k win-idx elapsed-frac)]
                     (if (>= used n)
                       (do (reset! allowed? false) m)
                       (do (reset! allowed? true) (window-record m k win-idx 1))))))
     @allowed?)))

(defn- sweep-counter-limiter!
  [{:keys [window-ms now hits]}]
  (let [min-win (dec (js/Math.floor (/ (now) window-ms)))]
    (swap! hits (fn [m] (into {} (filter (fn [[_ {:keys [win]}]] (>= win min-win))) m)))))

(defn- bytes-available?
  [{:keys [window-ms now events]} k min-needed budget]
  (let [t (now)
        win-idx (js/Math.floor (/ t window-ms))
        elapsed-frac (/ (- t (* win-idx window-ms)) window-ms)]
    (<= (+ (window-used @events k win-idx elapsed-frac) min-needed) budget)))

(defn- record-bytes!
  [{:keys [window-ms now events]} k n]
  (let [t (now)
        win-idx (js/Math.floor (/ t window-ms))]
    (swap! events window-record k win-idx n)))

(defn- sweep-byte-limiter!
  [{:keys [window-ms now events]}]
  (let [min-win (dec (js/Math.floor (/ (now) window-ms)))]
    (swap! events (fn [m] (into {} (filter (fn [[_ {:keys [win]}]] (>= win min-win))) m)))))

(defn- try-acquire-inflight!
  ([inflight app-id ip-key reserve-bytes max-car-limit]
   (try-acquire-inflight! inflight :car app-id ip-key reserve-bytes max-car-limit))
  ([inflight kind app-id ip-key reserve-bytes max-car-limit]
   (let [ok? (atom false)
         [ip-slot-cap app-slot-cap total-slot-cap node-byte-cap total-k node-bytes-k ip-k app-k ip-b-k app-b-k]
         (case kind
           :car       [2  8  32  (* 384 1048576) :car-total       :car-bytes       :by-ip-car       :by-app-car       :by-ip-car-bytes       :by-app-car-bytes]
           :block-put [6  16 128 (* 128 1048576) :block-put-total :block-put-bytes :by-ip-block-put :by-app-block-put :by-ip-block-put-bytes :by-app-block-put-bytes]
           :block-get [16 64 256 (* 256 1048576) :block-get-total :block-get-bytes :by-ip-block-get :by-app-block-get :by-ip-block-get-bytes :by-app-block-get-bytes]
           :manifest  [2  8  32  (* 32 1048576)  :manifest-total  :manifest-bytes  :by-ip-manifest  :by-app-manifest  :by-ip-manifest-bytes  :by-app-manifest-bytes])
         per-ip-byte-cap (if (= :manifest kind)
                           (* 4 1048576)
                           (min (* 64 1048576) (max (* 32 1048576) max-car-limit)))
         per-app-byte-cap (* 4 per-ip-byte-cap)]
     (swap! inflight
            (fn [{:keys [total bytes] :as st}]
              (let [k-total (get st total-k 0)
                    k-bytes (get st node-bytes-k 0)
                    by-ip (get st ip-k {})
                    by-app (get st app-k {})
                    by-ip-bytes (get st ip-b-k {})
                    by-app-bytes (get st app-b-k {})
                    ip-cnt (get by-ip ip-key 0)
                    app-cnt (get by-app app-id 0)
                    ip-b (get by-ip-bytes ip-key 0)
                    app-b (get by-app-bytes app-id 0)]
                (if (and (< ip-cnt ip-slot-cap)
                         (< app-cnt app-slot-cap)
                         (< k-total total-slot-cap)
                         (<= (+ ip-b reserve-bytes) per-ip-byte-cap)
                         (<= (+ app-b reserve-bytes) per-app-byte-cap)
                         (<= (+ k-bytes reserve-bytes) node-byte-cap))
                  (do (reset! ok? true)
                      (assoc st
                             :total (inc total)
                             :bytes (+ bytes reserve-bytes)
                             total-k (inc k-total)
                             node-bytes-k (+ k-bytes reserve-bytes)
                             ip-k (assoc by-ip ip-key (inc ip-cnt))
                             app-k (assoc by-app app-id (inc app-cnt))
                             ip-b-k (assoc by-ip-bytes ip-key (+ ip-b reserve-bytes))
                             app-b-k (assoc by-app-bytes app-id (+ app-b reserve-bytes))))
                  (do (reset! ok? false) st)))))
     @ok?)))

(defn- release-inflight!
  ([inflight app-id ip-key reserve-bytes]
   (release-inflight! inflight :car app-id ip-key reserve-bytes))
  ([inflight kind app-id ip-key reserve-bytes]
   (let [[total-k node-bytes-k ip-k app-k ip-b-k app-b-k]
         (case kind
           :car       [:car-total       :car-bytes       :by-ip-car       :by-app-car       :by-ip-car-bytes       :by-app-car-bytes]
           :block-put [:block-put-total :block-put-bytes :by-ip-block-put :by-app-block-put :by-ip-block-put-bytes :by-app-block-put-bytes]
           :block-get [:block-get-total :block-get-bytes :by-ip-block-get :by-app-block-get :by-ip-block-get-bytes :by-app-block-get-bytes]
           :manifest  [:manifest-total  :manifest-bytes  :by-ip-manifest  :by-app-manifest  :by-ip-manifest-bytes  :by-app-manifest-bytes])]
     (swap! inflight
            (fn [{:keys [total bytes] :as st}]
              (let [by-ip (get st ip-k {})
                    by-app (get st app-k {})
                    by-ip-bytes (get st ip-b-k {})
                    by-app-bytes (get st app-b-k {})
                    next-ip (dec (get by-ip ip-key 0))
                    next-app (dec (get by-app app-id 0))
                    next-ip-b (- (get by-ip-bytes ip-key 0) reserve-bytes)
                    next-app-b (- (get by-app-bytes app-id 0) reserve-bytes)]
                (assoc st
                       :total (max 0 (dec total))
                       :bytes (max 0 (- bytes reserve-bytes))
                       total-k (max 0 (dec (get st total-k 0)))
                       node-bytes-k (max 0 (- (get st node-bytes-k 0) reserve-bytes))
                       ip-k (if (pos? next-ip) (assoc by-ip ip-key next-ip) (dissoc by-ip ip-key))
                       app-k (if (pos? next-app) (assoc by-app app-id next-app) (dissoc by-app app-id))
                       ip-b-k (if (pos? next-ip-b) (assoc by-ip-bytes ip-key next-ip-b) (dissoc by-ip-bytes ip-key))
                       app-b-k (if (pos? next-app-b) (assoc by-app-bytes app-id next-app-b) (dissoc by-app-bytes app-id)))))))))

(defn- cleanup-app-dir! [dir]
  (doseq [f ["pins.sqlite" "pins.sqlite-wal" "pins.sqlite-shm" store/+marker-file+]]
    (b/unlink-file! (b/path-join dir f)))
  (b/rmdir-if-empty! dir))

(defn make-manager
  ([root registry] (make-manager root registry {}))
  ([root registry {:keys [now-ms log other-bytes-fn]}]
   (let [now (or now-ms b/now-ms)]
     {:root root :registry registry :now now :log (or log b/log!)
      :other-bytes-fn (or other-bytes-fn (constantly 0))
      :stores (atom {})
      :metrics (atom {"uploads_car" 0 "uploads_block" 0 "commits_manifest" 0 "downloads_car" 0 "downloads_block" 0 "deletes" 0})
      :inflight (atom {:total 0 :bytes 0})
      :limiters {:upload-ip (counter-limiter pc/+default-upload-ip-per-min+ 60000 now)
                 :upload-app (counter-limiter pc/+default-upload-app-per-min+ 60000 now)
                 :manifest-ip (counter-limiter 10 60000 now)
                 :manifest-app (counter-limiter 60 60000 now)
                 :read-ip (counter-limiter pc/+default-read-ip-per-min+ 60000 now)
                 :block-ip (counter-limiter pc/+default-block-ip-per-min+ 60000 now)
                 :block-app (counter-limiter pc/+default-block-app-per-min+ 60000 now)
                 :block-read-ip (counter-limiter pc/+default-block-read-ip-per-min+ 60000 now)}
      :byte-limiters {:upload-ip-bytes (byte-window-limiter 60000 now)
                      :upload-app-bytes (byte-window-limiter 60000 now)}})))

(defn sweep-byte-limiters! [m]
  (doseq [l (vals (:limiters m))] (sweep-counter-limiter! l))
  (doseq [l (vals (:byte-limiters m))] (sweep-byte-limiter! l)))

(defn config [m] (c/current (:registry m)))

(defn store-of [m app-id]
  (or (get @(:stores m) app-id)
      (let [s (store/open! (b/path-join (:root m) app-id) (:now m))]
        (swap! (:stores m) assoc app-id s)
        s)))

(defn sizes [m] (into {} (map (fn [[id s]] [id (store/size s)])) @(:stores m)))

(defn total-bytes [m]
  (reduce + 0 (map (fn [s] (max (store/size s) (store/disk-bytes s))) (vals @(:stores m)))))

(defn full? [m]
  (let [max-disk (get-in (config m) [:node :max-disk-bytes] 0)
        other ((:other-bytes-fn m))]
    (and (pos? max-disk) (>= (+ (total-bytes m) other) max-disk))))

(defn- managed-dir? [dir]
  (boolean (or (b/stat (b/path-join dir store/+marker-file+))
               (b/stat (b/path-join dir "pins.sqlite")))))

(defn apply-config! [m cfg]
  (let [apps (:apps cfg)]
    (doseq [[id s] @(:stores m) :when (not (contains? apps id))]
      (store/purge-and-close! s)
      (swap! (:stores m) dissoc id)
      (cleanup-app-dir! (b/path-join (:root m) id))
      ((:log m) "pins: dropped data for" id "(pins disabled or app removed)"))
    (doseq [d (b/subdirectories (:root m))
            :when (and (not (contains? apps d))
                       (managed-dir? (b/path-join (:root m) d)))]
      (cleanup-app-dir! (b/path-join (:root m) d)))
    (doseq [id (keys apps)]
      (try (store-of m id) (catch :default e ((:log m) "pins: cannot open store for" id (ex-message e)))))))

(defn sweep-all! [m]
  (p/all (for [[id app] (:apps (config m))]
           (-> (p/do (store/sweep! (store-of m id) (:limits app) ((:now m))))
               (p/catch (fn [e] ((:log m) "pins: sweep failed for" id (ex-message e))))))))

(defn close-all! [m] (doseq [[_ s] @(:stores m)] (store/close! s)))

(defn json-response [status body extra]
  (let [render (fn render [v]
                 (cond (map? v) (b/go-escape (raw/render-object (map (fn [[k x]] [(name k) (render x)]) (sort-by (comp name key) v))))
                       (sequential? v) (str "[" (str/join "," (map render v)) "]")
                       :else (b/go-escape (.stringify js/JSON (clj->js v)))))]
    {:status status
     :headers (merge extra {"Content-Type" "application/json"
                            "X-Content-Type-Options" "nosniff"
                            "Cache-Control" "private, no-store"})
     :body (str (render body) "\n")}))

(defn- error [status code extra]
  (json-response status {"error" code}
                 (if (= status 429) (merge extra {"Retry-After" "2"}) extra)))

(defn- inc-metric! [m k]
  (swap! (:metrics m) update k (fnil inc 0)))

(defn health [m version]
  (let [sz (sizes m)
        cfg (config m)]
    (json-response 200 {"ok" true "version" version "apps" (:app-count cfg)
                        "cached_bytes" (reduce + 0 (vals sz))
                        "max_disk_bytes" (get-in cfg [:node :max-disk-bytes] 0)
                        "full" (full? m)
                        "per_app" sz
                        "metrics" @(:metrics m)}
                   {})))

(defn- check-content-length [req limit too-large-code cors]
  (when-let [cl-raw (get-in req [:headers "content-length"])]
    (let [s (str/trim (str cl-raw))]
      (cond
        (not (re-matches #"[0-9]+" s)) (error 400 "bad_content_length" cors)
        (> (js/parseInt s 10) limit) (error 413 too-large-code (assoc cors "Connection" "close"))
        :else nil))))

(defn- parse-reserve-bytes [req limit]
  (if-let [cl-raw (get-in req [:headers "content-length"])]
    (let [s (str/trim (str cl-raw))]
      (if (re-matches #"[0-9]+" s)
        (min limit (js/parseInt s 10))
        limit))
    limit))

(defn- upload-byte-budgets [limits]
  (let [max-car (pc/max-car-bytes limits)
        max-app (pc/max-bytes limits)]
    {:ip (max (* 2 max-car) (min (* 260 1048576) (quot max-app 2)))
     :app (max (* 3 max-car) (min (* 384 1048576) max-app))}))

(defn body-timeout-ms
  "CAR upload body deadline scaled at 64 KiB/s (rounded up), floor 30 s."
  [eff]
  (max 30000 (* 1000 (quot (+ (max 0 (or eff 0)) 65535) 65536))))

(defn slow-body-timeout-ms
  "Single-block and manifest deadline scaled at 1 KiB/s (rounded up) + 15 s headroom, floor 30 s."
  [eff]
  (max 30000 (+ 15000 (* 1000 (quot (+ (max 0 (or eff 0)) 1023) 1024)))))

(defn route [m version req body-fn]
  (let [path (:path req)]
    (cond
      (= "/healthz" path) (p/resolved (health m version))
      (not (str/starts-with? path api-prefix)) (p/resolved {:status 404 :headers {"Content-Type" "text/plain; charset=utf-8" "X-Content-Type-Options" "nosniff"} :body "404 page not found\n"})
      :else
      (let [cfg (config m)
            app (c/app-by-host (:index cfg) (:host req))
            origin (get-in req [:headers "origin"])]
        (cond
          (nil? app) (p/resolved (error 404 "unknown_app" {}))
          (and (not (str/blank? origin)) (not (c/origin-allowed? (:origins app) origin))) (p/resolved (error 403 "origin_not_allowed" {}))
          :else
          (let [cors {"Vary" "Origin" "Access-Control-Allow-Origin" (if (str/blank? origin) "*" origin)
                      "Access-Control-Allow-Headers" "Authorization, Content-Type"
                      "Access-Control-Allow-Methods" "GET, HEAD, POST, PUT, DELETE, OPTIONS"
                      "Access-Control-Max-Age" "600"}
                secret (get-in cfg [:node :secret])
                token (auth/bearer-token (get-in req [:headers "authorization"]))
                {:keys [upload-ip upload-app manifest-ip manifest-app read-ip block-ip block-app block-read-ip]} (:limiters m)
                {:keys [upload-ip-bytes upload-app-bytes]} (:byte-limiters m)
                inflight (:inflight m)
                trusted (get-in cfg [:node :trusted-proxies])
                ip (c/address-key (c/client-ip req trusted))
                ip-key (str (:id app) "|" ip)
                limits (:limits app)
                now ((:now m))
                method (:method req)]
            (cond
              (= "OPTIONS" method) (p/resolved {:status 204 :headers cors})
              (str/blank? secret) (p/resolved (error 503 "pins_not_configured" cors))
              (nil? token) (p/resolved (error 401 "missing_token" cors))
              :else
              (case (auth/verify-token token secret (:id app) (js/Math.floor (/ now 1000))
                                       (and (= method "DELETE") (str/starts-with? path pins-prefix)))
                nil (if (:suspended app)
                      (p/resolved (error 402 "app_suspended" cors))
                      (cond
                        (and (= method "POST") (= path "/pins/v1/car"))
                        (let [limit (pc/max-car-bytes limits)]
                          (if-let [cl-err (check-content-length req limit "car_too_large" cors)]
                            (p/resolved cl-err)
                            (cond
                              (not (and (counter-allow! upload-ip ip-key (pc/upload-ip-per-min limits))
                                        (counter-allow! upload-app (:id app) (pc/upload-app-per-min limits))))
                              (p/resolved (error 429 "rate_limited" cors))
                              (full? m) (p/resolved (error 507 "node_storage_full" cors))
                              :else
                              (let [reserve (parse-reserve-bytes req limit)
                                    budgets (upload-byte-budgets limits)
                                    min-needed (if (get-in req [:headers "content-length"]) reserve 1)]
                                (cond
                                  (not (and (bytes-available? upload-ip-bytes ip-key min-needed (:ip budgets))
                                            (bytes-available? upload-app-bytes (:id app) min-needed (:app budgets))))
                                  (p/resolved (error 429 "rate_limited" cors))
                                  (not (try-acquire-inflight! inflight (:id app) ip-key reserve limit))
                                  (p/resolved (error 429 "rate_limited" cors))
                                  :else
                                  (-> (p/let [{:keys [bytes received over? timeout? aborted?]}
                                              (-> (body-fn limit reserve)
                                                  (p/catch (fn [_] {:aborted? true})))]
                                        (cond
                                          aborted?
                                          (do (record-bytes! upload-ip-bytes ip-key reserve)
                                              (record-bytes! upload-app-bytes (:id app) reserve)
                                              (error 400 "upload_aborted" (assoc cors "Connection" "close")))
                                          timeout?
                                          (let [charged (if (< (or received 0) 65536) reserve (or received 0))]
                                            (record-bytes! upload-ip-bytes ip-key charged)
                                            (record-bytes! upload-app-bytes (:id app) charged)
                                            (error 408 "body_timeout" (assoc cors "Connection" "close")))
                                          over?
                                          (do (record-bytes! upload-ip-bytes ip-key reserve)
                                              (record-bytes! upload-app-bytes (:id app) reserve)
                                              (error 413 "car_too_large" (assoc cors "Connection" "close")))
                                          (zero? (b/byte-length bytes))
                                          (error 400 "empty_body" cors)
                                          :else
                                          (let [n (b/byte-length bytes)
                                                fresh-now ((:now m))
                                                cur-cfg (config m)
                                                cur-secret (get-in cur-cfg [:node :secret])
                                                cur-app (get-in cur-cfg [:apps (:id app)])
                                                cur-limits (:limits cur-app limits)
                                                auth-err (if (str/blank? cur-secret)
                                                           :invalid
                                                           (auth/verify-token token cur-secret (:id app) (js/Math.floor (/ fresh-now 1000)) false))
                                                can-overwrite? (and (not (str/blank? cur-secret))
                                                                    (= "rwd" (:scope (auth/parse-token token cur-secret))))]
                                            (cond
                                              (str/blank? cur-secret) (error 503 "pins_not_configured" cors)
                                              (= :expired auth-err) (error 401 "token_expired" cors)
                                              auth-err (error 401 "invalid_token" cors)
                                              (nil? cur-app) (error 404 "unknown_app" cors)
                                              (:suspended cur-app) (error 402 "app_suspended" cors)
                                              (not (and (bytes-available? upload-ip-bytes ip-key n (:ip budgets))
                                                        (bytes-available? upload-app-bytes (:id app) n (:app budgets))))
                                              (error 429 "rate_limited" cors)
                                              :else
                                              (do
                                                (record-bytes! upload-ip-bytes ip-key n)
                                                (record-bytes! upload-app-bytes (:id app) n)
                                                (p/let [res (store/store-car! (store-of m (:id app)) bytes cur-limits fresh-now can-overwrite?)]
                                                  (if (:error res)
                                                    (error (case (:error res) :too-large 413 :pin-exists 409 400)
                                                           (str/replace (name (:error res)) "-" "_")
                                                           cors)
                                                    (do
                                                      (inc-metric! m "uploads_car")
                                                      (json-response (if (:deduped res) 200 201)
                                                                     {"cid" (:cid res)
                                                                      "bytes" (:bytes res)
                                                                      "blocks" (:blocks res)
                                                                      "deduped" (:deduped res)
                                                                      "expires_at" (+ (js/Math.floor (/ (:ts res) 1000)) (js/Math.floor (/ (pc/ttl-ms cur-limits) 1000)))}
                                                                     cors)))))))))
                                      (p/finally (fn [] (release-inflight! inflight (:id app) ip-key reserve)))))))))

                        (and (= method "GET") (str/starts-with? path car-prefix))
                        (let [cid (subs path (count car-prefix))]
                          (cond
                            (nil? (store/cidv1-from-base32 cid)) (p/resolved (error 400 "bad_cid" cors))
                            (not (counter-allow! read-ip ip-key (pc/read-ip-per-min limits))) (p/resolved (error 429 "rate_limited" cors))
                            :else (p/let [car-sz (store/exact-car-size (store-of m (:id app)) cid limits now)
                                          max-car (pc/max-car-bytes limits)]
                                    (if-not car-sz
                                      (error 404 "not_found" cors)
                                      (if (> car-sz max-car)
                                        (error 413 "car_too_large" cors)
                                        (let [reserve (min max-car (max 4096 car-sz))]
                                          (if-not (try-acquire-inflight! inflight :car (:id app) ip-key reserve max-car)
                                            (error 429 "rate_limited" cors)
                                            (let [released? (atom false)
                                                  release! (fn []
                                                             (when (compare-and-set! released? false true)
                                                               (release-inflight! inflight :car (:id app) ip-key reserve)))]
                                              (-> (p/let [buf (store/read-car-bounded! (store-of m (:id app)) cid limits now max-car)]
                                                    (cond
                                                      (nil? buf)
                                                      (do (release!) (error 404 "not_found" cors))
                                                      (= :too-large (:error buf))
                                                      (do (release!) (error 413 "car_too_large" cors))
                                                      (> (b/byte-length buf) max-car)
                                                      (do (release!) (error 413 "car_too_large" cors))
                                                      :else
                                                      (do
                                                        (inc-metric! m "downloads_car")
                                                        {:status 200
                                                         :headers (merge cors {"Content-Type" "application/vnd.ipld.car"
                                                                               "X-Content-Type-Options" "nosniff"
                                                                               "Cache-Control" "private, no-store"})
                                                         :body buf
                                                         :write-timeout-ms (+ 15000 (body-timeout-ms (b/byte-length buf)))
                                                         :write-idle-ms 30000
                                                         :on-close release!})))
                                                  (p/catch (fn [e]
                                                             (release!)
                                                             (throw e))))))))))))

                        (str/starts-with? path blocks-prefix)
                        (let [cid (subs path (count blocks-prefix))]
                          (if (nil? (store/cidv1-from-base32 cid))
                            (p/resolved (error 400 "bad_cid" cors))
                            (case method
                              "PUT"
                              (let [limit store/+max-block-bytes+]
                                (if-let [cl-err (check-content-length req limit "block_too_large" cors)]
                                  (p/resolved cl-err)
                                  (cond
                                    (not (and (counter-allow! block-ip ip-key (pc/block-ip-per-min limits))
                                              (counter-allow! block-app (:id app) (pc/block-app-per-min limits))))
                                    (p/resolved (error 429 "rate_limited" cors))
                                    (full? m) (p/resolved (error 507 "node_storage_full" cors))
                                    :else
                                    (let [reserve (parse-reserve-bytes req limit)
                                          budgets (upload-byte-budgets limits)
                                          min-needed (if (get-in req [:headers "content-length"]) reserve 1)]
                                      (cond
                                        (not (and (bytes-available? upload-ip-bytes ip-key min-needed (:ip budgets))
                                                  (bytes-available? upload-app-bytes (:id app) min-needed (:app budgets))))
                                        (p/resolved (error 429 "rate_limited" cors))
                                        (not (try-acquire-inflight! inflight :block-put (:id app) ip-key reserve (pc/max-car-bytes limits)))
                                        (p/resolved (error 429 "rate_limited" cors))
                                        :else
                                        (-> (p/let [{:keys [bytes received over? timeout? aborted?]}
                                                    (-> (body-fn limit reserve 1024)
                                                        (p/catch (fn [_] {:aborted? true})))]
                                              (cond
                                                aborted?
                                                (do (record-bytes! upload-ip-bytes ip-key (max 16384 reserve))
                                                    (record-bytes! upload-app-bytes (:id app) (max 16384 reserve))
                                                    (error 400 "upload_aborted" (assoc cors "Connection" "close")))
                                                timeout?
                                                (let [charged (max 16384 (if (< (or received 0) 1024) reserve (or received 0)))]
                                                  (record-bytes! upload-ip-bytes ip-key charged)
                                                  (record-bytes! upload-app-bytes (:id app) charged)
                                                  (error 408 "body_timeout" (assoc cors "Connection" "close")))
                                                over?
                                                (do (record-bytes! upload-ip-bytes ip-key (max 16384 reserve))
                                                    (record-bytes! upload-app-bytes (:id app) (max 16384 reserve))
                                                    (error 413 "block_too_large" (assoc cors "Connection" "close")))
                                                :else
                                                (let [n (b/byte-length bytes)
                                                      cost (max 16384 n)
                                                      fresh-now ((:now m))
                                                      cur-cfg (config m)
                                                      cur-secret (get-in cur-cfg [:node :secret])
                                                      cur-app (get-in cur-cfg [:apps (:id app)])
                                                      cur-limits (:limits cur-app limits)
                                                      auth-err (if (str/blank? cur-secret)
                                                                 :invalid
                                                                 (auth/verify-token token cur-secret (:id app) (js/Math.floor (/ fresh-now 1000)) false))]
                                                  (cond
                                                    (str/blank? cur-secret) (error 503 "pins_not_configured" cors)
                                                    (= :expired auth-err) (error 401 "token_expired" cors)
                                                    auth-err (error 401 "invalid_token" cors)
                                                    (nil? cur-app) (error 404 "unknown_app" cors)
                                                    (:suspended cur-app) (error 402 "app_suspended" cors)
                                                    (not (and (bytes-available? upload-ip-bytes ip-key cost (:ip budgets))
                                                              (bytes-available? upload-app-bytes (:id app) cost (:app budgets))))
                                                    (error 429 "rate_limited" cors)
                                                    :else
                                                    (do
                                                      (record-bytes! upload-ip-bytes ip-key cost)
                                                      (record-bytes! upload-app-bytes (:id app) cost)
                                                      (p/let [res (store/store-block! (store-of m (:id app)) cid bytes cur-limits fresh-now)]
                                                        (if (:error res)
                                                          (error (if (= :too-large (:error res)) 413 400)
                                                                 (str/replace (name (:error res)) "-" "_")
                                                                 cors)
                                                          (do
                                                            (inc-metric! m "uploads_block")
                                                            (json-response (if (:deduped res) 200 201)
                                                                           {"cid" (:cid res) "bytes" (:bytes res) "deduped" (:deduped res)}
                                                                           cors)))))))))
                                            (p/finally (fn [] (release-inflight! inflight :block-put (:id app) ip-key reserve)))))))))
                              "GET"
                              (if-not (counter-allow! block-read-ip ip-key (pc/block-read-ip-per-min limits))
                                (p/resolved (error 429 "rate_limited" cors))
                                (let [reserve store/+max-block-bytes+]
                                  (if-not (try-acquire-inflight! inflight :block-get (:id app) ip-key reserve (pc/max-car-bytes limits))
                                    (p/resolved (error 429 "rate_limited" cors))
                                    (let [released? (atom false)
                                          release! (fn []
                                                     (when (compare-and-set! released? false true)
                                                       (release-inflight! inflight :block-get (:id app) ip-key reserve)))]
                                      (-> (p/let [buf (store/read-block! (store-of m (:id app)) cid limits now)]
                                            (if buf
                                              (do
                                                (inc-metric! m "downloads_block")
                                                {:status 200
                                                 :headers (merge cors {"Content-Type" "application/octet-stream"
                                                                       "X-Content-Type-Options" "nosniff"
                                                                       "Cache-Control" "private, no-store"})
                                                 :body buf
                                                 :write-timeout-ms (slow-body-timeout-ms (b/byte-length buf))
                                                 :write-idle-ms 30000
                                                 :on-close release!})
                                              (do (release!)
                                                  (error 404 "not_found" cors))))
                                          (p/catch (fn [e]
                                                     (release!)
                                                     (throw e))))))))
                              "HEAD"
                              (if-not (counter-allow! block-read-ip ip-key (pc/block-read-ip-per-min limits))
                                (p/resolved (error 429 "rate_limited" cors))
                                (p/let [exists? (store/has-block? (store-of m (:id app)) cid limits now)]
                                  {:status (if exists? 200 404)
                                   :headers (merge cors {"X-Content-Type-Options" "nosniff"
                                                         "Cache-Control" "private, no-store"})
                                   :body ""}))
                              (p/resolved (error 405 "method_not_allowed" cors)))))

                        (str/starts-with? path pins-prefix)
                        (let [cid (subs path (count pins-prefix))]
                          (if (nil? (store/cidv1-from-base32 cid))
                            (p/resolved (error 400 "bad_cid" cors))
                            (case method
                              "POST"
                              (let [limit store/+max-block-bytes+]
                                (if-let [cl-err (check-content-length req limit "manifest_too_large" cors)]
                                  (p/resolved cl-err)
                                  (cond
                                    (not (and (counter-allow! manifest-ip ip-key 10)
                                              (counter-allow! manifest-app (:id app) 60)))
                                    (p/resolved (error 429 "rate_limited" cors))
                                    (full? m) (p/resolved (error 507 "node_storage_full" cors))
                                    :else
                                    (let [reserve (parse-reserve-bytes req limit)
                                          budgets (upload-byte-budgets limits)
                                          min-needed (if (get-in req [:headers "content-length"]) reserve 1)]
                                      (cond
                                        (not (and (bytes-available? upload-ip-bytes ip-key min-needed (:ip budgets))
                                                  (bytes-available? upload-app-bytes (:id app) min-needed (:app budgets))))
                                        (p/resolved (error 429 "rate_limited" cors))
                                        (not (try-acquire-inflight! inflight :manifest (:id app) ip-key reserve (pc/max-car-bytes limits)))
                                        (p/resolved (error 429 "rate_limited" cors))
                                        :else
                                        (-> (p/let [{:keys [bytes received over? timeout? aborted?]}
                                                    (-> (body-fn limit reserve 1024)
                                                        (p/catch (fn [_] {:aborted? true})))]
                                              (cond
                                                aborted?
                                                (do (record-bytes! upload-ip-bytes ip-key reserve)
                                                    (record-bytes! upload-app-bytes (:id app) reserve)
                                                    (error 400 "upload_aborted" (assoc cors "Connection" "close")))
                                                timeout?
                                                (let [charged (if (< (or received 0) 1024) reserve (or received 0))]
                                                  (record-bytes! upload-ip-bytes ip-key charged)
                                                  (record-bytes! upload-app-bytes (:id app) charged)
                                                  (error 408 "body_timeout" (assoc cors "Connection" "close")))
                                                over?
                                                (do (record-bytes! upload-ip-bytes ip-key reserve)
                                                    (record-bytes! upload-app-bytes (:id app) reserve)
                                                    (error 413 "manifest_too_large" (assoc cors "Connection" "close")))
                                                (zero? (b/byte-length bytes))
                                                (error 400 "empty_body" cors)
                                                :else
                                                (let [n (b/byte-length bytes)
                                                      fresh-now ((:now m))
                                                      cur-cfg (config m)
                                                      cur-secret (get-in cur-cfg [:node :secret])
                                                      cur-app (get-in cur-cfg [:apps (:id app)])
                                                      cur-limits (:limits cur-app limits)
                                                      auth-err (if (str/blank? cur-secret)
                                                                 :invalid
                                                                 (auth/verify-token token cur-secret (:id app) (js/Math.floor (/ fresh-now 1000)) false))
                                                      can-overwrite? (and (not (str/blank? cur-secret))
                                                                          (= "rwd" (:scope (auth/parse-token token cur-secret))))]
                                                  (cond
                                                    (str/blank? cur-secret) (error 503 "pins_not_configured" cors)
                                                    (= :expired auth-err) (error 401 "token_expired" cors)
                                                    auth-err (error 401 "invalid_token" cors)
                                                    (nil? cur-app) (error 404 "unknown_app" cors)
                                                    (:suspended cur-app) (error 402 "app_suspended" cors)
                                                    (not (and (bytes-available? upload-ip-bytes ip-key n (:ip budgets))
                                                              (bytes-available? upload-app-bytes (:id app) n (:app budgets))))
                                                    (error 429 "rate_limited" cors)
                                                    :else
                                                    (do
                                                      (record-bytes! upload-ip-bytes ip-key n)
                                                      (record-bytes! upload-app-bytes (:id app) n)
                                                      (p/let [res (store/commit-manifest! (store-of m (:id app)) cid bytes cur-limits fresh-now can-overwrite?)]
                                                        (cond
                                                          (= :missing-blocks (:error res))
                                                          (json-response 400 {"error" "missing_blocks" "missing" (:missing res)} cors)
                                                          (= :pin-exists (:error res))
                                                          (error 409 "pin_exists" cors)
                                                          (= :too-large (:error res))
                                                          (error 413 "pin_too_large" cors)
                                                          (:error res)
                                                          (error 400 (str/replace (name (:error res)) "-" "_") cors)
                                                          :else
                                                          (do
                                                            (inc-metric! m "commits_manifest")
                                                            (json-response (if (:deduped res) 200 201)
                                                                           {"cid" (:cid res)
                                                                            "bytes" (:bytes res)
                                                                            "blocks" (:blocks res)
                                                                            "deduped" (:deduped res)
                                                                            "expires_at" (+ (js/Math.floor (/ (:ts res) 1000)) (js/Math.floor (/ (pc/ttl-ms cur-limits) 1000)))}
                                                                           cors)))))))))
                                            (p/finally (fn [] (release-inflight! inflight :manifest (:id app) ip-key reserve)))))))))
                              "GET" (if-not (counter-allow! read-ip ip-key (pc/read-ip-per-min limits))
                                      (p/resolved (error 429 "rate_limited" cors))
                                      (p/let [info (store/inspect-pin (store-of m (:id app)) cid limits now)]
                                        (if info
                                          (json-response 200 info cors)
                                          (error 404 "not_found" cors))))
                              "DELETE" (if-not (and (counter-allow! upload-ip ip-key (pc/upload-ip-per-min limits))
                                                    (counter-allow! upload-app (:id app) (pc/upload-app-per-min limits)))
                                         (p/resolved (error 429 "rate_limited" cors))
                                         (p/let [removed? (store/delete-pin! (store-of m (:id app)) cid)]
                                           (if removed?
                                             (do
                                               (inc-metric! m "deletes")
                                               (json-response 200 {"cid" cid "deleted" true} cors))
                                             (error 404 "not_found" cors))))
                              (p/resolved (error 405 "method_not_allowed" cors)))))

                        :else (p/resolved (error 404 "not_found" cors))))
                :expired (p/resolved (error 401 "token_expired" cors))
                :wrong-app (p/resolved (error 403 "token_out_of_scope" cors))
                :insufficient-scope (p/resolved (error 403 "token_out_of_scope" cors))
                (p/resolved (error 401 "invalid_token" cors))))))))))

(defn start!
  "Binds the pinning sidekick of M on HOST:PORT and starts the minute
   sweep. Resolves to {:server :port :stop! (fn [] -> promise)}."
  [m version host port]
  (let [stop-sweep (b/every! 60000 (fn []
                                     (sweep-byte-limiters! m)
                                     (sweep-all! m)))
        server (b/http-server (fn [raw-req ^js res]
                                (let [req (b/request-map raw-req)
                                      req-timer (atom nil)
                                      clear-req-timer! (fn []
                                                         (when-let [t @req-timer]
                                                           (js/clearTimeout t)
                                                           (reset! req-timer nil)))
                                      t (js/setTimeout
                                         (fn []
                                           (clear-req-timer!)
                                           (let [^js sock (.-socket res)]
                                             (when (and sock (not (.-destroyed sock)))
                                               (.destroy sock))))
                                         30000)]
                                  (when (.-unref t) (.unref t))
                                  (reset! req-timer t)
                                  (.once res "close" clear-req-timer!)
                                  (.once res "finish" clear-req-timer!)
                                  (-> (route m version req (fn [limit & [reserve min-bps]]
                                                             (clear-req-timer!)
                                                             (let [eff (or reserve limit)
                                                                   bps (or min-bps 65536)
                                                                   timeout (if (<= bps 1024)
                                                                             (slow-body-timeout-ms eff)
                                                                             (body-timeout-ms eff))]
                                                               (b/read-body raw-req limit timeout 30000 bps))))
                                      (p/catch (fn [e] ((:log m) "pins: request failed:" (ex-message e))
                                                 (let [cfg (config m)
                                                       app (c/app-by-host (:index cfg) (:host req))
                                                       origin (get-in req [:headers "origin"])
                                                       cors (when (and app (or (str/blank? origin) (c/origin-allowed? (:origins app) origin)))
                                                              {"Vary" "Origin"
                                                               "Access-Control-Allow-Origin" (if (str/blank? origin) "*" origin)})]
                                                   (error 500 "storage_error" (or cors {})))))
                                      (p/then (fn [resp] (clear-req-timer!) (b/respond! res resp))))))
                              nil
                              {:request-timeout-ms 0 :max-connections 4096})]
    (p/let [bound (b/listen! server host port)]
      {:server server :port bound :stop! (fn [] (stop-sweep) (p/let [_ (b/close-server! server)] (close-all! m)))})))
