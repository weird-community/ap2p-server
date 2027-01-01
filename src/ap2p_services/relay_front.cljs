(ns ap2p-services.relay-front
  "The always-bound loopback front door of one app's relay. The reverse
  proxy forwards the app's WebSocket upgrades (the vhost root) here with
  the client address in X-Real-IP; the front door reads the request head
  (at most 8 KiB, within 10 s), answers 404 to anything but a GET
  WebSocket upgrade and 403 to an Origin outside the app's allowlist (a
  missing Origin included, when an allowlist is set), holds the
  per-address connection cap (429), wakes the app's libp2p host (503 when
  the node's active-host cap refuses, 502 when it cannot start), replays
  the head verbatim upstream and splices the bytes both ways, each
  direction through its own token bucket."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.relay-config :as rc]))

(def +max-head-bytes+ "The largest request head read." (* 8 1024))
(def +head-timeout-ms+ "The handshake read budget." 10000)

(defn parse-head
  "The request head of the bytes BUF (up to the blank line): {:method
   :host :origin :real-ip :upgrade :connection}, or nil when the request
   line is malformed."
  [buf]
  (let [end (b/index-of-bytes buf "\r\n\r\n")
        lines (str/split (b/bytes->string (b/slice-bytes buf 0 end)) #"\r\n")
        parts (str/split (first lines) #" " 3)]
    (when (and (= 3 (count parts)) (str/starts-with? (nth parts 2) "HTTP/1."))
      (reduce (fn [h line]
                (if-let [i (str/index-of line ":")]
                  (let [k (str/lower-case (str/trim (subs line 0 i)))
                        v (str/trim (subs line (inc i)))]
                    (case k
                      "host" (assoc h :host v)
                      "origin" (assoc h :origin v)
                      "x-real-ip" (assoc h :real-ip v)
                      "upgrade" (assoc h :upgrade v)
                      "connection" (assoc h :connection v)
                      h))
                  h))
              {:method (first parts) :host "" :origin "" :real-ip "" :upgrade "" :connection ""}
              (rest lines)))))

(defn websocket-upgrade?
  "True when HEAD asks for a WebSocket upgrade with GET."
  [head]
  (and (= "GET" (:method head))
       (= "websocket" (str/lower-case (:upgrade head)))
       (boolean (some #(= "upgrade" (str/lower-case (str/trim %))) (str/split (:connection head) #",")))))

(defn- answer! [sock status-line]
  ((:write! sock) (b/->bytes (str "HTTP/1.1 " status-line "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")))
  ((:end! sock))
  (b/after! 2000 (fn [] ((:destroy! sock)))))

(defn splice!
  "Copies SRC to DST through the token bucket BK (each chunk waits until
   the bucket covers it), honouring DST's backpressure; when SRC ends or
   either side closes, both are shut."
  [src dst bk]
  (let [timer-paused (atom false)
        drain-paused (atom false)
        maybe-resume (fn [] (when-not (or @timer-paused @drain-paused) ((:resume! src))))
        write (fn [chunk]
                (when-not ((:write! dst) chunk)
                  (reset! drain-paused true)
                  ((:pause! src))))]
    ((:on-drain! dst) (fn [] (reset! drain-paused false) (maybe-resume)))
    ((:on-data! src) (fn [chunk]
                       (let [wait (c/reserve! bk (b/byte-length chunk))]
                         (if (pos? wait)
                           (do (reset! timer-paused true)
                               ((:pause! src))
                               (b/after! wait (fn [] (write chunk) (reset! timer-paused false) (maybe-resume))))
                           (write chunk)))))))

(defn make-front
  "The front-door state of one app: CFG-FN (fn [] -> the app's current
   config), DIAL (fn [] -> promise of an upstream socket map; rejecting
   with :ap2p-services/over-cap in its data for the active-host cap),
   TRACK (fn [delta], connection starts and ends) and NOW-MS."
  [{:keys [cfg-fn dial track now-ms log]}]
  {:cfg-fn cfg-fn :dial dial :track (or track (fn [_])) :now (or now-ms b/now-ms) :log (or log b/log!)
   :ip-conns (atom {})})

(defn- acquire-ip! [front ip max]
  (when (< (get @(:ip-conns front) ip 0) max)
    (swap! (:ip-conns front) update ip (fnil inc 0))
    true))

(defn- release-ip! [front ip]
  (swap! (:ip-conns front) (fn [m] (let [n (dec (get m ip 0))] (if (pos? n) (assoc m ip n) (dissoc m ip))))))

(defn handle-head!
  "Vets the head BUF read off SOCK and splices to the app host, or
   answers the refusal."
  [front sock buf]
  (let [head (parse-head buf)
        cfg ((:cfg-fn front))
        limits (:limits cfg)]
    (cond
      (nil? head) ((:destroy! sock))
      (not (websocket-upgrade? head)) (answer! sock "404 Not Found")
      (not (c/origin-allowed? (:origins cfg) (:origin head))) (answer! sock "403 Forbidden")
      :else
      (let [ip (if (str/blank? (:real-ip head)) "" (c/address-key (:real-ip head)))]
        (cond
          (and (not (str/blank? ip)) (not (acquire-ip! front ip (rc/max-conns-per-ip limits))))
          (answer! sock "429 Too Many Requests")
          :else
          (let [released (atom false)
                release! (fn [] (when (and (not (str/blank? ip)) (compare-and-set! released false true)) (release-ip! front ip)))]
            (-> ((:dial front))
                (p/then (fn [up]
                          ((:write! up) buf)
                          ((:track front) 1)
                          (let [closed (atom 0)
                                on-close (fn []
                                           (when (= 2 (swap! closed inc))
                                             (release!)
                                             ((:track front) -1)))
                                rate (rc/max-bytes-per-sec limits)
                                burst (rc/byte-burst limits)]
                            (doseq [[s other] [[sock up] [up sock]]]
                              ((:on-error! s) (fn [_] ((:destroy! s)) ((:destroy! other))))
                              ((:on-close! s) (fn [_] ((:destroy! other)) (on-close))))
                            ((:on-data! sock) (fn [_] nil))
                            ((:off-data! sock))
                            (splice! sock up (c/bucket rate burst (:now front)))
                            (splice! up sock (c/bucket rate burst (:now front)))
                            ((:resume! sock)))))
                (p/catch (fn [e]
                           (release!)
                           (if (:ap2p-services/over-cap (ex-data e))
                             (answer! sock "503 Service Unavailable")
                             (do ((:log front) "front door app" (:id cfg) "upstream dial:" (ex-message e))
                                 (answer! sock "502 Bad Gateway"))))))))))))

(defn on-connection!
  "Reads the request head off the accepted SOCK (bounded, deadline'd),
   then `handle-head!`."
  [front sock]
  (let [chunks (atom [])
        done (atom false)]
    ((:on-error! sock) (fn [_] ((:destroy! sock))))
    ((:set-timeout! sock) +head-timeout-ms+ (fn [] (when-not @done ((:destroy! sock)))))
    ((:on-data! sock)
     (fn [chunk]
       (when-not @done
         (swap! chunks conj chunk)
         (let [buf (b/concat-bytes @chunks)]
           (cond
             (>= (b/index-of-bytes buf "\r\n\r\n") 0)
             (do (reset! done true)
                 ((:pause! sock))
                 ((:off-data! sock))
                 ((:set-timeout! sock) 0 (fn [] nil))
                 (handle-head! front sock buf))
             (>= (b/byte-length buf) +max-head-bytes+)
             (do (reset! done true) ((:destroy! sock))))))))))

(defn bind!
  "Binds the front door FRONT on 127.0.0.1:PORT. Resolves to {:port
   :close! (fn [] -> promise)}; rejects when the port cannot be bound."
  [front port]
  (let [server (b/tcp-server (fn [sock] (on-connection! front sock)))]
    (p/let [bound (b/listen! server "127.0.0.1" port)]
      {:port bound :close! (fn [] (b/close-server! server))})))
