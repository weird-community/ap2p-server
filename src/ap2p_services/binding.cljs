(ns ap2p-services.binding
  "The Node.js interop of the HTTP, filesystem, crypto, TCP and WebSocket
  sides: every `node:*` and `ws` call of the programs lives here, so the
  rest of the code sees plain ClojureScript data and functions. (The
  libp2p side has its own binding namespace, `ap2p-services.libp2p`.)

  Values crossing this boundary: requests are maps (see `request-map`),
  bytes are Node Buffers handled only through the helpers below, a
  WebSocket connection is the map of `ws-conn`, a TCP socket the map of
  `tcp-socket`."
  (:require [clojure.string :as str]
            [goog.object :as gobj]))

(def ^:private node-fs (js/require "node:fs"))
(def ^:private node-path (js/require "node:path"))
(def ^:private node-http (js/require "node:http"))
(def ^:private node-net (js/require "node:net"))
(def ^:private node-crypto (js/require "node:crypto"))
(def ^:private node-os (js/require "node:os"))
(def ^:private ws-module (js/require "ws"))

;; ---------------------------------------------------------------------------
;; Clock and timers
;; ---------------------------------------------------------------------------

(defn now-ms
  "Wall-clock milliseconds since the epoch."
  []
  (js/Date.now))

(defn every!
  "Runs (F) every MS milliseconds on an unref'd timer (it never keeps the
   process alive). Returns a function that stops it."
  [ms f]
  (let [t (js/setInterval f ms)]
    (when (fn? (gobj/get t "unref")) (.unref ^js t))
    (fn [] (js/clearInterval t))))

(defn after!
  "Runs (F) once after MS milliseconds (unref'd). Returns a function that
   cancels it."
  [ms f]
  (let [t (js/setTimeout f ms)]
    (when (fn? (gobj/get t "unref")) (.unref ^js t))
    (fn [] (js/clearTimeout t))))

(defn log!
  "Writes one log line (the arguments joined by spaces) to stderr, prefixed
   with an ISO timestamp."
  [& args]
  (.write (.-stderr js/process) (str (.toISOString (js/Date.)) " " (str/join " " (map str args)) "\n")))

(defn out!
  "Writes TEXT and a newline to stdout."
  [text]
  (.write (.-stdout js/process) (str text "\n")))

(defn env
  "The process environment as a string-keyed map."
  []
  (js->clj (js/Object.assign #js {} (.-env js/process))))

(defn argv
  "The command-line arguments after the script path, as a vector."
  []
  (vec (drop 2 (array-seq (.-argv js/process)))))

(defn on-signals!
  "Runs (F signal-name) once on SIGTERM or SIGINT."
  [f]
  (let [done (atom false)
        h (fn [sig] (when (compare-and-set! done false true) (f sig)))]
    (.on js/process "SIGTERM" #(h "SIGTERM"))
    (.on js/process "SIGINT" #(h "SIGINT"))))

(defn on-sighup!
  "Runs (F) whenever the process receives SIGHUP."
  [f]
  (.on js/process "SIGHUP" (fn [] (f))))

(defn exit!
  "Exits the process with CODE."
  [code]
  (.exit js/process code))

(defn total-memory
  "Total physical memory in bytes."
  []
  (.totalmem node-os))

;; ---------------------------------------------------------------------------
;; Filesystem
;; ---------------------------------------------------------------------------

(defn stat
  "{:mtime-ms :size :dir?} of PATH, or nil when it does not exist."
  [path]
  (try
    (let [^js s (.statSync node-fs path)]
      {:mtime-ms (.-mtimeMs s) :size (.-size s) :dir? (.isDirectory s)})
    (catch :default _ nil)))

(defn read-text
  "The UTF-8 text of the file at PATH; throws when unreadable."
  [path]
  (.readFileSync node-fs path "utf8"))

(defn read-bytes
  "The bytes of the file at PATH; throws when unreadable."
  [path]
  (.readFileSync node-fs path))

(defn file-names
  "The names of the plain files directly under PATH, sorted (empty when
   PATH is missing)."
  [path]
  (try
    (->> (array-seq (.readdirSync node-fs path #js {:withFileTypes true}))
         (filter #(.isFile ^js %))
         (map #(.-name ^js %))
         sort
         vec)
    (catch :default _ [])))

(defn write-private-text!
  "Writes TEXT to PATH (UTF-8) readable by its owner alone (0600)."
  [path text]
  (.writeFileSync node-fs path text #js {:encoding "utf8" :mode 0600})
  (.chmodSync node-fs path 0600))

(defn uint32-be "The unsigned 32-bit big-endian integer of BYTES at OFFSET." [^js bytes offset] (.readUInt32BE bytes offset))
(defn uint16-be "The unsigned 16-bit big-endian integer of BYTES at OFFSET." [^js bytes offset] (.readUInt16BE bytes offset))
(defn uint64-be "The unsigned 64-bit big-endian integer of BYTES at OFFSET, a BigInt." [^js bytes offset] (.readBigUInt64BE bytes offset))

(defn frame-header
  "The bytes of the big-endian fields FIELDS, a vector of [:u16 n], [:u32
   n], [:u64 n-or-BigInt] and [:bytes b]."
  [fields]
  (.concat js/Buffer
           (clj->js (mapv (fn [[kind v]]
                            (case kind
                              :u16 (doto (.alloc js/Buffer 2) (.writeUInt16BE v 0))
                              :u32 (doto (.alloc js/Buffer 4) (.writeUInt32BE v 0))
                              :u64 (doto (.alloc js/Buffer 8) (.writeBigUInt64BE (js/BigInt v) 0))
                              :bytes (if (string? v) (.from js/Buffer v "utf8") v)))
                          fields))))

(def ^:private crc-table
  (let [t (js/Uint32Array. 256)]
    (dotimes [n 256]
      (aset t n (loop [c n k 0] (if (= k 8) c (recur (if (odd? c) (bit-xor 0xEDB88320 (unsigned-bit-shift-right c 1)) (unsigned-bit-shift-right c 1)) (inc k))))))
    t))

(defn crc32
  "The IEEE CRC-32 of BYTES, an unsigned integer."
  [^js bytes]
  (let [n (.-length bytes)]
    (loop [i 0 c 0xFFFFFFFF]
      (if (= i n)
        (unsigned-bit-shift-right (bit-xor c 0xFFFFFFFF) 0)
        (recur (inc i) (bit-xor (aget crc-table (bit-and (bit-xor c (aget bytes i)) 0xFF)) (unsigned-bit-shift-right c 8)))))))

(defn http-post!
  "POSTs BODY (bytes or a string) to URL with the header map HEADERS.
   Resolves to {:status n :text s}; rejects when no answer arrives."
  [url headers body]
  (-> (js/fetch url (clj->js {:method "POST" :headers headers :body body}))
      (.then (fn [^js r] (.then (.text r) (fn [t] {:status (.-status r) :text t}))))))

(defn write-text!
  "Writes TEXT to PATH (UTF-8), creating or replacing it."
  [path text]
  (.writeFileSync node-fs path text "utf8"))

(defn rename!
  "Renames FROM to TO (atomic on one filesystem)."
  [from to]
  (.renameSync node-fs from to))

(defn mkdirs!
  "Creates the directory PATH and its parents with MODE (default 0700)."
  ([path] (mkdirs! path 0700))
  ([path mode]
   (.mkdirSync node-fs path #js {:recursive true :mode mode})
   path))

(defn rm-rf!
  "Removes PATH recursively; a missing path is not an error."
  [path]
  (.rmSync node-fs path #js {:recursive true :force true}))

(defn unlink-file!
  "Removes a single file at PATH if present; ignores ENOENT."
  [path]
  (try (.unlinkSync node-fs path) (catch :default _ nil)))

(defn rmdir-if-empty!
  "Removes directory PATH only when it exists and is empty."
  [path]
  (try
    (when (empty? (.readdirSync node-fs path))
      (.rmdirSync node-fs path))
    (catch :default _ nil)))

(defn subdirectories
  "The names of the directories directly under PATH (empty when PATH is
   missing)."
  [path]
  (try
    (->> (array-seq (.readdirSync node-fs path #js {:withFileTypes true}))
         (filter #(.isDirectory ^js %))
         (mapv #(.-name ^js %)))
    (catch :default _ [])))

(defn path-join
  "PARTS joined into one filesystem path."
  [& parts]
  (apply (.-join node-path) parts))

(defn tmp-dir
  "A fresh directory under the OS temporary directory, its name starting
   with PREFIX."
  [prefix]
  (.mkdtempSync node-fs (path-join (.tmpdir node-os) prefix)))

;; ---------------------------------------------------------------------------
;; Bytes, JSON and encodings
;; ---------------------------------------------------------------------------

(defn bytes?
  "True when X is a Node Buffer or a Uint8Array."
  [x]
  (instance? js/Uint8Array x))

(defn ->bytes
  "X as a Buffer: a Buffer as is, a string as its UTF-8 bytes, nil as the
   empty Buffer."
  [x]
  (cond
    (nil? x) (.alloc js/Buffer 0)
    (instance? js/Buffer x) x
    (instance? js/Uint8Array x) (.from js/Buffer x)
    :else (.from js/Buffer (str x) "utf8")))

(defn byte-length
  "The byte length of X (a Buffer, or a string as UTF-8)."
  [x]
  (if (bytes? x) (.-length ^js x) (.byteLength js/Buffer (str x) "utf8")))

(defn bytes->string
  "The UTF-8 text of the Buffer B."
  [b]
  (.toString ^js (->bytes b) "utf8"))

(defn concat-bytes
  "The Buffers of CHUNKS concatenated."
  [chunks]
  (.concat js/Buffer (into-array (map ->bytes chunks))))

(defn slice-bytes
  "Bytes START (inclusive) to END (exclusive) of B, a view without a copy."
  ([b start] (.subarray ^js b start))
  ([b start end] (.subarray ^js b start end)))

(defn index-of-bytes
  "The index of the first occurrence of NEEDLE (a string) in the Buffer B,
   or -1."
  [b needle]
  (.indexOf ^js b needle))

(defn base64
  "The standard base64 (padded) of X (a Buffer or a string's UTF-8)."
  [x]
  (.toString ^js (->bytes x) "base64"))

(defn base64url-raw
  "The unpadded base64url of the string S's UTF-8 bytes."
  [s]
  (.toString ^js (->bytes s) "base64url"))

(defn base64url-raw-decode
  "The UTF-8 text the unpadded base64url S encodes, or nil when S is not
   strictly that alphabet without padding (a length of 1 mod 4 included)."
  [s]
  (when (and (string? s) (re-matches #"[A-Za-z0-9_-]*" s) (not= 1 (mod (count s) 4)))
    (.toString ^js (.from js/Buffer s "base64url") "utf8")))

(defn hex
  "The lowercase hex of the Buffer B."
  [b]
  (.toString ^js b "hex"))

(defn hex->bytes
  "The bytes of the hex string S, or nil when S is not an even-length hex
   string."
  [s]
  (when (and (string? s) (re-matches #"(?:[0-9a-fA-F]{2})*" s))
    (.from js/Buffer s "hex")))

(defn random-bytes
  "N cryptographically random bytes."
  [n]
  (.randomBytes node-crypto n))

(defn random-hex
  "The hex of N random bytes."
  [n]
  (hex (random-bytes n)))

(defn uuid-v4
  "A random version-4 UUID string."
  []
  (.randomUUID node-crypto))

(defn ed25519-public-from-seed
  "The 32-byte Ed25519 public key (a Buffer) of the 32-byte SEED (a
   Buffer)."
  [seed]
  (let [der (.concat js/Buffer #js [(.from js/Buffer "302e020100300506032b657004220420" "hex") seed])
        priv (.createPrivateKey node-crypto #js {:key der :format "der" :type "pkcs8"})
        spki (.export ^js (.createPublicKey node-crypto priv) #js {:format "der" :type "spki"})]
    (.subarray ^js spki (- (.-length ^js spki) 32))))

(defn hmac-sha1-base64
  "The standard base64 of HMAC-SHA1(SECRET, MESSAGE), both UTF-8."
  [secret message]
  (-> (.createHmac node-crypto "sha1" (->bytes secret))
      (.update (->bytes message))
      (.digest "base64")))

(defn hmac-sha256-hex
  "The lowercase hex of HMAC-SHA256(SECRET, MESSAGE), both UTF-8."
  [secret message]
  (-> (.createHmac node-crypto "sha256" (->bytes secret))
      (.update (->bytes message))
      (.digest "hex")))

(defn hmac-sha256-base64
  "The standard base64 of HMAC-SHA256(SECRET, MESSAGE), both UTF-8."
  [secret message]
  (-> (.createHmac node-crypto "sha256" (->bytes secret))
      (.update (->bytes message))
      (.digest "base64")))

(defn sha256
  "The SHA-256 digest of B (a Buffer or a string's UTF-8), as a Buffer."
  [b]
  (-> (.createHash node-crypto "sha256") (.update (->bytes b)) (.digest)))

(defn constant-time-equal?
  "True when the strings A and B are equal, compared in time independent of
   where they first differ (lengths compared first)."
  [a b]
  (let [ba (->bytes a) bb (->bytes b)]
    (and (= (.-length ^js ba) (.-length ^js bb))
         (.timingSafeEqual node-crypto ba bb))))

(defn json-parse
  "The ClojureScript data of the JSON TEXT, object keys kept as strings;
   throws on malformed JSON."
  [text]
  (js->clj (.parse js/JSON text)))

(defn json-parse-safe
  "`json-parse`, or ::invalid when TEXT is not JSON."
  [text]
  (try (json-parse text) (catch :default _ ::invalid)))

(defn go-escape
  "JSON text with <, >, & and the line/paragraph separators escaped as
   \\u sequences (what a Go JSON encoder emits)."
  [s]
  (-> s
      (str/replace "<" "\\u003c")
      (str/replace ">" "\\u003e")
      (str/replace "&" "\\u0026")
      (str/replace " " "\\u2028")
      (str/replace " " "\\u2029")))

(defn json-text
  "The compact JSON of the ClojureScript data V (maps keep their entry
   order: build them as array maps or sorted maps), HTML-significant
   characters escaped, followed by a newline."
  [v]
  (str (go-escape (.stringify js/JSON (clj->js v))) "\n"))

;; ---------------------------------------------------------------------------
;; HTTP
;; ---------------------------------------------------------------------------

(defn- header-map [^js headers]
  (persistent!
   (reduce (fn [m k] (assoc! m k (let [v (gobj/get headers k)] (if (array? v) (str/join ", " v) v))))
           (transient {})
           (js-keys headers))))

(defn- split-url [raw]
  (let [i (str/index-of raw "?")]
    (if i [(subs raw 0 i) (subs raw (inc i))] [raw ""])))

(defn query-params
  "The first value of every key of the query string Q (without the `?`),
   both percent-decoded (`+` as a space), as a string-keyed map."
  [q]
  (let [^js usp (js/URLSearchParams. q)]
    (reduce (fn [m k] (if (contains? m k) m (assoc m k (.get usp k))))
            {}
            (array-seq (js/Array.from (.keys usp))))))

(defn path-unescape
  "The percent-decoded path segment S, or nil when it is malformed (a `%`
   not followed by two hex digits)."
  [s]
  (when-not (re-find #"%(?![0-9A-Fa-f]{2})" s)
    (try (js/decodeURIComponent s) (catch :default _ nil))))

(defn request-map
  "The plain map of the Node request REQ: {:method \"GET\" :raw-path (the
   path as sent, still percent-encoded) :path (decoded; the raw path when
   decoding fails) :query {name value} :headers {lower-case name value}
   :host (the Host header) :remote-ip}."
  [^js req]
  (let [[raw-path q] (split-url (or (.-url req) "/"))
        headers (header-map (.-headers req))]
    {:method (.-method req)
     :raw-path raw-path
     :path (or (try (js/decodeURI raw-path) (catch :default _ nil)) raw-path)
     :query (query-params q)
     :headers headers
     :host (or (get headers "host") "")
     :remote-ip (some-> req .-socket .-remoteAddress)}))

(defn read-body
  "Reads the body of the Node request REQ, at most LIMIT bytes kept.
   Enforces a total TIMEOUT-MS deadline, an IDLE-TIMEOUT-MS inactivity
   timeout (reset on each chunk), and a MIN-BYTES-PER-SEC sustained
   progress floor (default 65536 B/s) after the initial idle grace
   period. Pauses and resolves immediately on overflow or timeout
   without draining further chunks. Resolves to
   {:bytes Buffer :received int :over? bool :timeout? bool}."
  ([^js req limit] (read-body req limit 30000 30000 65536))
  ([^js req limit timeout-ms] (read-body req limit timeout-ms (min timeout-ms 30000) 65536))
  ([^js req limit timeout-ms idle-timeout-ms] (read-body req limit timeout-ms idle-timeout-ms 65536))
  ([^js req limit timeout-ms idle-timeout-ms min-bytes-per-sec]
   (js/Promise.
    (fn [resolve reject]
      (let [chunks #js []
            total (atom 0)
            settled (atom false)
            timer (atom nil)
            idle-timer (atom nil)
            prog-timer (atom nil)
            on-data (atom nil)
            on-end (atom nil)
            on-error (atom nil)
            started (now-ms)
            idle-ms (max 1 (min timeout-ms (or idle-timeout-ms 30000)))
            floor-bps (max 1 (or min-bytes-per-sec 65536))
            cleanup! (fn []
                       (when-let [t @timer] (js/clearTimeout t) (reset! timer nil))
                       (when-let [t @idle-timer] (js/clearTimeout t) (reset! idle-timer nil))
                       (when-let [t @prog-timer] (js/clearInterval t) (reset! prog-timer nil))
                       (when-let [f @on-data] (.removeListener req "data" f))
                       (when-let [f @on-end] (.removeListener req "end" f))
                       (when-let [f @on-error] (.removeListener req "error" f)))
            timeout! (fn []
                       (when-not @settled
                         (reset! settled true)
                         (cleanup!)
                         (when (fn? (gobj/get req "pause")) (.pause req))
                         (resolve {:bytes (.alloc js/Buffer 0) :received @total :over? false :timeout? true})))
            arm-idle! (fn []
                        (when-let [t @idle-timer] (js/clearTimeout t))
                        (let [t (js/setTimeout timeout! idle-ms)]
                          (when (fn? (gobj/get t "unref")) (.unref ^js t))
                          (reset! idle-timer t)))
            below-floor? (fn []
                           (let [elapsed (- (now-ms) started)]
                             (and (> elapsed idle-ms)
                                  (< @total (js/Math.floor (/ (* (- elapsed idle-ms) floor-bps) 1000))))))]
        (reset! on-data
                (fn [^js chunk]
                  (when-not @settled
                    (let [next-total (+ @total (.-length chunk))]
                      (cond
                        (> next-total limit)
                        (do
                          (reset! settled true)
                          (cleanup!)
                          (when (fn? (gobj/get req "pause")) (.pause req))
                          (resolve {:bytes (.alloc js/Buffer 0) :received @total :over? true}))
                        (below-floor?)
                        (timeout!)
                        :else
                        (do
                          (.push chunks chunk)
                          (reset! total next-total)
                          (arm-idle!)))))))
        (reset! on-end
                (fn []
                  (when-not @settled
                    (reset! settled true)
                    (cleanup!)
                    (resolve {:bytes (.concat js/Buffer chunks) :received @total :over? false}))))
        (reset! on-error
                (fn [err]
                  (when-not @settled
                    (reset! settled true)
                    (cleanup!)
                    (reject err))))
        (reset! timer (js/setTimeout timeout! timeout-ms))
        (when (fn? (gobj/get @timer "unref")) (.unref ^js @timer))
        (arm-idle!)
        (when (> timeout-ms idle-ms)
          (let [iv (js/setInterval (fn [] (when (and (not @settled) (below-floor?)) (timeout!)))
                                   (min 15000 idle-ms))]
            (when (fn? (gobj/get iv "unref")) (.unref ^js iv))
            (reset! prog-timer iv)))
        (.on req "data" @on-data)
        (.on req "end" @on-end)
        (.on req "error" @on-error))))))

(defn- unread-request-body? [^js res]
  (when-let [^js req (gobj/get res "req")]
    (when-let [^js hdrs (gobj/get req "headers")]
      (let [cl-raw (gobj/get hdrs "content-length")
            cl (if (some? cl-raw) (js/parseInt (str cl-raw) 10) 0)
            te (gobj/get hdrs "transfer-encoding")]
        (boolean (and (or (and (js/Number.isFinite cl) (pos? cl)) (some? te))
                      (false? (gobj/get req "complete"))))))))

(defn respond!
  "Writes the response {:status :headers {name value} :body (string,
   Buffer or nil) :on-close (optional zero-arg fn run once when the
   response closes or fails) :write-timeout-ms :write-idle-ms} to the
   Node response RES and ends it. Destroys the underlying socket on
   finish when status is 413, 408, the request carried an unconsumed
   body, or Connection is close. Arms write idle/total deadlines for
   bodies and responses carrying :on-close."
  [^js res {:keys [status headers body on-close write-timeout-ms write-idle-ms]}]
  (let [st (or status 200)
        body-buf (when (some? body) (->bytes body))
        body-len (if body-buf (byte-length body-buf) 0)
        unread? (unread-request-body? res)
        has-conn-hdr? (or (contains? headers "Connection") (contains? headers "connection"))
        close? (or (= st 413)
                   (= st 408)
                   unread?
                   (= "close" (some-> (or (get headers "Connection") (get headers "connection"))
                                      str/lower-case)))
        closed? (atom false)
        write-timer (atom nil)
        timeout-cb (atom nil)
        cleanup-and-close! (fn []
                             (when-let [t @write-timer] (js/clearTimeout t) (reset! write-timer nil))
                             (when-let [cb @timeout-cb]
                               (when (fn? (gobj/get res "removeListener"))
                                 (.removeListener res "timeout" cb))
                               (reset! timeout-cb nil)
                               (let [^js sock (.-socket res)]
                                 (when (and sock (not (.-destroyed sock)) (fn? (gobj/get res "setTimeout")))
                                   (.setTimeout res 0))))
                             (when (and on-close (compare-and-set! closed? false true))
                               (on-close)))
        destroy-stalled! (fn []
                           (let [^js sock (.-socket res)]
                             (when (and sock (not (.-destroyed sock)) (fn? (gobj/get sock "destroy")))
                               (.destroy sock)))
                           (when (and (not (.-destroyed res)) (fn? (gobj/get res "destroy")))
                             (.destroy res))
                           (cleanup-and-close!))
        guard-write? (or (some? on-close) (pos? body-len))]
    (if (or (.-writableEnded res) (.-destroyed res))
      (cleanup-and-close!)
      (do
        (when guard-write?
          (let [idle-ms (or write-idle-ms 30000)
                total-ms (or write-timeout-ms
                             (+ 15000 (max 30000 (* 1000 (quot (+ body-len 65535) 65536)))))
                wt (js/setTimeout destroy-stalled! total-ms)]
            (when (fn? (gobj/get wt "unref")) (.unref ^js wt))
            (reset! write-timer wt)
            (reset! timeout-cb destroy-stalled!)
            (when (fn? (gobj/get res "setTimeout"))
              (.setTimeout res idle-ms destroy-stalled!))))
        (when (or on-close guard-write?)
          (.once res "close" cleanup-and-close!)
          (.once res "finish" cleanup-and-close!))))
    (try
      (doseq [[k v] headers] (.setHeader res (name k) v))
      (when (and unread? (not has-conn-hdr?))
        (.setHeader res "Connection" "close"))
      (set! (.-statusCode res) st)
      (when (and close? (.-socket res))
        (.once res "finish" (fn []
                              (let [^js sock (.-socket res)]
                                (when (and sock (not (.-destroyed sock)) (fn? (gobj/get sock "destroy")))
                                  (.destroy sock))))))
      (if (some? body-buf) (.end res body-buf) (.end res))
      (catch :default e
        (cleanup-and-close!)
        (throw e)))))

(defn http-server
  "A Node HTTP server calling (ON-REQUEST req res) for requests and
   (ON-UPGRADE req socket head) for upgrade requests (the raw objects, for
   `request-map`, `respond!` and `ws-upgrade!`). Optional OPTS:
   {:request-timeout-ms n :max-connections n}."
  ([on-request on-upgrade] (http-server on-request on-upgrade nil))
  ([on-request on-upgrade {:keys [request-timeout-ms max-connections]}]
   (let [^js s (.createServer node-http (fn [req res] (on-request req res)))]
     (set! (.-headersTimeout s) 10000)
     (set! (.-requestTimeout s) (if (number? request-timeout-ms) request-timeout-ms 30000))
     (when (and (number? max-connections) (pos? max-connections))
       (set! (.-maxConnections s) max-connections))
     (when on-upgrade
       (.on s "upgrade" (fn [req ^js socket head]
                          (when (fn? (gobj/get socket "on"))
                            (.on socket "error" (fn [_] nil)))
                          (on-upgrade req socket head))))
     s)))

(defn listen!
  "Binds SERVER (from `http-server` or `tcp-server`) on HOST:PORT (0 picks
   a free port). Resolves to the bound port."
  [^js server host port]
  (js/Promise.
   (fn [resolve reject]
     (.once server "error" reject)
     (.listen server port host (fn [] (.removeListener server "error" reject) (resolve (.-port (.address server))))))))

(defn close-server!
  "Stops SERVER accepting connections (open connections are destroyed when
   the server supports it). Resolves to nil."
  [^js server]
  (js/Promise.
   (fn [resolve _]
     (when (fn? (gobj/get server "closeAllConnections")) (.closeAllConnections server))
     (.close server (fn [_] (resolve nil))))))

(defn status-text
  "The reason phrase of the HTTP STATUS code."
  [status]
  (or (gobj/get (.-STATUS_CODES node-http) (str status)) "Unknown"))

(defn raw-upgrade-head
  "Reconstructs the raw HTTP/1.1 upgrade request head Buffer from a Node
   IncomingMessage RAW-REQ and any already-buffered HEAD bytes."
  [^js raw-req head]
  (let [raw-headers (.-rawHeaders raw-req)
        header-lines (if (and raw-headers (pos? (.-length raw-headers)))
                       (loop [i 0 out []]
                         (if (< (inc i) (.-length raw-headers))
                           (recur (+ i 2) (conj out (str (aget raw-headers i) ": " (aget raw-headers (inc i)) "\r\n")))
                           (apply str out)))
                       (let [h (.-headers raw-req)]
                         (apply str (map (fn [k] (str k ": " (gobj/get h k) "\r\n")) (js-keys h)))))
        req-line (str (or (.-method raw-req) "GET") " " (or (.-url raw-req) "/") " HTTP/" (or (.-httpVersion raw-req) "1.1") "\r\n")
        prefix (->bytes (str req-line header-lines "\r\n"))]
    (if (and head (pos? (byte-length head)))
      (concat-bytes [prefix head])
      prefix)))

(defn raw-http-answer!
  "Writes a minimal HTTP/1.1 answer STATUS-LINE (e.g. \"404 Not Found\")
   with HEADERS and BODY to the raw SOCKET of an upgrade request, then
   closes and destroys it."
  [^js socket status-line headers body]
  (when (fn? (gobj/get socket "on"))
    (.on socket "error" (fn [_] nil)))
  (let [b (->bytes body)
        head (str "HTTP/1.1 " status-line "\r\n"
                  (apply str (map (fn [[k v]] (str (name k) ": " v "\r\n")) headers))
                  "Content-Length: " (.-length b) "\r\n"
                  "Connection: close\r\n\r\n")]
    (when-not (.-destroyed socket)
      (when (fn? (gobj/get socket "once"))
        (.once socket "finish" (fn []
                                 (when (fn? (gobj/get socket "destroy"))
                                   (.destroy socket)))))
      (.end socket (.concat js/Buffer #js [(->bytes head) b]))
      (after! 2000 (fn []
                     (when (and (not (.-destroyed socket))
                                (fn? (gobj/get socket "destroy")))
                       (.destroy socket)))))))

;; ---------------------------------------------------------------------------
;; WebSocket
;; ---------------------------------------------------------------------------

(defn ws-server
  "A `ws` server in no-server mode accepting frames up to MAX-PAYLOAD
   bytes (bigger frames close the connection with 1009)."
  [max-payload]
  (new (.-WebSocketServer ws-module) #js {:noServer true :maxPayload max-payload :perMessageDeflate false}))

(def ^:private conn-ids (atom 0))

(defn ws-conn
  "The connection map of the `ws` socket WS (see `ws-upgrade!`): a send
   finding more than MAX-BUFFERED-BYTES already waiting to be written
   (`bufferedAmount`: the socket's unwritten bytes) drops the connection
   as a slow consumer. The bound is on bytes, not on pending sends, as a
   burst of frames relayed in one pass of the event loop is written
   later in that same pass."
  [^js ws {:keys [max-buffered-bytes]}]
  (let [id (swap! conn-ids inc)
        closed (atom false)
        terminate! (fn [] (reset! closed true) (.terminate ws))]
    {:id id
     :send! (fn [text]
              (when-not @closed
                (if (> (.-bufferedAmount ws) max-buffered-bytes)
                  (terminate!)
                  (.send ws text))))
     :close! terminate!
     :close-after-flush! (fn []
                           (when-not @closed
                             (reset! closed true)
                             (.close ws)))
     :ping! (fn [] (when-not @closed (try (.ping ws) (catch :default _ nil))))
     :pause-for! (fn [ms]
                   (when-not (or @closed (.-isPaused ws))
                     (.pause ws)
                     (js/setTimeout (fn [] (when-not @closed (.resume ws))) ms)))
     :closed? (fn [] @closed)
     :closed-atom closed}))

(defn ws-upgrade!
  "Completes the WebSocket handshake of the upgrade request REQ on the
   no-server `ws` server WSS, then calls (ON-OPEN conn) with the
   connection map {:id :send! (text, enqueued; with more than
   MAX-BUFFERED-BYTES unwritten the connection is dropped, `ws-conn`) :close! (abrupt) :close-after-flush!
   (the queued frames, a close frame, then the close) :ping! :closed?
   :pause-for! (stops reading the socket for MS milliseconds)}.
   HANDLERS: :on-message (fn [text-or-nil bytes]) for every frame (text
   frames as their string, binary frames as nil with the bytes),
   :on-pong (fn []), :on-close (fn []), :on-abort (fn []) once when the
   socket closes before the handshake completed (`ws` refused it or the
   client went away: ON-OPEN never ran, so nothing else releases what the
   caller took for it)."
  [^js wss ^js req ^js socket head {:keys [max-buffered-bytes on-open on-message on-pong on-close on-abort]}]
  (let [opened (atom false)]
    (.once socket "close" (fn [_] (when (and (not @opened) on-abort) (reset! opened true) (on-abort))))
    (.handleUpgrade wss req socket head
                  (fn [^js ws]
                    (reset! opened true)
                    (let [conn (ws-conn ws {:max-buffered-bytes (or max-buffered-bytes (* 4 1024 1024))})]
                      (.on ws "message" (fn [data binary?]
                                          (let [b (if (array? data) (.concat js/Buffer data) data)]
                                            (when on-message (on-message (when-not binary? (.toString ^js b "utf8")) b)))))
                      (.on ws "pong" (fn [] (when on-pong (on-pong))))
                      (.on ws "error" (fn [_] nil))
                      (.on ws "close" (fn [] (reset! (:closed-atom conn) true) (when on-close (on-close))))
                      (when on-open (on-open conn)))))))

(defn ws-client
  "A client WebSocket to URL with HEADERS (for tests and smokes). Resolves
   to {:send! (fn [text]) :close! (fn []) :messages (atom of received
   texts) :closed (promise of [code reason])} once open; rejects with the
   handshake error ({:status n} in its data for an HTTP refusal)."
  [url headers]
  (js/Promise.
   (fn [resolve reject]
     (let [^js ws (new ws-module url #js {:headers (clj->js headers)})
           messages (atom [])
           waiters (atom [])
           closed-resolve (atom nil)
           closed (js/Promise. (fn [r _] (reset! closed-resolve r)))]
       (.on ws "message" (fn [data binary?]
                           (swap! messages conj (if binary? (.toString ^js data "utf8") (.toString ^js data "utf8")))
                           (doseq [w @waiters] (w))))
       (.on ws "close" (fn [code reason] (@closed-resolve [code (str reason)]) (doseq [w @waiters] (w))))
       (.on ws "unexpected-response" (fn [^js rq ^js res]
                                       (reject (ex-info "unexpected response" {:status (.-statusCode res)}))
                                       (.destroy rq)))
       (.on ws "error" (fn [e] (reject e)))
       (.on ws "open" (fn []
                        (resolve {:send! (fn [text] (.send ws text))
                                  :close! (fn [] (.close ws))
                                  :terminate! (fn [] (.terminate ws))
                                  :messages messages
                                  :waiters waiters
                                  :closed closed
                                  :pause-pongs! (fn [] (set! (.-pong ws) (fn [] nil)))})))))))

;; ---------------------------------------------------------------------------
;; TCP
;; ---------------------------------------------------------------------------

(defn tcp-socket
  "The map of the Node socket SOCK: {:write! (fn [bytes] -> true when
   buffered under the high-water mark) :end! :destroy! :pause! :resume!
   :on-data! (fn [f]) :on-drain! (fn [f]) :on-close! (fn [f]) :on-error!
   (fn [f]) :remote-address}."
  [^js sock]
  {:write! (fn [b] (if (.-destroyed sock) false (.write sock b)))
   :end! (fn [] (.end sock))
   :destroy! (fn [] (.destroy sock))
   :pause! (fn [] (.pause sock))
   :resume! (fn [] (.resume sock))
   :on-data! (fn [f] (.on sock "data" f))
   :off-data! (fn [] (.removeAllListeners sock "data"))
   :on-drain! (fn [f] (.on sock "drain" f))
   :on-close! (fn [f] (.on sock "close" f))
   :on-error! (fn [f] (.on sock "error" f))
   :set-timeout! (fn [ms f] (.setTimeout sock ms f))
   :destroyed? (fn [] (.-destroyed sock))
   :remote-address (.-remoteAddress sock)})

(defn tcp-server
  "A TCP server calling (ON-CONNECTION socket-map) per accepted socket."
  [on-connection]
  (let [^js s (.createServer node-net #js {:pauseOnConnect false} (fn [sock] (on-connection (tcp-socket sock))))]
    (.on s "error" (fn [_] nil))
    s))

(defn tcp-connect!
  "Opens a TCP connection to HOST:PORT within TIMEOUT-MS. Resolves to the
   socket map; rejects on refusal or timeout."
  [host port timeout-ms]
  (js/Promise.
   (fn [resolve reject]
     (let [^js sock (.connect node-net #js {:host host :port port})
           timer (js/setTimeout (fn [] (.destroy sock) (reject (ex-info "connect timeout" {:host host :port port}))) timeout-ms)]
       (.once sock "connect" (fn [] (js/clearTimeout timer) (resolve (tcp-socket sock))))
       (.once sock "error" (fn [e] (js/clearTimeout timer) (reject e)))))))
