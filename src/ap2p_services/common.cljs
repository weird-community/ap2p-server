(ns ap2p-services.common
  "What the three programs share: the strict decoding of the rendered JSON
  config files, the hot-reloaded config registry, the Host-header app
  index, the origin allowlist matcher, the client address behind the
  reverse proxy, the token bucket and the sliding-window limiter. Pure
  except the registry (filesystem) and the limiter sweeps (timers); every
  clock is injectable."
  (:require [clojure.string :as str]
            [ap2p-services.binding :as b]))

;; ---------------------------------------------------------------------------
;; Strict decoding of the rendered config
;; ---------------------------------------------------------------------------

(def ^:private secret-path-keys #{:secret :seed :password :token :mailbox-secret :pin-secret "secret" "seed" "password" "token" "mailbox_secret" "pin_secret"})

(defn- decode-error [path expected v]
  (let [sensitive? (boolean (some secret-path-keys path))]
    (ex-info (str "config: " (str/join "." (map name path)) " must be " expected ", got "
                  (if sensitive? "<redacted>" (pr-str v)))
             (cond-> {:type :ap2p-services/config-error :path path :expected expected}
               (not sensitive?) (assoc :received v)))))

(defn valid-app-id?
  "True when ID matches `[a-z0-9-]{1,64}`."
  [id]
  (boolean (and (string? id) (re-matches #"[a-z0-9-]{1,64}" id))))

(defn check-app-id!
  "Validates app ID at PATH, throwing :ap2p-services/config-error if invalid."
  [id path]
  (when-not (valid-app-id? id)
    (throw (ex-info (str "config: invalid app id " (pr-str id) " (must match [a-z0-9-]{1,64})")
                    {:type :ap2p-services/config-error :path path})))
  id)

(defn dec-int
  "The integer V at PATH: null or absent is 0; a non-integer number or any
   other type throws :ap2p-services/config-error (a file with a mistyped
   field is refused whole, and the previous config stays in force)."
  [v path]
  (cond (nil? v) 0
        (and (number? v) (js/Number.isInteger v)) v
        :else (throw (decode-error path "an integer" v))))

(defn dec-str
  "The string V at PATH: null or absent is the empty string."
  [v path]
  (cond (nil? v) "" (string? v) v :else (throw (decode-error path "a string" v))))

(defn dec-bool
  "The boolean V at PATH: null or absent is false."
  [v path]
  (cond (nil? v) false (boolean? v) v :else (throw (decode-error path "a boolean" v))))

(defn dec-strs
  "The string array V at PATH: null or absent is nil, a null entry is the
   empty string."
  [v path]
  (cond (nil? v) nil
        (vector? v) (mapv (fn [x] (dec-str x path)) v)
        :else (throw (decode-error path "an array of strings" v))))

(defn dec-obj
  "The object V at PATH as a string-keyed map: null or absent is nil."
  [v path]
  (cond (nil? v) nil (map? v) v :else (throw (decode-error path "an object" v))))

(defn decode-file
  "The parsed JSON TEXT as a top-level object (string keys); throws
   :ap2p-services/config-error on malformed JSON or a non-object."
  [text]
  (let [v (b/json-parse-safe text)]
    (cond (= v ::b/invalid) (throw (ex-info "config: not valid JSON" {:type :ap2p-services/config-error}))
          (nil? v) {}
          (map? v) v
          :else (throw (decode-error [:file] "an object" v)))))

;; ---------------------------------------------------------------------------
;; Hosts and origins
;; ---------------------------------------------------------------------------

(defn digits?
  "True when S is a non-empty string of ASCII digits."
  [s]
  (boolean (and (string? s) (re-matches #"[0-9]+" s))))

(defn normalize-host
  "The Host header HOST lowercased, a `:port` suffix (digits after the
   last colon) stripped, a trailing dot dropped."
  [host]
  (let [h (str/lower-case (str host))
        i (str/last-index-of h ":")
        h (if (and i (digits? (subs h (inc i)))) (subs h 0 i) h)]
    (if (str/ends-with? h ".") (subs h 0 (dec (count h))) h)))

(defn host-only
  "HOST without a trailing `:port`, case kept (for URLs built from the
   Host header)."
  [host]
  (let [h (str host)]
    (if-let [[_ base] (re-matches #"(.*):[0-9]+" h)] base h)))

(defn host-index
  "The lookup index of APPS (a map of app id to an app map carrying
   :hosts): {:exact {host app} :wildcards [[\".suffix\" app] ...]}, hosts
   trimmed and lowercased, `*.base` entries as suffixes."
  [apps]
  (reduce (fn [idx [_ app]]
            (reduce (fn [idx h]
                      (let [h (str/lower-case (str/trim (str h)))]
                        (cond (str/blank? h) idx
                              (str/starts-with? h "*.") (update idx :wildcards conj [(subs h 1) app])
                              :else (assoc-in idx [:exact h] app))))
                    idx
                    (:hosts app)))
          {:exact {} :wildcards []}
          apps))

(defn app-by-host
  "The app of INDEX (from `host-index`) serving the raw Host header HOST:
   an exact hostname wins over a wildcard suffix; nil when none."
  [index host]
  (let [h (normalize-host host)]
    (or (get-in index [:exact h])
        (some (fn [[suffix app]] (when (str/ends-with? h suffix) app)) (:wildcards index)))))

(defn origin-allowed?
  "True when ORIGIN passes the allowlist ORIGINS: an empty list admits
   every origin (the customer chose not to restrict); `*` admits every
   origin; `*.example.com` admits any scheme and port of the subdomains of
   example.com, not example.com itself (list it as an origin of its own);
   anything else must equal ORIGIN exactly. A missing origin passes only an
   empty list or `*`."
  [origins origin]
  (if (empty? origins)
    true
    (let [origin (str origin)
          host (let [i (str/index-of origin "://")] (if i (subs origin (+ i 3)) origin))
          host (first (str/split host #":" 2))]
      (boolean
       (some (fn [o]
               (cond (= o "*") true
                     (str/starts-with? o "*.") (str/ends-with? host (subs o 1))
                     :else (= o origin)))
             origins)))))

(defn- strip-v4-mapped [ip]
  (let [s (str/trim (str ip))]
    (if-let [[_ v4] (re-matches #"(?i)::ffff:(\d+\.\d+\.\d+\.\d+)" s)]
      v4
      s)))

(defn loopback-ip?
  "True when IP is a loopback address (`127.0.0.0/8`, `::1`, or IPv4-mapped)."
  [ip]
  (let [s (str/lower-case (strip-v4-mapped ip))]
    (boolean (or (= s "::1")
                 (re-matches #"127\.\d{1,3}\.\d{1,3}\.\d{1,3}" s)))))

(defn- private-ip? [ip]
  (let [s (str/lower-case (strip-v4-mapped ip))]
    (boolean (or (loopback-ip? s)
                 (re-matches #"10\.\d{1,3}\.\d{1,3}\.\d{1,3}" s)
                 (re-matches #"192\.168\.\d{1,3}\.\d{1,3}" s)
                 (re-matches #"172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}" s)
                 (re-matches #"f[cd][0-9a-f]{2}:.*" s)))))

(defn trusted-proxy?
  "True when REMOTE-IP is permitted to set X-Real-IP under TRUSTED-PROXIES."
  [remote-ip trusted-proxies]
  (let [r (str/trim (str remote-ip))]
    (cond
      (str/blank? r) true
      (loopback-ip? r) true
      (empty? trusted-proxies) false
      :else
      (let [norm (str/lower-case (strip-v4-mapped r))]
        (boolean (some (fn [entry]
                         (let [e (str/lower-case (strip-v4-mapped entry))]
                           (or (= e "*")
                               (and (= e "private") (private-ip? norm))
                               (= e norm))))
                       trusted-proxies))))))

(defn client-ip
  "The client address of REQ: honours X-Real-IP only when `:remote-ip` is
   trusted (loopback, nil/blank in unit tests, or listed in TRUSTED-PROXIES)
   and the header value is bounded and free of whitespace/control chars."
  ([req] (client-ip req (:trusted-proxies req)))
  ([req trusted-proxies]
   (if (trusted-proxy? (:remote-ip req) trusted-proxies)
     (let [xr (str/trim (str (get-in req [:headers "x-real-ip"])))]
       (if (and (not (str/blank? xr))
                (<= (count xr) 64)
                (nil? (re-find #"[\s\x00-\x1f\x7f]" xr)))
         xr
         (str (:remote-ip req))))
     (str (:remote-ip req)))))

(defn- ipv6-groups
  "The eight 16-bit groups of the IPv6 text S (a `::` expanded, an
   embedded IPv4 tail as two groups), or nil when S does not parse."
  [s]
  (let [[head tail & more] (str/split s #"::" -1)
        part (fn [x] (if (str/blank? x) [] (str/split x #":")))
        v4 (fn [g] (if-let [[_ a b c d] (re-matches #"(\d+)\.(\d+)\.(\d+)\.(\d+)" g)]
                     [(.toString (+ (* 256 (js/parseInt a 10)) (js/parseInt b 10)) 16) (.toString (+ (* 256 (js/parseInt c 10)) (js/parseInt d 10)) 16)]
                     [g]))
        groups (fn [x] (let [ps (part x)] (vec (concat (butlast ps) (when (seq ps) (v4 (last ps)))))))]
    (when (empty? more)
      (let [h (groups head)
            t (when (some? tail) (groups tail))
            gs (if (some? tail) (concat h (repeat (- 8 (count h) (count t)) "0") t) h)]
        (when (and (= 8 (count gs)) (every? #(re-matches #"[0-9A-Fa-f]{1,4}" %) gs))
          (vec gs))))))

(defn address-key
  "The key of the client address IP for per-address limits: an IPv6
   address by its /64 (one subscriber's usual allocation), an IPv4-mapped
   IPv6 address by its IPv4 address, anything else as it is."
  [ip]
  (let [ip (str ip)]
    (if-let [[_ v4] (re-matches #"(?i)::ffff:(\d+\.\d+\.\d+\.\d+)" ip)]
      v4
      (if-let [gs (when (str/includes? ip ":") (ipv6-groups (first (str/split ip #"%" 2))))]
        (str (str/join ":" (map #(str/lower-case (.toString (js/parseInt % 16) 16)) (take 4 gs))) "::/64")
        ip))))

;; ---------------------------------------------------------------------------
;; Limits
;; ---------------------------------------------------------------------------

(defn bucket
  "A token bucket refilling RATE tokens per second up to BURST, starting
   full, on the clock NOW-MS (default the wall clock)."
  ([rate burst] (bucket rate burst b/now-ms))
  ([rate burst now-ms]
   (atom {:tokens burst :burst burst :rate rate :last (now-ms) :now now-ms})))

(defn- refill [{:keys [tokens burst rate last now] :as st}]
  (let [t (now)]
    (assoc st :tokens (min burst (+ tokens (* rate (/ (- t last) 1000)))) :last t)))

(defn take!
  "Spends N tokens (default 1) of bucket BK after refilling; false (nothing
   spent) when fewer are available."
  ([bk] (take! bk 1))
  ([bk n]
   (let [st (refill @bk)]
     (if (< (:tokens st) n)
       (do (reset! bk st) false)
       (do (reset! bk (update st :tokens - n)) true)))))

(defn reserve!
  "Spends N tokens of bucket BK unconditionally (the balance may go
   negative) and returns the milliseconds to wait until the spend is
   covered at the sustained rate (0 = proceed now)."
  [bk n]
  (let [st (update (refill @bk) :tokens - n)]
    (reset! bk st)
    (if (>= (:tokens st) 0) 0 (* 1000 (/ (- (:tokens st)) (:rate st))))))

(defn level
  "The tokens bucket BK holds now (after refilling; below zero while in
   debt)."
  [bk]
  (:tokens (swap! bk refill)))

(defn reserve-bounded!
  "Spends N tokens of bucket BK unconditionally, the balance going no
   lower than minus its burst."
  [bk n]
  (swap! bk (fn [st] (let [st (refill st)] (assoc st :tokens (max (- (:burst st)) (- (:tokens st) n)))))))

(defn drain!
  "Empties bucket BK (it refills from zero)."
  [bk]
  (swap! bk (fn [st] (assoc (refill st) :tokens 0))))

(defn wait-ms
  "The milliseconds until bucket BK holds N tokens (0 when it does now)."
  [bk n]
  (let [st (refill @bk)]
    (if (>= (:tokens st) n) 0 (* 1000 (/ (- n (:tokens st)) (:rate st))))))

(defn refund!
  "Returns N tokens spent by `take!` to bucket BK (never above its burst)."
  [bk n]
  (swap! bk (fn [st] (update st :tokens #(min (:burst st) (+ % n))))))

(defn set-rate!
  "Sets the sustained RATE and the BURST of bucket BK, its balance kept
   (cut to the new burst)."
  [bk rate burst]
  (swap! bk (fn [st] (-> (refill st) (assoc :rate rate :burst burst) (update :tokens min burst)))))

(defn window-limiter
  "A sliding-window limiter: at most N hits per WINDOW-MS per key, on the
   clock NOW-MS. Keys idle past the window are swept every five minutes
   once `start-sweeps!` runs."
  ([n window-ms] (window-limiter n window-ms b/now-ms))
  ([n window-ms now-ms]
   {:n n :window-ms window-ms :now now-ms :hits (atom {})}))

(defn allow!
  "Records a hit of KEY on LIMITER when fewer than N (default the
   limiter's own budget) hits fall within the window; false (nothing
   recorded) otherwise."
  ([limiter k] (allow! limiter k (:n limiter)))
  ([{:keys [window-ms now hits]} k n]
   (let [t (now)
         cutoff (- t window-ms)
         kept (filterv #(> % cutoff) (get @hits k []))]
     (if (>= (count kept) n)
       (do (swap! hits assoc k kept) false)
       (do (swap! hits assoc k (conj kept t)) true)))))

(defn sweep!
  "Drops the keys of LIMITER whose newest hit is older than the window."
  [{:keys [window-ms now hits]}]
  (let [cutoff (- (now) window-ms)]
    (swap! hits (fn [m] (into {} (remove (fn [[_ ts]] (or (empty? ts) (< (peek ts) cutoff)))) m)))))

(defn start-sweeps!
  "Sweeps LIMITER every PERIOD-MS (default five minutes; unref'd timer).
   Returns LIMITER."
  ([limiter] (start-sweeps! limiter 300000))
  ([limiter period-ms]
   (b/every! period-ms #(sweep! limiter))
   limiter))

;; ---------------------------------------------------------------------------
;; The hot-reloaded config registry
;; ---------------------------------------------------------------------------

(defn registry
  "A config registry for the file at :path: :parse (fn [text] -> config,
   throwing on a bad file), :on-install (fn [config], optional), :log (fn
   [& args]), :empty (the config before the first load). The agent writes
   the file atomically (temporary file and rename), so a read never sees a
   torn file; a file that fails to parse keeps the previous config."
  [{:keys [path parse on-install log empty] :as opts}]
  (atom {:opts (assoc opts :log (or log b/log!)) :config empty :stamp nil}))

(defn current
  "The config REG currently serves."
  [reg]
  (:config @reg))

(defn install!
  "Installs the parsed CONFIG on REG (running :on-install before committing
   so a failing apply keeps the previous config). Returns CONFIG."
  [reg config]
  (when-let [f (get-in @reg [:opts :on-install])] (f config))
  (swap! reg assoc :config config :loaded? true)
  config)

(defn load!
  "Reads, parses and installs the file of REG. Returns the config; throws
   when the file is missing or does not parse (the previous config stays)."
  [reg]
  (let [{:keys [path parse]} (:opts @reg)
        st (b/stat path)]
    (when-not st (throw (ex-info (str "config file missing: " path) {:type :ap2p-services/config-error :path path})))
    (let [config (parse (b/read-text path))]
      (swap! reg assoc :stamp [(:mtime-ms st) (:size st)])
      (install! reg config))))

(defn poll!
  "One reload check of REG: reloads when the file's mtime or size changed
   since the last attempt. A failed parse is logged and remembered, so a
   broken file is not re-parsed on every tick. Returns :reloaded, :failed
   or nil."
  [reg]
  (let [{:keys [path log]} (:opts @reg)
        st (b/stat path)]
    (when (and st (not= [(:mtime-ms st) (:size st)] (:stamp @reg)))
      (try
        (load! reg)
        (log "config reloaded:" path)
        :reloaded
        (catch :default e
          (swap! reg assoc :stamp [(:mtime-ms st) (:size st)])
          (log "config reload failed (keeping previous):" (ex-message e))
          :failed)))))

(defn watch!
  "Polls REG every INTERVAL-MS (unref'd). Returns a function that stops
   it."
  [reg interval-ms]
  (b/every! interval-ms #(poll! reg)))

(defn start-registry!
  "Loads REG once (a missing or bad file is logged: the program serves
   nothing until the file appears) and polls it every five seconds.
   Returns REG."
  [reg]
  (let [{:keys [path log]} (:opts @reg)]
    (try (load! reg)
         (catch :default e
           (when-let [st (b/stat path)] (swap! reg assoc :stamp [(:mtime-ms st) (:size st)]))
           (log "config not loaded yet (" (ex-message e) ") - serving no apps until it appears"))))
  (watch! reg 5000)
  reg)

;; ---------------------------------------------------------------------------
;; Command line
;; ---------------------------------------------------------------------------

(defn parse-flags
  "The flags of ARGS (`-name value`, `--name value`, `-name=value`) as a
   map of name to value, starting from DEFAULTS (a map of flag name
   string to default). Throws :ap2p-services/config-error on an unknown
   flag or a flag without a value."
  [defaults args]
  (loop [args (seq args) out defaults]
    (if-not args
      out
      (let [a (first args)
            [_ flag inline] (re-matches #"--?([A-Za-z0-9_-]+)(?:=(.*))?" (str a))]
        (cond
          (nil? flag) (throw (ex-info (str "unexpected argument " a) {:type :ap2p-services/config-error}))
          (not (contains? defaults flag)) (throw (ex-info (str "flag provided but not defined: -" flag) {:type :ap2p-services/config-error}))
          (some? inline) (recur (next args) (assoc out flag inline))
          (nil? (second args)) (throw (ex-info (str "flag needs an argument: -" flag) {:type :ap2p-services/config-error}))
          :else (recur (nnext args) (assoc out flag (second args))))))))

(defn split-host-port
  "[host port] of the listen address ADDR (`127.0.0.1:9020`, `:9020`)."
  [addr]
  (let [[_ host port] (re-matches #"(.*):([0-9]+)" (str addr))]
    (when-not port (throw (ex-info (str "bad listen address " addr) {:type :ap2p-services/config-error})))
    [(if (str/blank? host) "127.0.0.1" (str/replace host #"^\[|\]$" "")) (js/parseInt port 10)]))
